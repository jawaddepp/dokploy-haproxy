package accesslog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TraefikLogEntry matches Dokploy's packages/server/src/utils/access-log/types.ts schema 100%.
type TraefikLogEntry struct {
	ClientAddr            string     `json:"ClientAddr"`
	ClientHost            string     `json:"ClientHost"`
	ClientPort            string     `json:"ClientPort"`
	ClientUsername        string     `json:"ClientUsername"`
	DownstreamContentSize int64      `json:"DownstreamContentSize"`
	DownstreamStatus      int        `json:"DownstreamStatus"`
	Duration              int64      `json:"Duration"`
	OriginContentSize     int64      `json:"OriginContentSize"`
	OriginDuration        int64      `json:"OriginDuration"`
	OriginStatus          int        `json:"OriginStatus"`
	Overhead              int64      `json:"Overhead"`
	RequestAddr           string     `json:"RequestAddr"`
	RequestContentSize    int64      `json:"RequestContentSize"`
	RequestCount          uint64     `json:"RequestCount"`
	RequestHost           string     `json:"RequestHost"`
	RequestMethod         string     `json:"RequestMethod"`
	RequestPath           string     `json:"RequestPath"`
	RequestPort           string     `json:"RequestPort"`
	RequestProtocol       string     `json:"RequestProtocol"`
	RequestScheme         string     `json:"RequestScheme"`
	RetryAttempts         int        `json:"RetryAttempts"`
	RouterName            string     `json:"RouterName"`
	ServiceAddr           string     `json:"ServiceAddr"`
	ServiceName           string     `json:"ServiceName"`
	ServiceURL            ServiceURL `json:"ServiceURL"`
	StartLocal            string     `json:"StartLocal"`
	StartUTC              string     `json:"StartUTC"`
	DownstreamContentType string     `json:"downstream_Content_Type,omitempty"`
	OriginContentType     string     `json:"origin_Content_Type,omitempty"`
	RequestContentType    string     `json:"request_Content_Type,omitempty"`
	RequestUserAgent      string     `json:"request_User_Agent,omitempty"`
	TLSVersion            string     `json:"TLSVersion,omitempty"`
	TLSCipher             string     `json:"TLSCipher,omitempty"`
	EntryPointName        string     `json:"entryPointName"`
	Level                 string     `json:"level"`
	Msg                   string     `json:"msg"`
	Time                  string     `json:"time"`
}

type ServiceURL struct {
	Scheme      string `json:"Scheme"`
	Opaque      string `json:"Opaque"`
	User        any    `json:"User"`
	Host        string `json:"Host"`
	Path        string `json:"Path"`
	RawPath     string `json:"RawPath"`
	ForceQuery  bool   `json:"ForceQuery"`
	RawQuery    string `json:"RawQuery"`
	Fragment    string `json:"Fragment"`
	RawFragment string `json:"RawFragment"`
}

type Sink struct {
	mu              sync.Mutex
	wg              sync.WaitGroup
	closeOnce       sync.Once
	closed          bool
	stopCh          chan struct{}
	stopOnce        sync.Once
	listen          string
	filePath        string
	file            *os.File
	writer          *bufio.Writer
	bufferedEntries int64
	conn            *net.UDPConn
	counter         atomic.Uint64
	droppedCount    atomic.Int64
	writeErrors     atomic.Int64
	redactedPath    atomic.Value // string: optional secret StealthEntryPath to scrub from RequestPath
}

func (s *Sink) SetRedactedPath(entryPath string) {
	cleaned := strings.Trim(strings.TrimSpace(entryPath), "/")
	s.redactedPath.Store(cleaned)
}

func (s *Sink) Stats() (dropped, writeErrors int64) {
	return s.droppedCount.Load(), s.writeErrors.Load()
}

func NewSink(listenAddr string) *Sink {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:9514"
	}
	return &Sink{
		listen: listenAddr,
		stopCh: make(chan struct{}),
	}
}

func (s *Sink) SetOutputFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.filePath == path && (path == "" || s.file != nil) {
		return nil
	}
	s.closeFileLocked()
	s.filePath = path
	if path == "" {
		return nil
	}
	return s.openFileLocked()
}

// Reopen flushes and reopens the log file (called on SIGUSR1 from Dokploy's access-log cleanup job).
func (s *Sink) Reopen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.filePath == "" {
		return nil
	}
	s.closeFileLocked()
	return s.openFileLocked()
}

func (s *Sink) openFileLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	s.file = f
	s.writer = bufio.NewWriterSize(f, 256*1024)
	return nil
}

func (s *Sink) closeFileLocked() {
	if s.writer != nil {
		if flushErr := s.writer.Flush(); flushErr != nil && s.bufferedEntries > 0 {
			s.writeErrors.Add(1)
			s.droppedCount.Add(s.bufferedEntries)
		}
		s.bufferedEntries = 0
		s.writer = nil
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
}

func (s *Sink) Start(ctx context.Context) error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()

	// Periodic flush so buffered entries appear quickly in Dokploy's Requests dashboard.
	// Selects on both ctx.Done() and s.stopCh so calling Close() before ctx cancel never deadlocks,
	// and cancelling ctx without calling Close() still flushes and closes the log file cleanly.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				s.stopOnce.Do(func() { close(s.stopCh) })
				_ = conn.Close()
				go s.Close()
				return
			case <-s.stopCh:
				_ = conn.Close()
				return
			case <-ticker.C:
				s.mu.Lock()
				if s.writer != nil {
					if flushErr := s.writer.Flush(); flushErr != nil {
						s.writeErrors.Add(1)
						if s.bufferedEntries > 0 {
							s.droppedCount.Add(s.bufferedEntries)
						}
						s.bufferedEntries = 0
						if s.file != nil {
							s.writer.Reset(s.file)
						}
					} else {
						s.bufferedEntries = 0
					}
				}
				s.mu.Unlock()
			}
		}
	}()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, 16*1024)
		for {
			n, _, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				if ctx.Err() != nil || errors.Is(readErr, net.ErrClosed) {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-s.stopCh:
					return
				case <-time.After(50 * time.Millisecond):
				}
				continue
			}
			line := string(buf[:n])
			entry, ok := s.ParseSyslogMessage(line, time.Now().UTC())
			if !ok {
				if strings.TrimSpace(line) != "" {
					s.droppedCount.Add(1)
				}
				continue
			}
			encoded, err := json.Marshal(entry)
			if err != nil {
				s.droppedCount.Add(1)
				continue
			}
			record := append(encoded, '\n')
			s.mu.Lock()
			if s.writer != nil {
				prevBuffered := s.writer.Buffered()
				if _, wErr := s.writer.Write(record); wErr != nil {
					s.writeErrors.Add(1)
					s.droppedCount.Add(s.bufferedEntries + 1)
					s.bufferedEntries = 0
					if s.file != nil {
						s.writer.Reset(s.file)
					}
				} else if curBuffered := s.writer.Buffered(); curBuffered == 0 {
					s.bufferedEntries = 0
				} else if curBuffered < prevBuffered+len(record) {
					// bufio.Writer auto-flushed older records; only the newly buffered remainder is pending.
					s.bufferedEntries = 1
				} else {
					s.bufferedEntries++
				}
			}
			s.mu.Unlock()
		}
	}()

	return nil
}

// Close closes the UDP socket first, signals reader/flusher goroutines to stop, waits for them to drain,
// then flushes and closes the log file safely. Safe to call before or after ctx cancellation.
func (s *Sink) Close() {
	s.closeOnce.Do(func() {
		s.stopOnce.Do(func() { close(s.stopCh) })
		s.mu.Lock()
		conn := s.conn
		s.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		s.wg.Wait()
		s.mu.Lock()
		s.closed = true
		s.closeFileLocked()
		s.mu.Unlock()
	})
}

// ParseSyslogMessage converts HAProxy's RFC3164/tab-delimited log datagram into Dokploy's TraefikLogEntry.
func (s *Sink) ParseSyslogMessage(raw string, now time.Time) (TraefikLogEntry, bool) {
	// Strip only trailing line endings (not trailing tabs which denote empty trailing fields).
	// Strip syslog prefix up to "haproxy[pid]: " ONLY if it occurs before the first tab field separator.
	payload := strings.TrimRight(raw, "\r\n")
	firstTab := strings.IndexByte(payload, '\t')
	if idx := strings.Index(payload, "]: "); idx >= 0 && (firstTab < 0 || idx < firstTab) {
		payload = payload[idx+3:]
	}
	fields := strings.Split(payload, "\t")
	if len(fields) < 22 {
		return TraefikLogEntry{}, false
	}

	clientHost := cleanDash(fields[0])
	clientPort := cleanDash(fields[1])
	status, _ := strconv.Atoi(fields[2])
	bytesOut, _ := strconv.ParseInt(fields[3], 10, 64)
	bytesIn, _ := strconv.ParseInt(fields[4], 10, 64)
	trMs, _ := strconv.ParseInt(fields[5], 10, 64)
	taMs, _ := strconv.ParseInt(fields[6], 10, 64)
	ttMs, _ := strconv.ParseInt(fields[7], 10, 64)
	method := cleanDash(fields[8])
	reqPath := cleanDash(fields[9])
	reqQuery := cleanDash(fields[10])
	reqProto := cleanDash(fields[11])
	rawHost := decodeJSONEscaped(cleanDash(fields[12]))
	userAgent := decodeJSONEscaped(cleanDash(fields[13]))
	reqCT := decodeJSONEscaped(cleanDash(fields[14]))
	resCT := decodeJSONEscaped(cleanDash(fields[15]))
	routerName := cleanDash(fields[16])
	serviceName := cleanDash(fields[17])
	epName := cleanDash(fields[18])
	scheme := cleanDash(fields[19])
	serverAddr := cleanDash(fields[20])
	if serverAddr == "-:-" {
		serverAddr = ""
	}
	retries, _ := strconv.Atoi(fields[21])

	tlsVer := ""
	tlsCipher := ""
	if len(fields) >= 24 {
		tlsVer = cleanDash(fields[22])
		tlsCipher = cleanDash(fields[23])
	}

	if reqQuery != "" && reqQuery != "-" {
		reqPath = reqPath + reqQuery
	}

	reqHost := rawHost
	reqPort := "-"
	if h, p, err := net.SplitHostPort(rawHost); err == nil {
		reqHost = h
		reqPort = p
	}

	// Durations in Traefik JSON logs are nanoseconds
	if trMs < 0 {
		trMs = 0
	}
	if taMs < 0 {
		taMs = ttMs
	}
	if taMs < 0 {
		taMs = 0
	}
	originDurNs := trMs * 1_000_000
	totalDurNs := taMs * 1_000_000
	overheadNs := totalDurNs - originDurNs
	if overheadNs < 0 {
		overheadNs = 0
	}

	if scheme == "" {
		scheme = "http"
	}
	if epName == "" {
		epName = "web"
	}

	count := s.counter.Add(1)
	isoNano := now.Format(time.RFC3339Nano)
	isoSec := now.Format(time.RFC3339)

	clientAddr := clientHost + ":" + clientPort
	if clientHost != "" && clientPort != "" {
		clientAddr = net.JoinHostPort(clientHost, clientPort)
	}

	if secret, _ := s.redactedPath.Load().(string); secret != "" {
		magic := "/" + secret
		if reqPath == magic || strings.HasPrefix(reqPath, magic+"/") || strings.HasPrefix(reqPath, magic+"?") {
			reqPath = "/[REDACTED_ENTRY_GATE]"
		}
	}

	return TraefikLogEntry{
		ClientAddr:            clientAddr,
		ClientHost:            clientHost,
		ClientPort:            clientPort,
		ClientUsername:        "-",
		DownstreamContentSize: bytesOut,
		DownstreamStatus:      status,
		Duration:              totalDurNs,
		OriginContentSize:     bytesOut,
		OriginDuration:        originDurNs,
		OriginStatus:          status,
		Overhead:              overheadNs,
		RequestAddr:           rawHost,
		RequestContentSize:    bytesIn,
		RequestCount:          count,
		RequestHost:           reqHost,
		RequestMethod:         method,
		RequestPath:           reqPath,
		RequestPort:           reqPort,
		RequestProtocol:       reqProto,
		RequestScheme:         scheme,
		RetryAttempts:         retries,
		RouterName:            routerName,
		ServiceAddr:           serverAddr,
		ServiceName:           serviceName,
		ServiceURL: ServiceURL{
			Scheme: "http",
			Host:   serverAddr,
		},
		StartLocal:            isoNano,
		StartUTC:              isoNano,
		DownstreamContentType: resCT,
		OriginContentType:     resCT,
		RequestContentType:    reqCT,
		RequestUserAgent:      userAgent,
		TLSVersion:            tlsVer,
		TLSCipher:             tlsCipher,
		EntryPointName:        epName,
		Level:                 "info",
		Msg:                   "",
		Time:                  isoSec,
	}, true
}

func cleanDash(v string) string {
	v = strings.TrimSpace(v)
	if v == "-" {
		return ""
	}
	return v
}

// decodeJSONEscaped restores strings escaped by HAProxy's json(utf8s) converter (e.g. \t, \", \\)
// so client-controlled headers containing tabs/newlines cannot split or forge log fields.
func decodeJSONEscaped(v string) string {
	if v == "" || !strings.ContainsRune(v, '\\') {
		return v
	}
	var out string
	if err := json.Unmarshal([]byte(`"`+v+`"`), &out); err == nil {
		return out
	}
	return v
}
