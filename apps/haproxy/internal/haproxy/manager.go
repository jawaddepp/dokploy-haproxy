package haproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Manager struct {
	applyMu      sync.Mutex
	mu           sync.Mutex
	binaryPath   string
	configPath   string
	mapsDir      string
	serverState  string
	adminSock    string
	masterSock   string
	extraEnv     []string
	cmd          *exec.Cmd
	lastHash     string
	reloadCount  int64
	lastReloadAt time.Time
	lastError    string
	startedAt    time.Time
	version      string
	exitedCh     chan struct{}
}

type ManagerOptions struct {
	BinaryPath  string
	ConfigPath  string
	MapsDir     string
	ServerState string
	AdminSock   string
	MasterSock  string
	ExtraEnv    []string
}

type StatusSnapshot struct {
	Running      bool              `json:"running"`
	PID          int               `json:"pid"`
	Version      string            `json:"version"`
	StartedAt    time.Time         `json:"startedAt"`
	ReloadCount  int64             `json:"reloadCount"`
	LastReloadAt time.Time         `json:"lastReloadAt"`
	LastError    string            `json:"lastError,omitempty"`
	ConfigHash   string            `json:"configHash"`
	Info         map[string]string `json:"info,omitempty"`
}

func NewManager(opts ManagerOptions) *Manager {
	if opts.BinaryPath == "" {
		opts.BinaryPath = "haproxy"
	}
	if opts.ConfigPath == "" {
		opts.ConfigPath = "/var/lib/dokploy-haproxy/haproxy.cfg"
	}
	if opts.MapsDir == "" {
		opts.MapsDir = "/var/lib/dokploy-haproxy/maps"
	}
	if opts.ServerState == "" {
		opts.ServerState = "/var/run/haproxy/server-state"
	}
	if opts.AdminSock == "" {
		opts.AdminSock = "/var/run/haproxy/admin.sock"
	}
	if opts.MasterSock == "" {
		opts.MasterSock = "/var/run/haproxy/master.sock"
	}
	m := &Manager{
		binaryPath:  opts.BinaryPath,
		configPath:  opts.ConfigPath,
		mapsDir:     opts.MapsDir,
		serverState: opts.ServerState,
		adminSock:   opts.AdminSock,
		masterSock:  opts.MasterSock,
		extraEnv:    append([]string(nil), opts.ExtraEnv...),
		startedAt:   time.Now().UTC(),
	}
	m.version = m.detectVersion()
	return m
}

func (m *Manager) detectVersion() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, m.binaryPath, "-v").CombinedOutput()
	if err != nil {
		return "unknown"
	}
	first := strings.SplitN(string(out), "\n", 2)[0]
	fields := strings.Fields(first)
	for i, f := range fields {
		if f == "version" && i+1 < len(fields) {
			return strings.SplitN(fields[i+1], "-", 2)[0]
		}
	}
	return strings.TrimSpace(first)
}

func (m *Manager) Validate(cfgContent string) error {
	dir := filepath.Dir(m.configPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	candidate := m.configPath + ".validate"
	if err := os.WriteFile(candidate, []byte(cfgContent), 0o600); err != nil {
		return fmt.Errorf("write candidate config: %w", err)
	}
	defer os.Remove(candidate)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.binaryPath, "-c", "-f", candidate)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("haproxy config validation failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// Apply stages O(1) routing map files, validates the candidate config outside m.mu, atomically swaps
// maps + haproxy.cfg, dumps server-state for zero-delay reloads, and starts or reloads via SIGUSR2.
func (m *Manager) Apply(cfgContent, hash string, maps map[string]string) (reloaded bool, err error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	unchanged := m.cmd != nil && m.lastHash == hash
	m.mu.Unlock()
	if unchanged {
		return false, nil
	}

	if err := os.MkdirAll(filepath.Dir(m.configPath), 0o755); err != nil {
		m.setLastError(err.Error())
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(m.adminSock), 0o755); err != nil {
		m.setLastError(err.Error())
		return false, err
	}
	if m.mapsDir != "" {
		_ = os.MkdirAll(m.mapsDir, 0o755)
	}
	if m.serverState != "" {
		if _, err := os.Stat(m.serverState); os.IsNotExist(err) {
			_ = os.WriteFile(m.serverState, []byte("1\n"), 0o600)
		}
	}

	// Stage map files in a temp directory first so failed `haproxy -c` NEVER corrupts live maps.
	activeMaps := make(map[string]bool, len(maps))
	mapDirs := make(map[string]bool)
	if m.mapsDir != "" {
		mapDirs[filepath.Clean(m.mapsDir)] = true
	}
	stageDir, err := os.MkdirTemp(filepath.Dir(m.configPath), ".maps-stage-*")
	if err != nil {
		m.setLastError(err.Error())
		return false, fmt.Errorf("create stage dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	validateCfg := cfgContent
	for mapPath, content := range maps {
		cleanMap := filepath.Clean(mapPath)
		dir := filepath.Dir(cleanMap)
		mapDirs[dir] = true
		activeMaps[cleanMap] = true
		stagedPath := filepath.Join(stageDir, filepath.Base(cleanMap))
		if err := os.WriteFile(stagedPath, []byte(content), 0o644); err != nil {
			m.setLastError(err.Error())
			return false, fmt.Errorf("stage map %s: %w", cleanMap, err)
		}
		validateCfg = strings.ReplaceAll(validateCfg, mapPath, stagedPath)
	}

	candidate := m.configPath + ".candidate"
	if err := os.WriteFile(candidate, []byte(validateCfg), 0o600); err != nil {
		m.setLastError(err.Error())
		return false, fmt.Errorf("write candidate: %w", err)
	}

	valCtx, valCancel := context.WithTimeout(context.Background(), 15*time.Second)
	valCmd := exec.CommandContext(valCtx, m.binaryPath, "-c", "-f", candidate)
	out, valErr := valCmd.CombinedOutput()
	valCancel()
	if valErr != nil {
		_ = os.Remove(candidate)
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = valErr.Error()
		}
		m.setLastError(msg)
		return false, fmt.Errorf("haproxy -c failed: %s", msg)
	}

	// Validation succeeded: promote staged map files atomically and write final config referencing live map paths.
	for mapPath, content := range maps {
		cleanMap := filepath.Clean(mapPath)
		dir := filepath.Dir(cleanMap)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			_ = os.Remove(candidate)
			m.setLastError(err.Error())
			return false, fmt.Errorf("mkdir map dir %s: %w", dir, err)
		}
		tmpMap := cleanMap + ".tmp"
		if err := os.WriteFile(tmpMap, []byte(content), 0o644); err != nil {
			_ = os.Remove(candidate)
			m.setLastError(err.Error())
			return false, fmt.Errorf("write map %s: %w", cleanMap, err)
		}
		if err := os.Rename(tmpMap, cleanMap); err != nil {
			_ = os.Remove(tmpMap)
			_ = os.Remove(candidate)
			m.setLastError(err.Error())
			return false, fmt.Errorf("rename map %s: %w", cleanMap, err)
		}
	}

	if err := os.WriteFile(candidate, []byte(cfgContent), 0o600); err != nil {
		_ = os.Remove(candidate)
		m.setLastError(err.Error())
		return false, fmt.Errorf("write final config: %w", err)
	}
	if err := os.Rename(candidate, m.configPath); err != nil {
		_ = os.Remove(candidate)
		m.setLastError(err.Error())
		return false, fmt.Errorf("atomic rename config: %w", err)
	}

	// Snapshot active server IPs before SIGUSR2 so `init-addr last,none` keeps IPs with zero DNS stall.
	m.dumpServerState()

	m.mu.Lock()
	if m.cmd == nil {
		if err := m.startLocked(); err != nil {
			m.lastError = err.Error()
			m.mu.Unlock()
			return false, err
		}
	} else {
		// Hitless Master-Worker reload: HAProxy transfers listening FDs seamlessly via expose-fd listeners.
		if err := m.cmd.Process.Signal(syscall.SIGUSR2); err != nil {
			log.Printf("[haproxy] SIGUSR2 failed (%v), restarting master process", err)
			if startErr := m.startLocked(); startErr != nil {
				m.lastError = startErr.Error()
				m.mu.Unlock()
				return false, startErr
			}
		}
	}

	m.lastHash = hash
	m.reloadCount++
	m.lastReloadAt = time.Now().UTC()
	m.lastError = ""
	m.mu.Unlock()

	// Clean up stale .map files after HAProxy has loaded the new config (even when len(maps) == 0).
	for dir := range mapDirs {
		if entries, readErr := os.ReadDir(dir); readErr == nil {
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".map") {
					full := filepath.Clean(filepath.Join(dir, e.Name()))
					if !activeMaps[full] {
						_ = os.Remove(full)
					}
				}
			}
		}
	}
	return true, nil
}

func (m *Manager) setLastError(msg string) {
	m.mu.Lock()
	m.lastError = msg
	m.mu.Unlock()
}

func (m *Manager) dumpServerState() {
	if m.serverState == "" {
		return
	}
	m.mu.Lock()
	running := m.cmd != nil
	m.mu.Unlock()
	if !running {
		return
	}
	out, err := m.RuntimeCommand("show servers state")
	if err != nil || strings.TrimSpace(out) == "" {
		return
	}
	tmp := m.serverState + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o600); err == nil {
		_ = os.Rename(tmp, m.serverState)
	} else {
		_ = os.Remove(tmp)
	}
}

// ForceReload sends SIGUSR2 to HAProxy master (used when external cert files change and Runtime API push fails).
func (m *Manager) ForceReload() error {
	m.dumpServerState()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd == nil || m.cmd.Process == nil {
		return errors.New("haproxy is not running")
	}
	if err := m.cmd.Process.Signal(syscall.SIGUSR2); err != nil {
		return err
	}
	m.reloadCount++
	m.lastReloadAt = time.Now().UTC()
	return nil
}

func (m *Manager) startLocked() error {
	_ = os.MkdirAll(filepath.Dir(m.masterSock), 0o755)
	_ = os.Remove(m.masterSock)
	_ = os.Remove(m.adminSock)
	// Reset server-state before a cold start so stale IPs from a previous dead process are never reused.
	if m.serverState != "" {
		_ = os.MkdirAll(filepath.Dir(m.serverState), 0o755)
		_ = os.WriteFile(m.serverState, []byte("1\n"), 0o600)
	}
	cmd := exec.Command(
		m.binaryPath,
		"-W",
		"-db",
		"-f", m.configPath,
		"-S", m.masterSock+",mode,600,level,admin",
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	// Never inherit controller environment variables (e.g. ACME DNS API tokens) into HAProxy workers.
	minimalEnv := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	if tz := os.Getenv("TZ"); tz != "" {
		minimalEnv = append(minimalEnv, "TZ="+tz)
	}
	if len(m.extraEnv) > 0 {
		minimalEnv = append(minimalEnv, m.extraEnv...)
	}
	cmd.Env = minimalEnv
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start haproxy: %w", err)
	}

	// Use a closed-channel broadcast strictly AFTER m.cmd = nil so both Supervise() and Stop()
	// wake reliably without racing or deadlocking.
	exited := make(chan struct{})
	startErrCh := make(chan error, 1)
	m.cmd = cmd
	m.exitedCh = exited
	m.startedAt = time.Now().UTC()

	go func(c *exec.Cmd, done chan struct{}, errCh chan error) {
		err := c.Wait()
		errCh <- err
		m.mu.Lock()
		if m.cmd == c {
			m.cmd = nil
		}
		m.mu.Unlock()
		close(done)
	}(cmd, exited, startErrCh)

	// Wait briefly to verify HAProxy stayed up and created its admin socket.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-startErrCh:
			m.cmd = nil
			return fmt.Errorf("haproxy exited immediately: %w", err)
		default:
		}
		if _, err := os.Stat(m.adminSock); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

// Supervise reacts immediately when HAProxy master exits unexpectedly and restarts it with exponential backoff.
func (m *Manager) Supervise(ctx context.Context) {
	backoff := 1 * time.Second
	for {
		m.mu.Lock()
		ch := m.exitedCh
		running := m.cmd != nil
		hasConfig := m.lastHash != ""
		m.mu.Unlock()

		if running && ch != nil {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				// Master exited unexpectedly — fall through to restart immediately.
			}
		} else {
			if !hasConfig {
				select {
				case <-ctx.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
		}

		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		if m.cmd == nil && m.lastHash != "" {
			log.Printf("[haproxy] master process down; restarting with last known good config")
			if err := m.startLocked(); err != nil {
				m.lastError = err.Error()
				log.Printf("[haproxy] restart failed: %v", err)
				if backoff < 30*time.Second {
					backoff *= 2
				}
			} else {
				backoff = 1 * time.Second
			}
		} else {
			backoff = 1 * time.Second
		}
		m.mu.Unlock()
	}
}

func (m *Manager) Stop() {
	m.mu.Lock()
	cmd := m.cmd
	ch := m.exitedCh
	m.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if ch != nil {
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
		}
	}
}

// RuntimeCommand executes a single command against HAProxy's admin stats socket.
func (m *Manager) RuntimeCommand(cmd string) (string, error) {
	conn, err := net.DialTimeout("unix", m.adminSock, 3*time.Second)
	if err != nil {
		return "", fmt.Errorf("connect admin socket %s: %w", m.adminSock, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if !strings.HasSuffix(cmd, "\n") {
		cmd += "\n"
	}
	if _, err := io.WriteString(conn, cmd); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	_, err = io.Copy(&buf, io.LimitReader(conn, 8*1024*1024))
	if err != nil {
		return "", err
	}
	return buf.String(), nil
}

// PushCertZeroReload injects or updates a PEM certificate in HAProxy memory and crt-list with ZERO reload!
func (m *Manager) PushCertZeroReload(certPath, crtListPath string, pemBytes []byte, sniDomains []string) error {
	// Ensure cert slot exists (new ssl cert is idempotent if already present; ignore "already exists" error).
	newOut, err := m.RuntimeCommand("new ssl cert " + certPath)
	if err != nil {
		return err
	}
	newLower := strings.ToLower(newOut)
	alreadyExists := strings.Contains(newLower, "already exists")
	if !alreadyExists && (strings.Contains(newLower, "error") || strings.Contains(newLower, "can't")) {
		return fmt.Errorf("new ssl cert failed: %s", strings.TrimSpace(newOut))
	}

	// Push certificate payload inside transaction
	setCmd := fmt.Sprintf("set ssl cert %s <<\n%s\n\n", certPath, strings.TrimSpace(string(pemBytes)))
	setOut, err := m.RuntimeCommand(setCmd)
	if err != nil {
		_, _ = m.RuntimeCommand("abort ssl cert " + certPath)
		return err
	}
	setLower := strings.ToLower(setOut)
	if strings.Contains(setLower, "error") || strings.Contains(setLower, "can't") {
		_, _ = m.RuntimeCommand("abort ssl cert " + certPath)
		return fmt.Errorf("set ssl cert failed: %s", strings.TrimSpace(setOut))
	}

	commitOut, err := m.RuntimeCommand("commit ssl cert " + certPath)
	if err != nil {
		_, _ = m.RuntimeCommand("abort ssl cert " + certPath)
		return err
	}
	commitLower := strings.ToLower(commitOut)
	if strings.Contains(commitLower, "error") || strings.Contains(commitLower, "can't") {
		_, _ = m.RuntimeCommand("abort ssl cert " + certPath)
		return fmt.Errorf("commit ssl cert failed: %s", strings.TrimSpace(commitOut))
	}

	if !alreadyExists {
		line := certPath
		if len(sniDomains) > 0 {
			line += " " + strings.Join(sniDomains, " ")
		}
		addOut, err := m.RuntimeCommand(fmt.Sprintf("add ssl crt-list %s <<\n%s\n\n", crtListPath, line))
		if err != nil {
			return err
		}
		addLower := strings.ToLower(addOut)
		if (strings.Contains(addLower, "error") || strings.Contains(addLower, "can't")) && !strings.Contains(addLower, "already") {
			return fmt.Errorf("add ssl crt-list failed: %s", strings.TrimSpace(addOut))
		}
	}

	return nil
}

func (m *Manager) Status() StatusSnapshot {
	m.mu.Lock()
	snap := StatusSnapshot{
		Running:      m.cmd != nil && m.cmd.Process != nil,
		Version:      m.version,
		StartedAt:    m.startedAt,
		ReloadCount:  m.reloadCount,
		LastReloadAt: m.lastReloadAt,
		LastError:    m.lastError,
		ConfigHash:   m.lastHash,
	}
	if m.cmd != nil && m.cmd.Process != nil {
		snap.PID = m.cmd.Process.Pid
	}
	m.mu.Unlock()

	if snap.Running {
		if raw, err := m.RuntimeCommand("show info"); err == nil {
			info := make(map[string]string)
			sc := bufio.NewScanner(strings.NewReader(raw))
			for sc.Scan() {
				parts := strings.SplitN(sc.Text(), ":", 2)
				if len(parts) == 2 {
					k := strings.TrimSpace(parts[0])
					v := strings.TrimSpace(parts[1])
					switch k {
					case "Version", "Uptime", "CurrConns", "CumConns", "Maxconn", "Nbthread", "Memmax_MB", "PoolAlloc_MB", "Idle_pct", "CurrSslConns", "CumSslConns":
						info[k] = v
					}
				}
			}
			snap.Info = info
		}
	}

	return snap
}

func (m *Manager) ReadCurrentConfig() (string, error) {
	b, err := os.ReadFile(m.configPath)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
