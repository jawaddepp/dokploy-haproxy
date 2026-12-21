package cloudflare

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultIPv4URL  = "https://www.cloudflare.com/ips-v4"
	defaultIPv6URL  = "https://www.cloudflare.com/ips-v6"
	refreshInterval = 24 * time.Hour
	maxBodyBytes    = 64 * 1024
	minIPv4CIDRs    = 5
	minIPv6CIDRs    = 3
	maxTotalCIDRs   = 128
)

// Verified official Cloudflare proxy ranges (https://www.cloudflare.com/ips-v4 & /ips-v6).
var embeddedIPv4 = []string{
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"108.162.192.0/18",
	"131.0.72.0/22",
	"141.101.64.0/18",
	"162.158.0.0/15",
	"172.64.0.0/13",
	"173.245.48.0/20",
	"188.114.96.0/20",
	"190.93.240.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
}

var embeddedIPv6 = []string{
	"2400:cb00::/32",
	"2405:8100::/32",
	"2405:b500::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// DefaultIPv4CIDRs returns a copy of the built-in verified Cloudflare IPv4 CIDR ranges.
func DefaultIPv4CIDRs() []string {
	return append([]string(nil), embeddedIPv4...)
}

// DefaultIPv6CIDRs returns a copy of the built-in verified Cloudflare IPv6 CIDR ranges.
func DefaultIPv6CIDRs() []string {
	return append([]string(nil), embeddedIPv6...)
}

// DefaultCIDRs returns a copy of all built-in verified Cloudflare IPv4 and IPv6 CIDR ranges.
func DefaultCIDRs() []string {
	out := make([]string, 0, len(embeddedIPv4)+len(embeddedIPv6))
	out = append(out, embeddedIPv4...)
	out = append(out, embeddedIPv6...)
	return out
}

// Status summarizes live Cloudflare IP synchronization and protection state.
type Status struct {
	Enabled     bool   `json:"enabled"`
	OriginLock  bool   `json:"originLock"`
	IPv4Count   int    `json:"ipv4Count"`
	IPv6Count   int    `json:"ipv6Count"`
	Source      string `json:"source"`
	LastUpdated string `json:"lastUpdated,omitempty"`
	LastError   string `json:"lastError,omitempty"`
}

type cachedStore struct {
	IPv4        []string `json:"ipv4"`
	IPv6        []string `json:"ipv6"`
	LastUpdated string   `json:"lastUpdated"`
}

// Manager maintains up-to-date verified Cloudflare edge IP CIDRs with atomic disk caching
// and periodic HTTPS refresh when Cloudflare Mode is active.
type Manager struct {
	mu          sync.RWMutex
	cachePath   string
	ipv4URL     string
	ipv6URL     string
	httpClient  *http.Client
	onChange    func()
	enabled     bool
	ipv4        []string
	ipv6        []string
	source      string
	lastUpdated time.Time
	lastError   string
	wakeCh      chan struct{}
}

// NewManager creates a Cloudflare IP manager initialized from cachePath if valid,
// otherwise falling back safely to the embedded verified CIDR list.
func NewManager(cachePath string, onChange func()) *Manager {
	m := &Manager{
		cachePath: cachePath,
		ipv4URL:   defaultIPv4URL,
		ipv6URL:   defaultIPv6URL,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return fmt.Errorf("too many redirects")
				}
				if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Hostname(), "www.cloudflare.com") {
					return fmt.Errorf("refusing redirect outside https://www.cloudflare.com")
				}
				return nil
			},
		},
		onChange: onChange,
		ipv4:     DefaultIPv4CIDRs(),
		ipv6:     DefaultIPv6CIDRs(),
		source:   "embedded",
		wakeCh:   make(chan struct{}, 1),
	}
	m.loadCache()
	return m
}

// CIDRs returns a snapshot copy of all active Cloudflare IPv4 and IPv6 CIDRs.
func (m *Manager) CIDRs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.ipv4)+len(m.ipv6))
	out = append(out, m.ipv4...)
	out = append(out, m.ipv6...)
	return out
}

// Status returns the current Cloudflare integration status snapshot.
func (m *Manager) Status(enabled, originLock bool) Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := Status{
		Enabled:    enabled,
		OriginLock: enabled && originLock,
		IPv4Count:  len(m.ipv4),
		IPv6Count:  len(m.ipv6),
		Source:     m.source,
		LastError:  m.lastError,
	}
	if !m.lastUpdated.IsZero() {
		st.LastUpdated = m.lastUpdated.UTC().Format(time.RFC3339)
	}
	return st
}

// SetEnabled informs the manager whether Cloudflare Mode is currently enabled.
// Transitioning from disabled to enabled triggers an immediate background refresh.
func (m *Manager) SetEnabled(enabled bool) {
	m.mu.Lock()
	wasEnabled := m.enabled
	m.enabled = enabled
	m.mu.Unlock()
	if enabled && !wasEnabled {
		select {
		case m.wakeCh <- struct{}{}:
		default:
		}
	}
}

// RunLoop refreshes Cloudflare's official IP lists every 24h while Cloudflare Mode is enabled,
// retrying with exponential backoff (1m -> 5m -> 15m -> 1h) if a startup or periodic fetch fails.
func (m *Manager) RunLoop(ctx context.Context) {
	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()

	retryTimer := time.NewTimer(time.Hour)
	if !retryTimer.Stop() {
		select {
		case <-retryTimer.C:
		default:
		}
	}
	defer retryTimer.Stop()
	retryDelays := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}
	retryAttempt := 0

	runRefresh := func() {
		if _, err := m.Refresh(ctx); err != nil {
			delay := retryDelays[min(retryAttempt, len(retryDelays)-1)]
			retryAttempt++
			retryTimer.Reset(delay)
			return
		}
		retryAttempt = 0
		if !retryTimer.Stop() {
			select {
			case <-retryTimer.C:
			default:
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wakeCh:
			m.mu.RLock()
			stale := m.enabled && (m.lastUpdated.IsZero() || time.Since(m.lastUpdated) > time.Hour)
			m.mu.RUnlock()
			if stale {
				runRefresh()
			}
		case <-retryTimer.C:
			m.mu.RLock()
			active := m.enabled
			m.mu.RUnlock()
			if active {
				runRefresh()
			}
		case <-ticker.C:
			m.mu.RLock()
			active := m.enabled
			m.mu.RUnlock()
			if active {
				runRefresh()
			}
		}
	}
}

// Refresh fetches Cloudflare's official IPv4 and IPv6 lists, validates every CIDR strictly,
// persists atomically to cachePath, and invokes onChange if the active CIDR set changed.
func (m *Manager) Refresh(ctx context.Context) (bool, error) {
	v4, err := m.fetchCIDRList(ctx, m.ipv4URL, false)
	if err != nil {
		m.recordError(fmt.Sprintf("fetch IPv4 ranges: %v", err))
		return false, err
	}
	v6, err := m.fetchCIDRList(ctx, m.ipv6URL, true)
	if err != nil {
		m.recordError(fmt.Sprintf("fetch IPv6 ranges: %v", err))
		return false, err
	}
	if len(v4) < minIPv4CIDRs || len(v6) < minIPv6CIDRs || len(v4)+len(v6) > maxTotalCIDRs {
		err := fmt.Errorf("unexpected Cloudflare CIDR counts (ipv4=%d ipv6=%d)", len(v4), len(v6))
		m.recordError(err.Error())
		return false, err
	}

	now := time.Now().UTC()
	m.mu.Lock()
	changed := !slices.Equal(m.ipv4, v4) || !slices.Equal(m.ipv6, v6)
	m.ipv4 = v4
	m.ipv6 = v6
	m.source = "live"
	m.lastUpdated = now
	m.lastError = ""
	cb := m.onChange
	m.mu.Unlock()

	if err := m.saveCache(v4, v6, now); err != nil {
		log.Printf("[cloudflare] failed to persist cache %s: %v", m.cachePath, err)
	}
	if changed {
		log.Printf("[cloudflare] updated official IP ranges (ipv4=%d ipv6=%d); triggering hitless reload", len(v4), len(v6))
		if cb != nil {
			cb()
		}
	}
	return changed, nil
}

func (m *Manager) recordError(msg string) {
	m.mu.Lock()
	m.lastError = msg
	v4Count := len(m.ipv4)
	v6Count := len(m.ipv6)
	m.mu.Unlock()
	log.Printf("[cloudflare] %s (keeping existing %d IPv4 + %d IPv6 ranges)", msg, v4Count, v6Count)
}

func (m *Manager) fetchCIDRList(ctx context.Context, rawURL string, expectIPv6 bool) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dokploy-haproxy-ctrl")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBodyBytes {
		return nil, fmt.Errorf("response exceeded %d bytes", maxBodyBytes)
	}
	return ParseCIDRList(string(body), expectIPv6)
}

// ParseCIDRList parses newline-separated public CIDR entries, enforcing strict address-family
// and prefix bounds so a malformed or poisoned response can never open access to private or wildcard nets.
func ParseCIDRList(raw string, expectIPv6 bool) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pfx, err := netip.ParsePrefix(line)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", line, err)
		}
		pfx = pfx.Masked()
		addr := pfx.Addr()
		if addr.Is4In6() {
			return nil, fmt.Errorf("IPv4-mapped IPv6 CIDR %q not permitted", line)
		}
		if expectIPv6 {
			if !addr.Is6() {
				return nil, fmt.Errorf("expected IPv6 CIDR, got %q", line)
			}
			if pfx.Bits() < 16 || pfx.Bits() > 128 {
				return nil, fmt.Errorf("IPv6 prefix length out of bounds in %q", line)
			}
		} else {
			if !addr.Is4() {
				return nil, fmt.Errorf("expected IPv4 CIDR, got %q", line)
			}
			if pfx.Bits() < 8 || pfx.Bits() > 32 {
				return nil, fmt.Errorf("IPv4 prefix length out of bounds in %q", line)
			}
		}
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			return nil, fmt.Errorf("non-public CIDR %q rejected", line)
		}
		canon := pfx.String()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	slices.Sort(out)
	return out, nil
}

func (m *Manager) loadCache() {
	if m.cachePath == "" {
		return
	}
	raw, err := os.ReadFile(m.cachePath)
	if err != nil {
		return
	}
	var st cachedStore
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	v4, err := ParseCIDRList(strings.Join(st.IPv4, "\n"), false)
	if err != nil || len(v4) < minIPv4CIDRs {
		return
	}
	v6, err := ParseCIDRList(strings.Join(st.IPv6, "\n"), true)
	if err != nil || len(v6) < minIPv6CIDRs || len(v4)+len(v6) > maxTotalCIDRs {
		return
	}
	m.mu.Lock()
	m.ipv4 = v4
	m.ipv6 = v6
	m.source = "cache"
	if t, err := time.Parse(time.RFC3339, st.LastUpdated); err == nil {
		m.lastUpdated = t
	}
	m.mu.Unlock()
}

func (m *Manager) saveCache(v4, v6 []string, ts time.Time) error {
	if m.cachePath == "" {
		return nil
	}
	dir := filepath.Dir(m.cachePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cachedStore{
		IPv4:        v4,
		IPv6:        v6,
		LastUpdated: ts.UTC().Format(time.RFC3339),
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cloudflare-ips-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, m.cachePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
