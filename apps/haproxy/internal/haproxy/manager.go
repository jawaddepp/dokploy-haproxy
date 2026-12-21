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
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Manager struct {
	applyMu         sync.Mutex
	mu              sync.Mutex
	binaryPath      string
	configPath      string
	mapsDir         string
	serverState     string
	adminSock       string
	masterSock      string
	extraEnv        []string
	cmd             *exec.Cmd
	lastHash        string
	activeWorkerPID int
	reloadCount     int64
	lastReloadAt       time.Time
	lastError          string
	validationWarnings []string
	startedAt          time.Time
	version            string
	exitedCh           chan struct{}
	stopped            bool
	stopCtx            context.Context
	stopCancel         context.CancelFunc
	infoCacheMu        sync.Mutex
	infoCacheRaw       string
	infoCacheAt        time.Time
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
	Running         bool              `json:"running"`
	Ready           bool              `json:"ready"`
	PID             int               `json:"pid"`
	ActiveWorkerPID int               `json:"activeWorkerPid,omitempty"`
	Version         string            `json:"version"`
	StartedAt       time.Time         `json:"startedAt"`
	ReloadCount     int64             `json:"reloadCount"`
	LastReloadAt    time.Time         `json:"lastReloadAt"`
	LastError       string            `json:"lastError,omitempty"`
	ConfigHash      string            `json:"configHash"`
	Info            map[string]string `json:"info,omitempty"`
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
	stopCtx, stopCancel := context.WithCancel(context.Background())
	m := &Manager{
		binaryPath:  opts.BinaryPath,
		configPath:  opts.ConfigPath,
		mapsDir:     opts.MapsDir,
		serverState: opts.ServerState,
		adminSock:   opts.AdminSock,
		masterSock:  opts.MasterSock,
		extraEnv:    append([]string(nil), opts.ExtraEnv...),
		startedAt:   time.Now().UTC(),
		stopCtx:     stopCtx,
		stopCancel:  stopCancel,
	}
	m.version = m.detectVersion()
	return m
}

func (m *Manager) Version() string {
	return m.version
}

func (m *Manager) invalidateInfoCache() {
	m.infoCacheMu.Lock()
	m.infoCacheAt = time.Time{}
	m.infoCacheRaw = ""
	m.infoCacheMu.Unlock()
}

func (m *Manager) cachedShowInfo(timeout time.Duration) (string, error) {
	m.infoCacheMu.Lock()
	defer m.infoCacheMu.Unlock()
	if m.infoCacheRaw != "" && time.Since(m.infoCacheAt) < time.Second {
		return m.infoCacheRaw, nil
	}
	raw, err := m.runtimeCommandWithTimeout("show info", timeout)
	if err != nil {
		return "", err
	}
	m.infoCacheRaw = raw
	m.infoCacheAt = time.Now()
	return raw, nil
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

func (m *Manager) minimalEnv() []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	if tz := os.Getenv("TZ"); tz != "" {
		env = append(env, "TZ="+tz)
	}
	if len(m.extraEnv) > 0 {
		env = append(env, m.extraEnv...)
	}
	return env
}

func (m *Manager) Validate(cfgContent string) error {
	dir := filepath.Dir(m.configPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".validate-*.cfg")
	if err != nil {
		return fmt.Errorf("create candidate config: %w", err)
	}
	candidate := f.Name()
	defer os.Remove(candidate)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod candidate config: %w", err)
	}
	if _, err := f.WriteString(cfgContent); err != nil {
		_ = f.Close()
		return fmt.Errorf("write candidate config: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close candidate config: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.binaryPath, "-c", "-f", candidate)
	cmd.Env = m.minimalEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("haproxy config validation failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func extractHAProxyWarnings(output string) []string {
	var warns []string
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.Contains(line, "[WARNING]") {
			warns = append(warns, line)
		}
	}
	return warns
}

func (m *Manager) ValidationWarnings() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.validationWarnings...)
}

// Apply stages routing map files, validates the candidate config outside m.mu, atomically swaps
// maps + haproxy.cfg, dumps server-state for zero-delay reloads, and starts or reloads via SIGUSR2.
func (m *Manager) Apply(cfgContent, hash string, maps map[string]string) (reloaded bool, err error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return false, errors.New("haproxy manager is stopped")
	}
	unchanged := m.cmd != nil && m.lastHash == hash && m.activeWorkerPID > 0
	m.mu.Unlock()
	if unchanged {
		if curPID, ok := m.currentWorkerPIDWithTimeout(1 * time.Second); ok && curPID > 0 {
			return false, nil
		}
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
	mapKeys := make([]string, 0, len(maps))
	for mapPath := range maps {
		mapKeys = append(mapKeys, mapPath)
	}
	// Replace longest map paths first so prefix-sharing paths cannot corrupt each other,
	// and stage each map under a unique index-prefixed filename to prevent basename collisions across dirs.
	sort.Slice(mapKeys, func(i, j int) bool {
		if len(mapKeys[i]) != len(mapKeys[j]) {
			return len(mapKeys[i]) > len(mapKeys[j])
		}
		return mapKeys[i] < mapKeys[j]
	})
	for idx, mapPath := range mapKeys {
		content := maps[mapPath]
		cleanMap := filepath.Clean(mapPath)
		dir := filepath.Dir(cleanMap)
		mapDirs[dir] = true
		activeMaps[cleanMap] = true
		stagedPath := filepath.Join(stageDir, fmt.Sprintf("m%d-%s", idx, filepath.Base(cleanMap)))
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

	parentCtx := m.stopCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	valCtx, valCancel := context.WithTimeout(parentCtx, 15*time.Second)
	// Runtime validation uses `haproxy -c -f` (not `-dW`) so a benign warning never deadlocks
	// deployments server-wide; any `[WARNING]` lines are surfaced in status warnings instead.
	valCmd := exec.CommandContext(valCtx, m.binaryPath, "-c", "-f", candidate)
	valCmd.Env = m.minimalEnv()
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
	valWarnings := extractHAProxyWarnings(string(out))
	for _, w := range valWarnings {
		log.Printf("[haproxy] validation warning: %s", w)
	}

	// Snapshot previous live config & maps before mutating disk so failed worker activation rolls back cleanly.
	prevCfgBytes, prevCfgErr := os.ReadFile(m.configPath)
	hasPrevCfg := prevCfgErr == nil
	prevMaps := make(map[string][]byte)
	for dir := range mapDirs {
		if entries, readErr := os.ReadDir(dir); readErr == nil {
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".map") {
					full := filepath.Clean(filepath.Join(dir, e.Name()))
					if b, bErr := os.ReadFile(full); bErr == nil {
						prevMaps[full] = b
					}
				}
			}
		}
	}

	restorePrevious := func() {
		if hasPrevCfg {
			tmp := m.configPath + ".rollback"
			if os.WriteFile(tmp, prevCfgBytes, 0o600) == nil {
				_ = os.Rename(tmp, m.configPath)
			} else {
				_ = os.Remove(tmp)
			}
		}
		for mapPath, content := range prevMaps {
			tmp := mapPath + ".rollback"
			if os.WriteFile(tmp, content, 0o644) == nil {
				_ = os.Rename(tmp, mapPath)
			} else {
				_ = os.Remove(tmp)
			}
		}
		for mapPath := range activeMaps {
			if _, existed := prevMaps[mapPath]; !existed {
				_ = os.Remove(mapPath)
			}
		}
	}

	// Validation succeeded: promote staged map files atomically and write final config referencing live map paths.
	for mapPath, content := range maps {
		cleanMap := filepath.Clean(mapPath)
		dir := filepath.Dir(cleanMap)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			_ = os.Remove(candidate)
			restorePrevious()
			m.setLastError(err.Error())
			return false, fmt.Errorf("mkdir map dir %s: %w", dir, err)
		}
		tmpMap := cleanMap + ".tmp"
		if err := os.WriteFile(tmpMap, []byte(content), 0o644); err != nil {
			_ = os.Remove(tmpMap)
			_ = os.Remove(candidate)
			restorePrevious()
			m.setLastError(err.Error())
			return false, fmt.Errorf("write map %s: %w", cleanMap, err)
		}
		if err := os.Rename(tmpMap, cleanMap); err != nil {
			_ = os.Remove(tmpMap)
			_ = os.Remove(candidate)
			restorePrevious()
			m.setLastError(err.Error())
			return false, fmt.Errorf("rename map %s: %w", cleanMap, err)
		}
	}

	if err := os.WriteFile(candidate, []byte(cfgContent), 0o600); err != nil {
		_ = os.Remove(candidate)
		restorePrevious()
		m.setLastError(err.Error())
		return false, fmt.Errorf("write final config: %w", err)
	}
	if err := os.Rename(candidate, m.configPath); err != nil {
		_ = os.Remove(candidate)
		restorePrevious()
		m.setLastError(err.Error())
		return false, fmt.Errorf("atomic rename config: %w", err)
	}

	// Snapshot active server IPs before SIGUSR2 so `init-addr last,libc,none` keeps IPs with zero DNS stall.
	m.dumpServerState()

	prevWorkerPID, gotPrevPID := m.currentWorkerPID()
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		restorePrevious()
		return false, errors.New("haproxy manager is stopped")
	}
	wasRunning := m.cmd != nil && m.cmd.Process != nil
	if wasRunning && !gotPrevPID && m.activeWorkerPID > 0 {
		prevWorkerPID = m.activeWorkerPID
		gotPrevPID = true
	}
	// If a prior cold-start spawned a master that never activated a worker (reloadCount==0),
	// terminate it cleanly and cold-start fresh instead of wedging forever.
	if wasRunning && (!gotPrevPID || prevWorkerPID <= 0) && m.reloadCount == 0 {
		staleCmd := m.cmd
		staleCh := m.exitedCh
		m.mu.Unlock()
		terminateProcess(staleCmd, staleCh)
		m.mu.Lock()
		if m.cmd == staleCmd {
			m.cmd = nil
			m.activeWorkerPID = 0
		}
		wasRunning = false
	}
	if !wasRunning {
		if err := m.startLocked(); err != nil {
			m.lastError = err.Error()
			m.mu.Unlock()
			restorePrevious()
			return false, err
		}
		startedCmd := m.cmd
		startedCh := m.exitedCh
		m.mu.Unlock()
		newPID, ok := m.waitForWorkerActivation(0, 10*time.Second)
		if !ok {
			// Kill the unactivated cold-start master so subsequent retries cold-start cleanly.
			terminateProcess(startedCmd, startedCh)
			m.mu.Lock()
			if m.cmd == startedCmd {
				m.cmd = nil
				m.activeWorkerPID = 0
			}
			m.lastHash = ""
			m.mu.Unlock()
			restorePrevious()
			errMsg := "haproxy started but no worker became ready on admin socket"
			m.setLastError(errMsg)
			return false, errors.New(errMsg)
		}
		m.mu.Lock()
		m.activeWorkerPID = newPID
		m.lastHash = hash
		m.reloadCount++
		m.lastReloadAt = time.Now().UTC()
		m.lastError = ""
		m.validationWarnings = valWarnings
		m.mu.Unlock()
	} else {
		if !gotPrevPID || prevWorkerPID <= 0 {
			m.lastError = "haproxy reload aborted: unable to verify active worker PID before SIGUSR2"
			m.mu.Unlock()
			restorePrevious()
			return false, errors.New("haproxy reload aborted: unable to verify active worker PID before SIGUSR2")
		}
		// Hitless Master-Worker reload: HAProxy transfers listening FDs seamlessly via expose-fd listeners.
		restartedMaster := false
		var restartedCmd *exec.Cmd
		var restartedCh chan struct{}
		sigErr := m.cmd.Process.Signal(syscall.SIGUSR2)
		if sigErr != nil {
			log.Printf("[haproxy] SIGUSR2 failed (%v), restarting master process", sigErr)
			if startErr := m.startLocked(); startErr != nil {
				m.lastError = startErr.Error()
				m.mu.Unlock()
				restorePrevious()
				return false, startErr
			}
			restartedMaster = true
			restartedCmd = m.cmd
			restartedCh = m.exitedCh
			prevWorkerPID = 0
		}
		m.mu.Unlock()

		newPID, ok := m.waitForWorkerActivation(prevWorkerPID, 10*time.Second)
		stillOldWorker := false
		if !ok && !restartedMaster {
			// Final re-check right before rollback in case the replacement worker finished binding at the deadline.
			if curPID, gotCur := m.currentWorkerPIDWithTimeout(1 * time.Second); gotCur {
				if curPID != prevWorkerPID {
					newPID = curPID
					ok = true
				} else {
					stillOldWorker = true
				}
			}
		}
		if !ok {
			if restartedMaster {
				terminateProcess(restartedCmd, restartedCh)
				m.mu.Lock()
				if m.cmd == restartedCmd {
					m.cmd = nil
					m.activeWorkerPID = 0
				}
				m.lastHash = ""
				m.mu.Unlock()
			} else if !stillOldWorker {
				m.mu.Lock()
				m.lastHash = ""
				m.mu.Unlock()
			}
			// New worker failed to initialize (e.g. listener bind failure): old worker is still active.
			// Roll back on-disk config/maps and preserve/reset lastHash so future reconciles retry cleanly.
			restorePrevious()
			errMsg := fmt.Sprintf("haproxy reload failed: replacement worker did not activate (active worker remains PID %d)", prevWorkerPID)
			m.setLastError(errMsg)
			return false, errors.New(errMsg)
		}
		m.mu.Lock()
		m.activeWorkerPID = newPID
		m.lastHash = hash
		m.reloadCount++
		m.lastReloadAt = time.Now().UTC()
		m.lastError = ""
		m.validationWarnings = valWarnings
		m.mu.Unlock()
		m.invalidateInfoCache()
	}

	// Clean up stale .map files ONLY after the new HAProxy worker is confirmed active.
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

func (m *Manager) currentWorkerPID() (int, bool) {
	return m.currentWorkerPIDWithTimeout(5 * time.Second)
}

func (m *Manager) currentWorkerPIDWithTimeout(timeout time.Duration) (int, bool) {
	raw, err := m.runtimeCommandWithTimeout("show info", timeout)
	if err != nil {
		return 0, false
	}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Pid:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "Pid:"))
			if pid, parseErr := strconv.Atoi(val); parseErr == nil && pid > 0 {
				return pid, true
			}
		}
	}
	return 0, false
}

// waitForWorkerActivation polls HAProxy's admin socket until a live worker responds
// (and, when prevPID > 0, confirms a replacement worker PID took over the socket).
func (m *Manager) waitForWorkerActivation(prevPID int, timeout time.Duration) (int, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		running := !m.stopped && m.cmd != nil && m.cmd.Process != nil
		m.mu.Unlock()
		if !running {
			return 0, false
		}
		if pid, ok := m.currentWorkerPIDWithTimeout(1 * time.Second); ok {
			if prevPID == 0 || pid != prevPID {
				return pid, true
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0, false
}

// Ready reports whether HAProxy has an active master, completed initial config activation,
// and has a live worker answering on admin.sock.
func (m *Manager) Ready() (bool, string) {
	m.mu.Lock()
	running := m.cmd != nil && m.cmd.Process != nil
	reloads := m.reloadCount
	lastErr := m.lastError
	m.mu.Unlock()

	if !running {
		if lastErr != "" {
			return false, "haproxy not running: " + lastErr
		}
		return false, "haproxy process is not running"
	}
	if reloads == 0 {
		return false, "haproxy initial configuration not yet active"
	}
	raw, err := m.cachedShowInfo(2 * time.Second)
	if err != nil || parseWorkerPIDFromInfo(raw) <= 0 {
		return false, "haproxy admin socket unresponsive"
	}
	return true, ""
}

func parseWorkerPIDFromInfo(raw string) int {
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Pid:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "Pid:"))
			if pid, err := strconv.Atoi(val); err == nil && pid > 0 {
				return pid
			}
		}
	}
	return 0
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
	if err != nil {
		log.Printf("[haproxy] warning: show servers state failed: %v", err)
		return
	}
	// Validate HAProxy server-state version header before persisting so malformed/truncated output is never written.
	if !strings.HasPrefix(out, "1\n") {
		log.Printf("[haproxy] warning: unexpected server-state header; skipping snapshot")
		return
	}
	tmp := m.serverState + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o600); err == nil {
		if renameErr := os.Rename(tmp, m.serverState); renameErr != nil {
			log.Printf("[haproxy] warning: persist server-state failed: %v", renameErr)
			_ = os.Remove(tmp)
		}
	} else {
		log.Printf("[haproxy] warning: write server-state failed: %v", err)
		_ = os.Remove(tmp)
	}
}

// ForceReload sends SIGUSR2 to HAProxy master and confirms a replacement worker activates.
func (m *Manager) ForceReload() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.dumpServerState()
	prevPID, gotPrevPID := m.currentWorkerPID()

	m.mu.Lock()
	if m.stopped || m.cmd == nil || m.cmd.Process == nil {
		m.mu.Unlock()
		return errors.New("haproxy is not running")
	}
	if !gotPrevPID && m.activeWorkerPID > 0 {
		prevPID = m.activeWorkerPID
		gotPrevPID = true
	}
	if !gotPrevPID || prevPID <= 0 {
		m.mu.Unlock()
		return errors.New("haproxy force-reload aborted: unable to verify active worker PID")
	}
	if err := m.cmd.Process.Signal(syscall.SIGUSR2); err != nil {
		m.mu.Unlock()
		return err
	}
	m.mu.Unlock()

	newPID, ok := m.waitForWorkerActivation(prevPID, 10*time.Second)
	if !ok {
		errMsg := fmt.Sprintf("haproxy force-reload failed: replacement worker did not activate (active worker remains PID %d)", prevPID)
		m.setLastError(errMsg)
		return errors.New(errMsg)
	}

	m.mu.Lock()
	m.activeWorkerPID = newPID
	m.reloadCount++
	m.lastReloadAt = time.Now().UTC()
	m.lastError = ""
	m.mu.Unlock()
	m.invalidateInfoCache()
	return nil
}

func (m *Manager) startLocked() error {
	if m.stopped {
		return errors.New("haproxy manager is stopped")
	}
	m.activeWorkerPID = 0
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
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	// Never inherit controller environment variables (e.g. ACME DNS API tokens) into HAProxy workers.
	cmd.Env = m.minimalEnv()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start haproxy: %w", err)
	}
	m.invalidateInfoCache()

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
			m.activeWorkerPID = 0
		}
		m.mu.Unlock()
		close(done)
	}(cmd, exited, startErrCh)

	// Release m.mu while waiting up to 3s for HAProxy to stay up and create its admin socket
	// so Stop() and status queries never block on startup I/O.
	adminSock := m.adminSock
	m.mu.Unlock()

	var immediateErr error
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-startErrCh:
			immediateErr = err
		default:
		}
		if immediateErr != nil {
			break
		}
		m.mu.Lock()
		stopped := m.stopped
		m.mu.Unlock()
		if stopped {
			terminateProcess(cmd, exited)
			m.mu.Lock()
			if m.cmd == cmd {
				m.cmd = nil
				m.activeWorkerPID = 0
			}
			return errors.New("haproxy manager is stopped")
		}
		if _, err := os.Stat(adminSock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	m.mu.Lock()
	if immediateErr != nil {
		if m.cmd == cmd {
			m.cmd = nil
			m.activeWorkerPID = 0
		}
		return fmt.Errorf("haproxy exited immediately: %w", immediateErr)
	}
	if m.stopped {
		m.mu.Unlock()
		terminateProcess(cmd, exited)
		m.mu.Lock()
		if m.cmd == cmd {
			m.cmd = nil
			m.activeWorkerPID = 0
		}
		return errors.New("haproxy manager is stopped")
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
		startedAt := m.startedAt
		m.mu.Unlock()

		if running && ch != nil {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				// If master ran stably for >=30s, reset backoff; otherwise pace rapid crash loops.
				if !startedAt.IsZero() && time.Since(startedAt) >= 30*time.Second {
					backoff = 1 * time.Second
				} else {
					select {
					case <-ctx.Done():
						return
					case <-time.After(backoff):
					}
					backoff *= 2
					if backoff > 30*time.Second {
						backoff = 30 * time.Second
					}
				}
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
		m.applyMu.Lock()
		m.mu.Lock()
		restarted := false
		var restartedCmd *exec.Cmd
		var restartedCh chan struct{}
		if !m.stopped && m.cmd == nil && m.lastHash != "" {
			log.Printf("[haproxy] master process down; restarting with last known good config")
			if err := m.startLocked(); err != nil {
				m.lastError = err.Error()
				log.Printf("[haproxy] restart failed: %v", err)
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			} else {
				restarted = true
				restartedCmd = m.cmd
				restartedCh = m.exitedCh
			}
		} else {
			backoff = 1 * time.Second
		}
		m.mu.Unlock()
		if restarted {
			if pid, ok := m.waitForWorkerActivation(0, 10*time.Second); ok {
				m.mu.Lock()
				m.activeWorkerPID = pid
				m.lastError = ""
				m.mu.Unlock()
				m.invalidateInfoCache()
			} else {
				terminateProcess(restartedCmd, restartedCh)
				m.mu.Lock()
				if m.cmd == restartedCmd {
					m.cmd = nil
					m.activeWorkerPID = 0
				}
				m.lastError = "haproxy supervisor restart did not activate worker"
				m.mu.Unlock()
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
		}
		m.applyMu.Unlock()
	}
}

func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	_ = cmd.Process.Kill()
}

func terminateProcess(cmd *exec.Cmd, ch chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if ch != nil {
		select {
		case <-ch:
			return
		case <-time.After(2 * time.Second):
		}
	}
	killProcessTree(cmd)
	if ch != nil {
		select {
		case <-ch:
		case <-time.After(1 * time.Second):
		}
	}
}

func (m *Manager) Stop() {
	// Mark stopped and cancel in-flight validation/socket dials BEFORE acquiring applyMu
	// so Stop() never blocks behind a slow `haproxy -c` or runtime command.
	m.mu.Lock()
	m.stopped = true
	stopCancel := m.stopCancel
	m.mu.Unlock()
	if stopCancel != nil {
		stopCancel()
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	cmd := m.cmd
	ch := m.exitedCh
	m.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return
	}
	// Request graceful drain (SIGUSR1 soft-stop) first so active HTTP/WS requests finish cleanly,
	// staying under Docker's default 10s StopTimeout so the controller can flush logs & exit cleanly.
	_ = cmd.Process.Signal(syscall.SIGUSR1)
	if ch != nil {
		select {
		case <-ch:
			return
		case <-time.After(5 * time.Second):
		}
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if ch != nil {
		select {
		case <-ch:
			return
		case <-time.After(2 * time.Second):
		}
	}
	killProcessTree(cmd)
	if ch != nil {
		select {
		case <-ch:
		case <-time.After(1 * time.Second):
		}
	}
}

// RuntimeCommand executes a single command against HAProxy's admin stats socket.
func (m *Manager) RuntimeCommand(cmd string) (string, error) {
	return m.runtimeCommandWithTimeout(cmd, 5*time.Second)
}

func (m *Manager) runtimeCommandWithTimeout(cmd string, timeout time.Duration) (string, error) {
	const maxRuntimeResp = 8 * 1024 * 1024
	dialTimeout := 3 * time.Second
	if timeout < dialTimeout {
		dialTimeout = timeout
	}
	parentCtx := m.stopCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	dialCtx, dialCancel := context.WithTimeout(parentCtx, dialTimeout)
	defer dialCancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "unix", m.adminSock)
	if err != nil {
		return "", fmt.Errorf("connect admin socket %s: %w", m.adminSock, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if !strings.HasSuffix(cmd, "\n") {
		cmd += "\n"
	}
	if _, err := io.WriteString(conn, cmd); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	_, err = io.Copy(&buf, io.LimitReader(conn, maxRuntimeResp+1))
	if err != nil {
		return "", err
	}
	if buf.Len() > maxRuntimeResp {
		return "", fmt.Errorf("runtime response exceeded %d bytes (truncated)", maxRuntimeResp)
	}
	return buf.String(), nil
}

func isValidRuntimeArg(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f || c == ';' || c == '"' || c == '\'' || c == '\\' {
			return false
		}
	}
	return true
}

func runtimeOutputHasFailure(lower string) bool {
	for _, marker := range []string{"error", "can't", "cannot", "failed", "unable", "invalid", "unknown", "missing", "denied", "not found"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func sanitizeRuntimeOutputForFailureCheck(out, certPath, crtListPath string, sniDomains []string) string {
	lower := strings.ToLower(out)
	if p := strings.ToLower(certPath); p != "" {
		lower = strings.ReplaceAll(lower, p, "")
	}
	if p := strings.ToLower(crtListPath); p != "" {
		lower = strings.ReplaceAll(lower, p, "")
	}
	for _, d := range sniDomains {
		if ld := strings.ToLower(d); ld != "" {
			lower = strings.ReplaceAll(lower, ld, "")
		}
	}
	return lower
}

// PushCertZeroReload injects or updates a PEM certificate in HAProxy memory and crt-list with ZERO reload!
// Serialized via m.applyMu so concurrent cert pushes never collide on HAProxy's global ckchs_transaction
// and never commit into a dying worker during a SIGUSR2 reload.
func (m *Manager) PushCertZeroReload(certPath, crtListPath string, pemBytes []byte, sniDomains []string) error {
	if !isValidRuntimeArg(certPath) || !isValidRuntimeArg(crtListPath) {
		return errors.New("invalid runtime cert or crt-list path")
	}
	for _, d := range sniDomains {
		if !isValidRuntimeArg(d) {
			return fmt.Errorf("invalid SNI domain %q for runtime cert push", d)
		}
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	stopped := m.stopped
	m.mu.Unlock()
	if stopped {
		return errors.New("haproxy manager is stopped")
	}

	// Normalize CRLF and strip internal blank lines so the Runtime API heredoc never truncates multi-cert chains.
	rawPEM := strings.ReplaceAll(strings.ReplaceAll(string(pemBytes), "\r\n", "\n"), "\r", "\n")
	var pemLines []string
	for _, l := range strings.Split(rawPEM, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			pemLines = append(pemLines, t)
		}
	}
	cleanPEM := strings.Join(pemLines, "\n")
	if cleanPEM == "" {
		return errors.New("empty PEM payload")
	}

	// Ensure cert slot exists (new ssl cert is idempotent if already present; allow only expected HAProxy success responses).
	newOut, err := m.RuntimeCommand("new ssl cert " + certPath)
	if err != nil {
		return err
	}
	newLower := sanitizeRuntimeOutputForFailureCheck(newOut, certPath, crtListPath, sniDomains)
	alreadyExists := strings.Contains(newLower, "already exists")
	if !alreadyExists && (runtimeOutputHasFailure(newLower) || !strings.Contains(newLower, "new empty certificate store")) {
		return fmt.Errorf("new ssl cert failed: %s", strings.TrimSpace(newOut))
	}

	// Push certificate payload inside transaction
	setCmd := fmt.Sprintf("set ssl cert %s <<\n%s\n\n", certPath, cleanPEM)
	setOut, err := m.RuntimeCommand(setCmd)
	if err != nil {
		_, _ = m.RuntimeCommand("abort ssl cert " + certPath)
		return err
	}
	setLower := sanitizeRuntimeOutputForFailureCheck(setOut, certPath, crtListPath, sniDomains)
	if runtimeOutputHasFailure(setLower) || (!strings.Contains(setLower, "transaction created") && !strings.Contains(setLower, "transaction updated")) {
		_, _ = m.RuntimeCommand("abort ssl cert " + certPath)
		return fmt.Errorf("set ssl cert failed: %s", strings.TrimSpace(setOut))
	}

	commitOut, err := m.RuntimeCommand("commit ssl cert " + certPath)
	if err != nil {
		_, _ = m.RuntimeCommand("abort ssl cert " + certPath)
		return err
	}
	commitLower := sanitizeRuntimeOutputForFailureCheck(commitOut, certPath, crtListPath, sniDomains)
	if runtimeOutputHasFailure(commitLower) || !strings.Contains(commitLower, "success") {
		_, _ = m.RuntimeCommand("abort ssl cert " + certPath)
		return fmt.Errorf("commit ssl cert failed: %s", strings.TrimSpace(commitOut))
	}

	needCrtListAdd := !alreadyExists
	if alreadyExists {
		// Verify runtime crt-list membership in case a previous call committed the cert slot but failed to add it.
		listOut, listErr := m.RuntimeCommand("show ssl crt-list " + crtListPath)
		if listErr != nil {
			return fmt.Errorf("verify runtime crt-list failed: %w", listErr)
		}
		if !strings.Contains(listOut, certPath) {
			needCrtListAdd = true
		}
	}
	if needCrtListAdd {
		line := certPath
		if len(sniDomains) > 0 {
			line += " " + strings.Join(sniDomains, " ")
		}
		addOut, err := m.RuntimeCommand(fmt.Sprintf("add ssl crt-list %s <<\n%s\n\n", crtListPath, line))
		if err != nil {
			return err
		}
		addLower := sanitizeRuntimeOutputForFailureCheck(addOut, certPath, crtListPath, sniDomains)
		alreadyPresent := strings.Contains(addLower, "already exists") || strings.Contains(addLower, "already in")
		if !alreadyPresent && (runtimeOutputHasFailure(addLower) || (!strings.Contains(addLower, "success") && !strings.Contains(addLower, "inserting"))) {
			return fmt.Errorf("add ssl crt-list failed: %s", strings.TrimSpace(addOut))
		}
	}

	return nil
}

func (m *Manager) Status() StatusSnapshot {
	m.mu.Lock()
	snap := StatusSnapshot{
		Running:         m.cmd != nil && m.cmd.Process != nil,
		ActiveWorkerPID: m.activeWorkerPID,
		Version:         m.version,
		StartedAt:       m.startedAt,
		ReloadCount:     m.reloadCount,
		LastReloadAt:    m.lastReloadAt,
		LastError:       m.lastError,
		ConfigHash:      m.lastHash,
	}
	if m.cmd != nil && m.cmd.Process != nil {
		snap.PID = m.cmd.Process.Pid
	}
	m.mu.Unlock()

	if snap.Running {
		if raw, err := m.cachedShowInfo(3 * time.Second); err == nil {
			info := make(map[string]string)
			sc := bufio.NewScanner(strings.NewReader(raw))
			for sc.Scan() {
				parts := strings.SplitN(sc.Text(), ":", 2)
				if len(parts) == 2 {
					k := strings.TrimSpace(parts[0])
					v := strings.TrimSpace(parts[1])
					switch k {
					case "Pid":
						if pid, pErr := strconv.Atoi(v); pErr == nil && pid > 0 {
							snap.ActiveWorkerPID = pid
						}
					case "Version", "Uptime", "CurrConns", "CumConns", "Maxconn", "Nbthread", "Memmax_MB", "PoolAlloc_MB", "Idle_pct", "CurrSslConns", "CumSslConns":
						info[k] = v
					}
				}
			}
			snap.Info = info
			snap.Ready = snap.ReloadCount > 0 && snap.ActiveWorkerPID > 0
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
