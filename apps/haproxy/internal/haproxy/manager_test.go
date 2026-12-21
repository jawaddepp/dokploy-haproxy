package haproxy

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startFakeAdminSocket(t *testing.T, sockPath string, workerPID *atomic.Int64, serverStateResp *atomic.Value) func() {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 512)
				n, _ := c.Read(buf)
				cmd := strings.TrimSpace(string(buf[:n]))
				if cmd == "show info" {
					pid := workerPID.Load()
					if pid > 0 {
						_, _ = fmt.Fprintf(c, "Version: 3.5.1\nPid: %d\nCurrConns: 0\n", pid)
					}
					return
				}
				if cmd == "show servers state" {
					if v := serverStateResp.Load(); v != nil {
						_, _ = c.Write([]byte(v.(string)))
					}
				}
			}(conn)
		}
	}()
	return func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}
}

func TestReadyFalseWhenNotRunningOrNoAdminSocket(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(ManagerOptions{
		BinaryPath:  "/nonexistent/haproxy-bin",
		ConfigPath:  filepath.Join(dir, "haproxy.cfg"),
		AdminSock:   filepath.Join(dir, "admin.sock"),
		MasterSock:  filepath.Join(dir, "master.sock"),
		ServerState: filepath.Join(dir, "server-state"),
	})
	if ok, reason := mgr.Ready(); ok || reason == "" {
		t.Fatalf("expected Ready()=false when haproxy is not running, got ok=%v reason=%q", ok, reason)
	}
}

func TestApplyRollsBackWhenReplacementWorkerFailsToActivate(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "admin.sock")
	cfgPath := filepath.Join(dir, "haproxy.cfg")
	mapsDir := filepath.Join(dir, "maps")
	statePath := filepath.Join(dir, "server-state")
	fakeBin := filepath.Join(dir, "fake-haproxy.sh")

	// Fake HAProxy binary: `-c` succeeds (and emits a sample warning to confirm warning capture without blocking);
	// `-W` sleeps until killed and ignores SIGUSR2 (simulating failed replacement worker).
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "-c" ]; then
    case " $* " in
      *" -dW "*) echo "runtime apply must not pass -dW"; exit 1 ;;
      *) echo "[WARNING] (1) : sample runtime warning"; exit 0 ;;
    esac
  fi
  if [ "$arg" = "-v" ]; then
    echo "HAProxy version 3.5.1-test"
    exit 0
  fi
done
trap '' USR2
trap 'exit 0' TERM INT USR1
while true; do sleep 1; done
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake haproxy: %v", err)
	}

	var workerPID atomic.Int64
	workerPID.Store(101)
	var stateResp atomic.Value
	stateResp.Store("1\n# be_id be_name\n")

	mgr := NewManager(ManagerOptions{
		BinaryPath:  fakeBin,
		ConfigPath:  cfgPath,
		MapsDir:     mapsDir,
		AdminSock:   sockPath,
		MasterSock:  filepath.Join(dir, "master.sock"),
		ServerState: statePath,
	})
	defer mgr.Stop()

	if err := mgr.Validate("global\n"); err != nil {
		t.Fatalf("expected strict validation: %v", err)
	}

	// startLocked() removes any stale admin.sock before starting HAProxy; start the fake admin socket right after.
	var stopSock func()
	doneBind := make(chan struct{})
	go func() {
		time.Sleep(150 * time.Millisecond)
		stopSock = startFakeAdminSocket(t, sockPath, &workerPID, &stateResp)
		close(doneBind)
	}()

	map1 := filepath.Join(mapsDir, "fe_web.map")
	// Initial Apply succeeds (cold start confirms PID 101).
	reloaded, err := mgr.Apply("cfg-v1", "hash-v1", map[string]string{map1: "a.test be_a\n"})
	<-doneBind
	defer func() {
		if stopSock != nil {
			stopSock()
		}
	}()
	if err != nil || !reloaded {
		t.Fatalf("initial Apply failed: reloaded=%v err=%v", reloaded, err)
	}
	if warns := mgr.ValidationWarnings(); len(warns) != 1 || !strings.Contains(warns[0], "sample runtime warning") {
		t.Fatalf("expected runtime warning captured without blocking Apply, got %v", warns)
	}
	if ok, reason := mgr.Ready(); !ok {
		t.Fatalf("expected Ready()=true after initial apply, got reason=%q", reason)
	}

	// Second Apply: fake HAProxy ignores SIGUSR2 so workerPID stays 101 -> MUST fail, rollback config & map, and keep lastHash=hash-v1!
	reloaded2, err2 := mgr.Apply("cfg-v2-broken", "hash-v2", map[string]string{map1: "b.test be_b\n"})
	if err2 == nil || reloaded2 {
		t.Fatalf("expected failed reload when worker PID does not change, got reloaded=%v err=%v", reloaded2, err2)
	}
	st := mgr.Status()
	if st.ConfigHash != "hash-v1" {
		t.Fatalf("expected ConfigHash to remain hash-v1 after failed reload, got %q", st.ConfigHash)
	}
	if st.ReloadCount != 1 {
		t.Fatalf("expected ReloadCount to remain 1, got %d", st.ReloadCount)
	}
	if st.LastError == "" {
		t.Fatalf("expected non-empty LastError after failed reload")
	}
	diskCfg, _ := os.ReadFile(cfgPath)
	if string(diskCfg) != "cfg-v1" {
		t.Fatalf("expected on-disk config rolled back to cfg-v1, got %q", string(diskCfg))
	}
	diskMap, _ := os.ReadFile(map1)
	if string(diskMap) != "a.test be_a\n" {
		t.Fatalf("expected on-disk map rolled back to v1, got %q", string(diskMap))
	}

	// Third Apply with SAME hash-v2: once worker PID advances to 202, retry MUST execute and succeed!
	go func() {
		time.Sleep(200 * time.Millisecond)
		workerPID.Store(202)
	}()
	reloaded3, err3 := mgr.Apply("cfg-v2-fixed", "hash-v2", map[string]string{map1: "b.test be_b\n"})
	if err3 != nil || !reloaded3 {
		t.Fatalf("expected retry Apply with hash-v2 to succeed once worker activates: reloaded=%v err=%v", reloaded3, err3)
	}
	st3 := mgr.Status()
	if st3.ConfigHash != "hash-v2" || st3.ReloadCount != 2 || st3.ActiveWorkerPID != 202 {
		t.Fatalf("unexpected status after successful retry: %+v", st3)
	}
}

func TestDumpServerStateRejectsInvalidHeader(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "admin.sock")
	statePath := filepath.Join(dir, "server-state")
	if err := os.WriteFile(statePath, []byte("1\nvalid-existing-state\n"), 0o600); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	var workerPID atomic.Int64
	workerPID.Store(101)
	var stateResp atomic.Value
	stateResp.Store("CORRUPT RESPONSE WITHOUT VERSION HEADER\n")
	stopSock := startFakeAdminSocket(t, sockPath, &workerPID, &stateResp)
	defer stopSock()

	mgr := NewManager(ManagerOptions{
		AdminSock:   sockPath,
		ServerState: statePath,
	})
	// Simulate running cmd pointer for dumpServerState check so it actually queries the admin socket.
	mgr.cmd = &exec.Cmd{}
	mgr.dumpServerState()
	got, _ := os.ReadFile(statePath)
	if string(got) != "1\nvalid-existing-state\n" {
		t.Fatalf("expected valid existing state preserved, got %q", string(got))
	}
}
