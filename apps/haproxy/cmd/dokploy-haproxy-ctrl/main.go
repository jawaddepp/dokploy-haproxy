package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dokploy/dokploy-haproxy/internal/accesslog"
	"github.com/dokploy/dokploy-haproxy/internal/acme"
	"github.com/dokploy/dokploy-haproxy/internal/api"
	"github.com/dokploy/dokploy-haproxy/internal/auth"
	"github.com/dokploy/dokploy-haproxy/internal/cloudflare"
	"github.com/dokploy/dokploy-haproxy/internal/compiler"
	"github.com/dokploy/dokploy-haproxy/internal/config"
	"github.com/dokploy/dokploy-haproxy/internal/docker"
	"github.com/dokploy/dokploy-haproxy/internal/haproxy"
	"github.com/fsnotify/fsnotify"
)

type controller struct {
	mu             sync.RWMutex
	staticPath      string
	dynamicDir      string
	effectiveDynDir string
	tuningPath      string
	luaAuthPath    string
	sniSockPrefix  string
	accessLogPath  string
	haproxyMgr     *haproxy.Manager
	acmeMgr        *acme.Manager
	cfMgr          *cloudflare.Manager
	authSrv        *auth.Server
	apiSrv         *api.Server
	logSink        *accesslog.Sink
	dockerWatch    *docker.Watcher
	dockerCancel   context.CancelFunc
	dockerOpts     docker.Options
	lastGoodStatic     *config.StaticConfig
	lastGoodFileTuning *config.TuningConfig
	currentDyn         *config.DynamicConfig
	currentTune        config.TuningConfig
	warnings           []string
	pendingCertReload  bool
	reconcileCh        chan struct{}
	retryTimerMu   sync.Mutex
	retryTimer     *time.Timer
	retryBackoff   time.Duration
}

func (c *controller) HAProxyStatus() haproxy.StatusSnapshot { return c.haproxyMgr.Status() }
func (c *controller) HAProxyVersion() string                { return c.haproxyMgr.Version() }
func (c *controller) Ready() (bool, string)                 { return c.haproxyMgr.Ready() }
func (c *controller) CurrentConfig() (string, error)        { return c.haproxyMgr.ReadCurrentConfig() }
func (c *controller) CertSummary() api.CertSummary          { return c.acmeMgr.Summary() }
func (c *controller) CloudflareStatus() cloudflare.Status {
	tune := c.CurrentTuning()
	if c.cfMgr == nil {
		return cloudflare.Status{
			Enabled:    tune.CloudflareModeEnabled(),
			OriginLock: tune.CloudflareOriginLockEnabled(),
		}
	}
	return c.cfMgr.Status(tune.CloudflareModeEnabled(), tune.CloudflareOriginLockEnabled())
}

func (c *controller) CurrentDynamic() *config.DynamicConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.currentDyn
}

func (c *controller) CurrentTuning() config.TuningConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.currentTune
}

func (c *controller) Warnings() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.warnings...)
}

func (c *controller) isIgnoredPath(path string) bool {
	base := filepath.Base(path)
	if strings.HasPrefix(base, ".") || base == "access.log" || base == "acme.json" || strings.HasSuffix(base, ".tmp") || strings.HasSuffix(base, ".bak") || strings.HasSuffix(base, ".lock") {
		return true
	}
	c.mu.RLock()
	alPath := c.accessLogPath
	c.mu.RUnlock()
	if alPath != "" && filepath.Clean(path) == filepath.Clean(alPath) {
		return true
	}
	return false
}
func (c *controller) triggerReconcile() {
	select {
	case c.reconcileCh <- struct{}{}:
	default:
	}
}

func (c *controller) scheduleRetry(ctx context.Context) {
	c.retryTimerMu.Lock()
	defer c.retryTimerMu.Unlock()
	if c.retryBackoff == 0 {
		c.retryBackoff = 3 * time.Second
	} else if c.retryBackoff < 30*time.Second {
		c.retryBackoff *= 2
		if c.retryBackoff > 30*time.Second {
			c.retryBackoff = 30 * time.Second
		}
	}
	delay := c.retryBackoff
	if c.retryTimer != nil {
		c.retryTimer.Stop()
	}
	c.retryTimer = time.AfterFunc(delay, func() {
		if ctx.Err() == nil {
			c.triggerReconcile()
		}
	})
}

func (c *controller) resetRetry() {
	c.retryTimerMu.Lock()
	defer c.retryTimerMu.Unlock()
	c.retryBackoff = 0
	if c.retryTimer != nil {
		c.retryTimer.Stop()
		c.retryTimer = nil
	}
}

func (c *controller) effectiveDynamicDir() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.effectiveDynDir != "" {
		return c.effectiveDynDir
	}
	return c.dynamicDir
}

func (c *controller) setWarnings(warnings []string) {
	c.mu.Lock()
	c.warnings = warnings
	c.mu.Unlock()
}

func (c *controller) reconcile(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	var warnings []string

	c.mu.RLock()
	hadPrevStatic := c.lastGoodStatic != nil
	hadPrevTuning := c.lastGoodFileTuning != nil
	prevDyn := c.currentDyn
	c.mu.RUnlock()

	staticCfg, staticErr := config.LoadStaticConfigGuarded(c.staticPath, hadPrevStatic)
	if ctx.Err() != nil {
		return
	}
	if staticErr != nil {
		log.Printf("[ctrl] static config error: %v", staticErr)
		warnings = append(warnings, staticErr.Error())
		c.mu.RLock()
		prevStatic := c.lastGoodStatic
		c.mu.RUnlock()
		if prevStatic != nil {
			staticCfg = prevStatic
		} else {
			staticCfg = &config.StaticConfig{
				EntryPoints: map[string]*config.EntryPoint{
					"web":       {Address: ":80"},
					"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{AdvertisedPort: 443}},
				},
			}
		}
	} else {
		c.mu.Lock()
		c.lastGoodStatic = staticCfg
		c.mu.Unlock()
	}

	// Determine effective dynamic directory
	dynDir := c.dynamicDir
	if staticCfg.Providers != nil && staticCfg.Providers.File != nil && staticCfg.Providers.File.Directory != "" {
		dynDir = staticCfg.Providers.File.Directory
	}
	c.mu.Lock()
	c.effectiveDynDir = dynDir
	c.mu.Unlock()

	// Merge global tuning: defaults -> traefik.yml haproxy block -> haproxy-tuning.yml.
	// Retain only the last-known-good file-level override layer on parse error so fresh edits to
	// traefik.yml's haproxy block still apply cleanly.
	tuning := config.DefaultTuning().Merge(staticCfg.HAProxy)
	var nextFileTuning *config.TuningConfig
	fileTuningOK := false
	fileTuning, tuningErr := config.LoadTuningConfigGuarded(c.tuningPath, hadPrevTuning)
	if tuningErr != nil {
		warnings = append(warnings, tuningErr.Error())
		c.mu.RLock()
		prevFileTuning := c.lastGoodFileTuning
		c.mu.RUnlock()
		if prevFileTuning != nil {
			tuning = tuning.Merge(prevFileTuning)
		}
	} else {
		fileTuningOK = true
		nextFileTuning = fileTuning
		tuning = tuning.Merge(fileTuning)
	}

	// Load file-provider dynamic YAML configs (with per-file fault isolation & last-known-good retention)
	fileRes := config.LoadDynamicDir(dynDir)
	warnings = append(warnings, fileRes.Errors...)
	merged := fileRes.Dynamic

	// Discover Docker & Swarm labels when enabled; dynamically rebuild/stop watcher when options change
	dockerOpts := buildDockerOptions(staticCfg)
	var dockerErrs []string
	if dockerOpts.EnableDocker || dockerOpts.EnableSwarm {
		if c.dockerWatch == nil || c.dockerOpts != dockerOpts {
			if c.dockerCancel != nil {
				c.dockerCancel()
				c.dockerCancel = nil
			}
			wCtx, wCancel := context.WithCancel(ctx)
			c.dockerWatch = docker.NewWatcher(dockerOpts)
			c.dockerCancel = wCancel
			c.dockerOpts = dockerOpts
			go c.dockerWatch.Watch(wCtx, c.triggerReconcile)
		}
		var dockerDyn *config.DynamicConfig
		dockerDyn, dockerErrs = c.dockerWatch.Discover(ctx)
		warnings = append(warnings, dockerErrs...)
		config.MergeDynamic(merged, dockerDyn, "docker")
	} else if c.dockerWatch != nil {
		if c.dockerCancel != nil {
			c.dockerCancel()
			c.dockerCancel = nil
		}
		c.dockerWatch = nil
		c.dockerOpts = docker.Options{}
	}

	// Update access log output file & dynamically ignore its path in filesystem watchers
	if ctx.Err() != nil {
		return
	}
	accessLogPath := ""
	if staticCfg.AccessLog != nil {
		accessLogPath = strings.TrimSpace(staticCfg.AccessLog.FilePath)
	}
	c.mu.Lock()
	c.accessLogPath = accessLogPath
	c.mu.Unlock()
	if err := c.logSink.SetOutputFile(accessLogPath); err != nil {
		warnings = append(warnings, "access log error: "+err.Error())
	}

	// Sync custom & ACME certificates + crt-list.txt
	certsChanged, certErr := c.acmeMgr.SyncStaticAndCustom(staticCfg, merged)
	if certErr != nil {
		log.Printf("[ctrl] certificate sync error: %v", certErr)
		warnings = append(warnings, "cert sync: "+certErr.Error())
	}
	c.mu.Lock()
	if certsChanged {
		c.pendingCertReload = true
	}
	needCertReload := c.pendingCertReload
	c.mu.Unlock()

	if ctx.Err() != nil {
		return
	}

	// Load optional Edge Ghost Mode / Stealth Entry Gate credentials from host-mounted secret files.
	stealthPath, stealthCookie, stealthDrop, stealthWebhooks := loadStealthGateConfig()

	// Keep Cloudflare IP auto-refresher aligned with live tuning state.
	var cfCIDRs []string
	if c.logSink != nil {
		c.logSink.SetRedactedPath(stealthPath)
	}
	if c.cfMgr != nil {
		c.cfMgr.SetEnabled(tuning.CloudflareModeEnabled())
		if tuning.CloudflareModeEnabled() {
			cfCIDRs = c.cfMgr.CIDRs()
		}
	}

	// Compile HAProxy configuration (workers drop privileges to haproxy + chroot auto when running as root)
	runAsRoot := os.Geteuid() == 0
	var nofile syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &nofile); err != nil {
		warnings = append(warnings, "read RLIMIT_NOFILE: "+err.Error())
	}
	compiled, err := compiler.Compile(staticCfg, merged, tuning, compiler.Options{
		NoFileLimit:          nofile.Max,
		AdminSocketPath:      "/var/run/haproxy/admin.sock",
		CrtListPath:          c.acmeMgr.CrtListPath(),
		MapsDir:              "/var/lib/dokploy-haproxy/maps",
		LuaAuthPath:          c.luaAuthPath,
		AuthServerAddr:       "127.0.0.1:9401",
		APIServerAddr:        "127.0.0.1:9402",
		LogSinkAddr:          "127.0.0.1:9514",
		RunUser:              condStr(runAsRoot, "haproxy"),
		RunGroup:             condStr(runAsRoot, "haproxy"),
		ChrootAuto:           runAsRoot,
		SNISocketPrefix:      c.sniSockPrefix,
		ServerStateFile:      "/var/run/haproxy/server-state",
		StealthEntryPath:     stealthPath,
		StealthGateCookie:    stealthCookie,
		StealthDropUnmatched: stealthDrop,
		StealthAllowWebhooks: stealthWebhooks,
		CloudflareCIDRs:      cfCIDRs,
	})
	if err != nil {
		log.Printf("[ctrl] compile error: %v", err)
		warnings = append(warnings, "compile: "+err.Error())
		c.setWarnings(warnings)
		return
	}
	warnings = append(warnings, compiled.Warnings...)

	if ctx.Err() != nil {
		return
	}

	// Jail BasicAuth UsersFile strictly within the configured dynamic directory.
	// Publish the union of previous + new auth middlewares BEFORE HAProxy reloads so in-flight
	// connections on the draining worker never fail with 503 during SIGUSR2; prune/commit or roll back after Apply.
	c.authSrv.SetAllowedUsersDir(dynDir)
	c.authSrv.UpdateMiddlewares(mergeAuthMiddlewareUnion(prevDyn, merged))

	transientErr := staticErr != nil || tuningErr != nil || len(fileRes.Errors) > 0 || len(dockerErrs) > 0 || certErr != nil

	reloaded, applyErr := c.haproxyMgr.Apply(compiled.Config, compiled.Hash, compiled.Maps)
	if applyErr != nil {
		if prevDyn != nil {
			c.authSrv.UpdateMiddlewares(prevDyn)
		}
		log.Printf("[ctrl] HAProxy apply failed (keeping last-known-good config): %v", applyErr)
		warnings = append(warnings, "apply: "+applyErr.Error())
		c.setWarnings(warnings)
		c.scheduleRetry(ctx)
		return
	}
	c.authSrv.UpdateMiddlewares(merged)
	warnings = append(warnings, c.haproxyMgr.ValidationWarnings()...)
	c.setMeta(merged, tuning, nextFileTuning, fileTuningOK, warnings)
	if reloaded {
		c.mu.Lock()
		c.pendingCertReload = false
		c.mu.Unlock()
		log.Printf("[ctrl] HAProxy reloaded (routers=%d mapHosts=%d backends=%d tcp=%d lua=%v hash=%s)",
			compiled.RouterCount, compiled.MapHostCount, compiled.BackendCount, compiled.TCPCount, compiled.UsesLua, compiled.Hash[:12])
		if transientErr {
			c.scheduleRetry(ctx)
		} else {
			c.resetRetry()
		}
	} else if needCertReload {
		// Config hash didn't change, but crt-list or PEM contents changed (or a prior cert reload failed).
		if err := c.haproxyMgr.ForceReload(); err != nil {
			log.Printf("[ctrl] HAProxy cert reload error: %v", err)
			warnings = append(warnings, "cert reload: "+err.Error())
			c.setWarnings(warnings)
			c.scheduleRetry(ctx)
		} else {
			c.mu.Lock()
			c.pendingCertReload = false
			c.mu.Unlock()
			log.Printf("[ctrl] HAProxy hitless-reloaded for updated certificates")
			if transientErr {
				c.scheduleRetry(ctx)
			} else {
				c.resetRetry()
			}
		}
	} else if transientErr {
		// Retry promptly on transient Docker/cert/config read errors instead of waiting 3 minutes for the safety ticker.
		c.scheduleRetry(ctx)
	} else if len(warnings) == 0 {
		c.resetRetry()
	}
}

func (c *controller) setMeta(dyn *config.DynamicConfig, tuning config.TuningConfig, fileTuning *config.TuningConfig, updateFileTuning bool, warnings []string) {
	c.mu.Lock()
	c.currentDyn = dyn
	c.currentTune = tuning
	if updateFileTuning {
		c.lastGoodFileTuning = fileTuning
	}
	c.warnings = warnings
	c.mu.Unlock()
}

func buildDockerOptions(static *config.StaticConfig) docker.Options {
	opts := docker.Options{
		SocketPath:     "/var/run/docker.sock",
		DefaultNetwork: "dokploy-network",
		DockerNetwork:  "dokploy-network",
		SwarmNetwork:   "dokploy-network",
	}
	if static == nil || static.Providers == nil {
		return opts
	}
	if d := static.Providers.Docker; d != nil {
		opts.EnableDocker = true
		if d.Endpoint != "" {
			opts.SocketPath = d.Endpoint
		}
		if d.Network != "" {
			opts.DefaultNetwork = d.Network
			opts.DockerNetwork = d.Network
		}
		if d.ExposedByDefault != nil {
			opts.ExposedByDefault = *d.ExposedByDefault
			opts.DockerExposedByDefault = *d.ExposedByDefault
		}
		if d.DefaultRule != "" {
			opts.DefaultRule = d.DefaultRule
		}
		if d.SwarmMode {
			opts.EnableSwarm = true
			opts.SwarmNetwork = opts.DockerNetwork
			opts.SwarmExposedByDefault = opts.DockerExposedByDefault
		}
	}
	if s := static.Providers.Swarm; s != nil {
		opts.EnableSwarm = true
		if s.Endpoint != "" {
			opts.SocketPath = s.Endpoint
		}
		if s.Network != "" {
			opts.SwarmNetwork = s.Network
			if static.Providers.Docker == nil || static.Providers.Docker.Network == "" {
				opts.DefaultNetwork = s.Network
			}
		}
		if s.ExposedByDefault != nil {
			opts.SwarmExposedByDefault = *s.ExposedByDefault
			if static.Providers.Docker == nil {
				opts.ExposedByDefault = *s.ExposedByDefault
			}
		}
		if s.DefaultRule != "" && opts.DefaultRule == "" {
			opts.DefaultRule = s.DefaultRule
		}
	}
	return opts
}

func watchFilesystem(ctx context.Context, paths []string, isIgnored func(string) bool, onChange func()) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		log.Printf("[ctrl] fsnotify unavailable (%v); relying on periodic reconcile", err)
		return
	}
	defer watcher.Close()

	addRecursive := func(root string) {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			_ = watcher.Add(p)
			return nil
		})
	}

	for _, p := range paths {
		if info, err := os.Stat(p); err == nil {
			if info.IsDir() {
				addRecursive(p)
			} else {
				_ = watcher.Add(filepath.Dir(p))
			}
		} else {
			_ = watcher.Add(filepath.Dir(p))
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-watcher.Events:
			if !ok {
				return
			}
			if isIgnored(evt.Name) {
				continue
			}
			if evt.Has(fsnotify.Create) {
				if info, err := os.Stat(evt.Name); err == nil && info.IsDir() {
					addRecursive(evt.Name)
				}
			}
			if evt.Has(fsnotify.Create) || evt.Has(fsnotify.Write) || evt.Has(fsnotify.Remove) || evt.Has(fsnotify.Rename) {
				onChange()
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			log.Printf("[ctrl] fsnotify error: %v", err)
		}
	}
}

func firstExistingPath(primary, fallback string) string {
	if _, err := os.Stat(primary); err == nil {
		return primary
	}
	if _, err := os.Stat(fallback); err == nil {
		return fallback
	}
	return primary
}

func envOrFirst(fallback string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return fallback
}

func main() {
	defaultStatic := firstExistingPath("/etc/haproxy/haproxy.yml", "/etc/traefik/traefik.yml")
	defaultDynamic := firstExistingPath("/etc/dokploy/haproxy/dynamic", "/etc/dokploy/traefik/dynamic")
	staticPath := flag.String("static-config", envOrFirst(defaultStatic, "HAPROXY_STATIC_CONFIG", "TRAEFIK_STATIC_CONFIG"), "Path to haproxy.yml static config")
	dynamicDir := flag.String("dynamic-dir", envOrFirst(defaultDynamic, "HAPROXY_DYNAMIC_DIR", "TRAEFIK_DYNAMIC_DIR"), "Path to dynamic YAML directory")
	tuningPath := flag.String("tuning-config", envOr("HAPROXY_TUNING_CONFIG", ""), "Path to HAProxy tuning YAML (defaults to <dynamic-dir>/haproxy-tuning.yml)")
	luaAuthPath := flag.String("lua-auth", envOr("HAPROXY_LUA_AUTH", "/usr/local/share/dokploy-haproxy/dokploy_auth.lua"), "Path to HAProxy Lua auth helper")
	haproxyBin := flag.String("haproxy-bin", envOr("HAPROXY_BIN", "haproxy"), "Path to haproxy binary")
	healthcheck := flag.Bool("healthcheck", false, "Run container healthcheck against local control plane and exit")
	printStatus := flag.Bool("status", false, "Print live HAProxy JSON status from local control plane and exit")
	runtimeStdin := flag.Bool("runtime-stdin", false, "Send a HAProxy Runtime API command from stdin to admin.sock and print response")
	flag.Parse()
	if strings.TrimSpace(*tuningPath) == "" {
		*tuningPath = filepath.Join(*dynamicDir, "haproxy-tuning.yml")
	}

	if *healthcheck {
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://127.0.0.1:9402/ready")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *printStatus {
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://127.0.0.1:9402/api/haproxy/status")
		if err != nil {
			os.Exit(1)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		_, _ = io.Copy(os.Stdout, resp.Body)
		os.Exit(0)
	}

	if *runtimeStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1024*1024))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		mgr := haproxy.NewManager(haproxy.ManagerOptions{AdminSock: "/var/run/haproxy/admin.sock"})
		out, err := mgr.RuntimeCommand(string(raw))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(out)
		os.Exit(0)
	}

	log.SetFlags(log.LstdFlags | log.LUTC)
	log.Printf("[ctrl] starting dokploy-haproxy-ctrl (static=%s dynamic=%s)", *staticPath, *dynamicDir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sinkCtx, sinkCancel := context.WithCancel(context.Background())
	defer sinkCancel()

	// Per-boot random token stored strictly in a 0600 root-only file read by Lua before HAProxy drops privileges.
	// Keeps secrets completely out of HAProxy's environment and haproxy.cfg.
	internalToken := generateRandomHex(32)
	if err := os.MkdirAll("/var/run/haproxy", 0o755); err != nil {
		log.Fatalf("[ctrl] mkdir /var/run/haproxy failed: %v", err)
	}
	if err := writeSecretFileAtomic("/var/run/haproxy/internal.token", []byte(internalToken+"\n")); err != nil {
		log.Fatalf("[ctrl] write internal token file failed: %v", err)
	}
	sniPrefix := "dsni_" + generateRandomHex(8)

	hapMgr := haproxy.NewManager(haproxy.ManagerOptions{
		BinaryPath: *haproxyBin,
		ConfigPath: "/var/lib/dokploy-haproxy/haproxy.cfg",
		AdminSock:  "/var/run/haproxy/admin.sock",
		MasterSock: "/var/run/haproxy/master.sock",
	})
	authSrv := auth.NewServerWithToken("127.0.0.1:9401", internalToken)
	authSrv.AllowedUsersDir = *dynamicDir
	logSink := accesslog.NewSink("127.0.0.1:9514")
	ctrl := &controller{
		staticPath:    *staticPath,
		dynamicDir:    *dynamicDir,
		tuningPath:    *tuningPath,
		luaAuthPath:   *luaAuthPath,
		sniSockPrefix: sniPrefix,
		haproxyMgr:    hapMgr,
		authSrv:       authSrv,
		logSink:       logSink,
		reconcileCh:   make(chan struct{}, 1),
	}
	acmeMgr := acme.NewManager(acme.Options{
		CertsDir:       "/var/lib/dokploy-haproxy/certs",
		CrtListPath:    "/var/lib/dokploy-haproxy/crt-list.txt",
		HTTPProvider:   authSrv,
		Pusher:         hapMgr,
		OnReloadNeeded: ctrl.triggerReconcile,
	})
	cfMgr := cloudflare.NewManager(filepath.Join(*dynamicDir, ".cloudflare-ips.json"), ctrl.triggerReconcile)
	ctrl.acmeMgr = acmeMgr
	ctrl.cfMgr = cfMgr
	ctrl.apiSrv = api.NewServer("127.0.0.1:9402", ctrl)

	if err := authSrv.Start(); err != nil {
		log.Fatalf("[ctrl] auth server start failed: %v", err)
	}
	if err := ctrl.apiSrv.Start(); err != nil {
		log.Fatalf("[ctrl] api server start failed: %v", err)
	}
	if err := logSink.Start(sinkCtx); err != nil {
		log.Fatalf("[ctrl] access log sink start failed: %v", err)
	}

	// Initial reconcile boots HAProxy immediately
	ctrl.reconcile(ctx)

	go hapMgr.Supervise(ctx)
	go acmeMgr.RunLoop(ctx)
	go cfMgr.RunLoop(ctx)
	go watchFilesystem(ctx, []string{*staticPath, *dynamicDir, *tuningPath}, ctrl.isIgnoredPath, ctrl.triggerReconcile)
	go pollFilesystemMetadata(ctx, *staticPath, ctrl.effectiveDynamicDir, *tuningPath, ctrl.isIgnoredPath, ctrl.triggerReconcile)

	// Debounced reconciliation loop (250ms debounce with 2s max-wait ceiling) + 3m safety-net reconcile.
	go func() {
		safetyTicker := time.NewTicker(3 * time.Minute)
		defer safetyTicker.Stop()
		debounceTimer := time.NewTimer(time.Hour)
		if !debounceTimer.Stop() {
			<-debounceTimer.C
		}
		defer debounceTimer.Stop()

		pending := false
		var firstPending time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-ctrl.reconcileCh:
				now := time.Now()
				if !pending {
					pending = true
					firstPending = now
					debounceTimer.Reset(250 * time.Millisecond)
				} else if now.Sub(firstPending) >= 2*time.Second {
					// Max-wait ceiling reached: reconcile immediately instead of starving under continuous churn.
					if !debounceTimer.Stop() {
						select {
						case <-debounceTimer.C:
						default:
						}
					}
					pending = false
					ctrl.reconcile(ctx)
				} else {
					if !debounceTimer.Stop() {
						select {
						case <-debounceTimer.C:
						default:
						}
					}
					debounceTimer.Reset(250 * time.Millisecond)
				}
			case <-debounceTimer.C:
				if pending {
					pending = false
					ctrl.reconcile(ctx)
				}
			case <-safetyTicker.C:
				ctrl.reconcile(ctx)
			}
		}
	}()

	// Signal handling: SIGUSR1 reopens access.log (Dokploy log rotation); SIGTERM/SIGINT graceful stop.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGHUP)
	for sig := range sigCh {
		switch sig {
		case syscall.SIGUSR1:
			log.Printf("[ctrl] received SIGUSR1 — reopening access log")
			if err := logSink.Reopen(); err != nil {
				log.Printf("[ctrl] reopen access log error: %v", err)
			}
		case syscall.SIGHUP:
			log.Printf("[ctrl] received SIGHUP — triggering reconcile")
			ctrl.triggerReconcile()
		case syscall.SIGINT, syscall.SIGTERM:
			log.Printf("[ctrl] received %v — shutting down gracefully", sig)
			// 1. Stop new reconciles, watchers, and ACME tasks first.
			cancel()
			// 2. Drain and stop HAProxy while authSrv, apiSrv, and logSink stay alive for in-flight requests.
			hapMgr.Stop()
			// 3. Flush access logs synchronously and gracefully stop internal control-plane HTTP servers.
			sinkCancel()
			logSink.Close()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = authSrv.Shutdown(shutCtx)
			_ = ctrl.apiSrv.Shutdown(shutCtx)
			shutCancel()
			return
		}
	}
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func condStr(cond bool, val string) string {
	if cond {
		return val
	}
	return ""
}

func mergeAuthMiddlewareUnion(prev, next *config.DynamicConfig) *config.DynamicConfig {
	union := config.NewDynamicConfig()
	if prev != nil && prev.HTTP != nil {
		for k, mw := range prev.HTTP.Middlewares {
			if mw != nil {
				union.HTTP.Middlewares[k] = mw
			}
		}
	}
	if next != nil && next.HTTP != nil {
		for k, mw := range next.HTTP.Middlewares {
			if mw != nil {
				union.HTTP.Middlewares[k] = mw
			}
		}
	}
	return union
}

func writeSecretFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".secret-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func generateRandomHex(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())))
		return hex.EncodeToString(sum[:])
	}
	return hex.EncodeToString(b)
}

// pollFilesystemMetadata detects config changes on bind-mounts / VirtioFS / atomic renames where inotify may not fire.
func pollFilesystemMetadata(ctx context.Context, staticPath string, dynamicDirFn func() string, tuningPath string, isIgnored func(string) bool, onChange func()) {
	fingerprint := func() string {
		h := sha256.New()
		var entries []string
		for _, single := range []string{staticPath, tuningPath, stealthEntryPathFile(), stealthAuthSecretFile()} {
			if single == "" {
				continue
			}
			if info, err := os.Stat(single); err == nil {
				entries = append(entries, fmt.Sprintf("%s|%s", single, config.FileIdentity(info)))
			}
		}
		dynDir := dynamicDirFn()
		if dynDir != "" {
			_ = filepath.WalkDir(dynDir, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					// Record directory path presence without its mtime so ignored files (e.g. .tmp, access.log)
					// inside dynamicDir never trigger spurious reconciles on directory mtime churn.
					entries = append(entries, fmt.Sprintf("%s|dir", p))
					return nil
				}
				if isIgnored(p) {
					return nil
				}
				if info, statErr := d.Info(); statErr == nil {
					entries = append(entries, fmt.Sprintf("%s|file|%s", p, config.FileIdentity(info)))
				}
				return nil
			})
		}
		sort.Strings(entries)
		for _, e := range entries {
			_, _ = h.Write([]byte(e))
			_, _ = h.Write([]byte{'\n'})
		}
		return hex.EncodeToString(h.Sum(nil))
	}

	last := fingerprint()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur := fingerprint()
			if cur != last {
				last = cur
				onChange()
			}
		}
	}
}

var validStealthPathRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{8,128}$`)

func stealthEntryPathFile() string {
	if p := strings.TrimSpace(os.Getenv("DOKPLOY_ENTRY_PATH_FILE")); p != "" {
		return p
	}
	return "/etc/dokploy/entry-path"
}

func stealthAuthSecretFile() string {
	if p := strings.TrimSpace(os.Getenv("DOKPLOY_AUTH_SECRET_FILE")); p != "" {
		return p
	}
	return "/etc/dokploy/.better_auth_secret"
}

// loadStealthGateConfig reads the host-mounted secret entry path + Better-Auth secret
// and derives the exact HMAC-SHA256 base64url cookie value expected by Dokploy's entry-gate.ts.
func loadStealthGateConfig() (entryPath, gateCookie string, dropUnmatched, allowWebhooks bool) {
	explicitDrop := strings.ToLower(strings.TrimSpace(os.Getenv("DOKPLOY_STEALTH_DROP")))
	if explicitDrop == "true" || explicitDrop == "1" {
		dropUnmatched = true
	}
	wh := strings.ToLower(strings.TrimSpace(os.Getenv("DOKPLOY_ENTRY_ALLOW_WEBHOOKS")))
	allowWebhooks = wh == "true" || wh == "1"

	rawPath := strings.TrimSpace(os.Getenv("DOKPLOY_ENTRY_PATH"))
	if rawPath == "" {
		if b, err := os.ReadFile(stealthEntryPathFile()); err == nil {
			rawPath = strings.TrimSpace(string(b))
		}
	}
	rawPath = strings.Trim(rawPath, "/")
	if rawPath == "" || !validStealthPathRe.MatchString(rawPath) {
		return "", "", dropUnmatched, allowWebhooks
	}

	rawSecret := strings.TrimSpace(os.Getenv("BETTER_AUTH_SECRET"))
	if rawSecret == "" {
		if b, err := os.ReadFile(stealthAuthSecretFile()); err == nil {
			rawSecret = strings.TrimSpace(string(b))
		}
	}
	if rawSecret == "" {
		return "", "", dropUnmatched, allowWebhooks
	}

	mac := hmac.New(sha256.New, []byte(rawSecret))
	_, _ = mac.Write([]byte("dokploy-entry-gate:v1:" + rawPath))
	gateCookie = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	if explicitDrop != "false" && explicitDrop != "0" {
		dropUnmatched = true
	}
	return rawPath, gateCookie, dropUnmatched, allowWebhooks
}
