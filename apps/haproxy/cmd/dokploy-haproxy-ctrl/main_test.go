package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokploy/dokploy-haproxy/internal/acme"
	"github.com/dokploy/dokploy-haproxy/internal/compiler"
	"github.com/dokploy/dokploy-haproxy/internal/config"
)

// This test can be cross-compiled with go test -c and run inside the pinned
// HAProxy image. It uses a local fallback certificate and no external services.
func TestHAProxy351(t *testing.T) {
	binary, err := exec.LookPath("haproxy")
	if err != nil {
		t.Skip("HAProxy is not on PATH")
	}
	out, err := exec.Command(binary, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("haproxy -v: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "version 3.5.1-") {
		t.Skipf("requires HAProxy 3.5.1, found %s", out)
	}
	t.Setenv("DOKPLOY_ENTRY_PATH", "LocalEntry123")
	t.Setenv("BETTER_AUTH_SECRET", "offline-test-only")
	t.Setenv("DOKPLOY_STEALTH_DROP", "true")
	t.Setenv("DOKPLOY_ENTRY_ALLOW_WEBHOOKS", "true")
	for _, scenario := range []string{"default", "ghost100", "mixed1000", "h2c", "quic", "no-http3", "custom", "small-nofile"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			certs := acme.NewManager(acme.Options{CertsDir: filepath.Join(dir, "certs"), CrtListPath: filepath.Join(dir, "crt-list.txt")})
			dyn := config.NewDynamicConfig()
			if _, err := certs.SyncStaticAndCustom(&config.StaticConfig{}, dyn); err != nil {
				t.Fatal(err)
			}
			crtList, err := os.ReadFile(certs.CrtListPath())
			if err != nil || !strings.Contains(string(crtList), "default.pem default.invalid") {
				t.Fatalf("fallback certificate not pinned: %v %s", err, crtList)
			}
			opts := compiler.Options{CrtListPath: certs.CrtListPath(), MapsDir: dir, AdminSocketPath: filepath.Join(dir, "admin.sock")}
			tune := config.DefaultTuning()
			switch scenario {
			case "ghost100", "mixed1000":
				n := 1000
				if scenario == "ghost100" {
					opts.StealthEntryPath, opts.StealthGateCookie, opts.StealthDropUnmatched, opts.StealthAllowWebhooks = loadStealthGateConfig()
					if opts.StealthGateCookie == "" || !opts.StealthDropUnmatched || !opts.StealthAllowWebhooks {
						t.Fatal("missing entry gate")
					}
					dyn.HTTP.Services["dokploy-entry-service"] = &config.HTTPService{LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:3000"}}}}
					dyn.HTTP.Routers["panel"] = &config.HTTPRouter{Rule: "Host(\"panel.test\")", Service: "dokploy-entry-service", EntryPoints: []string{"web", "websecure"}}
					n = 100
				}
				for i := range n {
					rule := fmt.Sprintf("Host(\"app%04d.test\")", i)
					if scenario == "mixed1000" {
						matcher := "PathPrefix"
						if i%3 == 0 {
							matcher = "Path"
						}
						rule += fmt.Sprintf(" && %s(\"/v%d\")", matcher, i)
					}
					dyn.HTTP.Routers[fmt.Sprintf("app%d", i)] = &config.HTTPRouter{Rule: rule, Service: "ping@internal", EntryPoints: []string{"web", "websecure"}}
				}
			case "h2c", "quic":
				dyn.HTTP.Services["app"] = &config.HTTPService{LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "h2c://127.0.0.1:9000"}}}}
				dyn.HTTP.Routers["app"] = &config.HTTPRouter{Rule: "Host(\"app.test\")", Service: "app", EntryPoints: []string{"websecure"}, HAProxy: &config.RouterTune{RateLimitRate: 200}}
				tune.TrustedProxies = []string{"192.0.2.1", "2001:db8::/32"}
				tune.HTTP3 = config.BoolPtr(scenario == "quic")
			case "no-http3":
				tune.HTTP3 = config.BoolPtr(false)
				tune.EnableFloodProtection = config.BoolPtr(false)
			case "custom":
				tune.CustomGlobal = []string{"tune.h2.fe.max-total-streams 100000", "tune.h2.fe.max-rst-at-once 24", "tune.quic.max-frame-loss 10", "tune.quic.frontend.max-idle-timeout 90s", "tune.quic.fe.tx.udp-gso off", "tune.stick-counters 2"}
				tune.CustomDefaults = []string{"timeout queue 8s", "http-reuse safe"}
			case "small-nofile":
				opts.NoFileLimit = 32768
			}
			res, err := compiler.Compile(nil, dyn, tune, opts)
			if err != nil {
				t.Fatal(err)
			}
			if scenario != "small-nofile" && len(res.Warnings) > 0 {
				t.Fatal(res.Warnings)
			}
			for file, content := range res.Maps {
				if err := os.WriteFile(file, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := filepath.Join(dir, "haproxy.cfg")
			if err := os.WriteFile(cfg, []byte(res.Config), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(binary, "-c", "-dW", "-f", cfg).CombinedOutput()
			if err != nil || strings.Contains(string(out), "[WARNING]") || strings.Contains(string(out), "[ALERT]") {
				t.Fatalf("haproxy -c -dW: %v: %s", err, out)
			}
		})
	}
}
