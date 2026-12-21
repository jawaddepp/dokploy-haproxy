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
	requireVersion := strings.TrimSpace(os.Getenv("HAPROXY_REQUIRE_VERSION"))
	if requireVersion == "" && os.Getenv("CI") == "true" {
		requireVersion = strings.TrimSpace(os.Getenv("HAPROXY_VERSION"))
		if requireVersion == "" {
			requireVersion = "3.5.1"
		}
	}
	binary, err := exec.LookPath("haproxy")
	if err != nil {
		if requireVersion != "" {
			t.Fatalf("HAProxy %s is required in CI but binary is not on PATH", requireVersion)
		}
		t.Skip("HAProxy is not on PATH")
	}
	out, err := exec.Command(binary, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("haproxy -v: %v: %s", err, out)
	}
	expectedPrefix := "version 3.5.1-"
	if requireVersion != "" {
		expectedPrefix = "version " + requireVersion + "-"
	}
	if !strings.Contains(string(out), expectedPrefix) {
		if requireVersion != "" {
			t.Fatalf("requires HAProxy %s, found %s", requireVersion, out)
		}
		t.Skipf("requires HAProxy 3.5.1, found %s", out)
	}
	t.Setenv("DOKPLOY_ENTRY_PATH", "LocalEntry123")
	t.Setenv("BETTER_AUTH_SECRET", "offline-test-only")
	t.Setenv("DOKPLOY_STEALTH_DROP", "true")
	t.Setenv("DOKPLOY_ENTRY_ALLOW_WEBHOOKS", "true")
	for _, scenario := range []string{"default", "ghost100", "mixed1000", "h2c", "quic", "no-http3", "custom", "small-nofile", "tcp-sni-proxy-dashboard", "ipv6-host", "batch1-hardening", "deep-audit-hardening", "cloudflare-mode", "cloudflare-origin-lock"} {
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
			var staticCfg *config.StaticConfig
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
				tune.TimeoutServer = "120s"
				tune.CustomGlobal = []string{"tune.h2.fe.max-total-streams 100000", "tune.h2.fe.max-rst-at-once 24", "tune.quic.max-frame-loss 10", "tune.quic.frontend.max-idle-timeout 90s", "tune.quic.fe.tx.udp-gso off", "tune.stick-counters 2"}
				tune.CustomDefaults = []string{"timeout queue 8s", "http-reuse safe", "COMPRESSION TYPE text/html application/json"}
			case "small-nofile":
				opts.NoFileLimit = 1024
				tune.MaxConn = 100
			case "tcp-sni-proxy-dashboard":
				staticCfg = &config.StaticConfig{
					EntryPoints: map[string]*config.EntryPoint{
						"web":       {Address: ":80", ProxyProtocol: &config.ProxyProtocolCfg{TrustedIPs: []string{"198.51.100.1"}}},
						"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{AdvertisedPort: 443}},
						"pg":        {Address: ":5432"},
					},
					API: &config.APIConfig{Insecure: true},
				}
				dyn.HTTP.Routers["app"] = &config.HTTPRouter{Rule: "Host(\"app.test\")", Service: "ping@internal", EntryPoints: []string{"web", "websecure"}}
				dyn.TCP.Services["sni"] = &config.TCPService{LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "127.0.0.1:8443"}}}}
				dyn.TCP.Routers["sni"] = &config.TCPRouter{EntryPoints: []string{"websecure"}, Rule: "HostSNI(\"sni.test\")", Service: "sni", TLS: &config.TCPRouterTLS{Passthrough: true}}
				dyn.TCP.Services["pg"] = &config.TCPService{LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "127.0.0.1:5432"}}}}
				dyn.TCP.Routers["pg"] = &config.TCPRouter{EntryPoints: []string{"pg"}, Rule: "HostSNI(\"*\")", Service: "pg"}
			case "ipv6-host":
				dyn.HTTP.Routers["v6"] = &config.HTTPRouter{Rule: "Host(\"[2001:db8::1]\")", Service: "ping@internal", EntryPoints: []string{"web"}}
			case "batch1-hardening":
				staticCfg = &config.StaticConfig{
					EntryPoints: map[string]*config.EntryPoint{
						"web": {Address: ":80"},
						"websecure": {
							Address:       ":443",
							HTTP3:         &config.EntryPointHTTP3{AdvertisedPort: 443},
							ProxyProtocol: &config.ProxyProtocolCfg{TrustedIPs: []string{"198.51.100.1"}},
						},
						"pg": {
							Address:       ":5432",
							ProxyProtocol: &config.ProxyProtocolCfg{TrustedIPs: []string{"198.51.100.1"}},
						},
					},
				}
				passHost := false
				cidrs := make([]string, 60)
				for i := range cidrs {
					cidrs[i] = fmt.Sprintf("10.1.%d.0/24", i)
				}
				dyn.HTTP.Middlewares["strip-api-v2"] = &config.HTTPMiddleware{StripPrefix: &config.StripPrefixMW{Prefixes: []string{"/api", "/v2"}}}
				dyn.HTTP.Middlewares["strip-twice"] = &config.HTTPMiddleware{Chain: &config.ChainMW{Middlewares: []string{"strip-api-v2", "strip-api-v2"}}}
				dyn.HTTP.Middlewares["allow60"] = &config.HTTPMiddleware{IPAllowList: &config.IPAllowListMW{SourceRange: cidrs}}
				dyn.HTTP.Middlewares["redir8443"] = &config.HTTPMiddleware{RedirectScheme: &config.RedirectSchemeMW{Scheme: "https", Port: "8443", Permanent: true}}
				dyn.HTTP.Services["multi"] = &config.HTTPService{
					LoadBalancer: &config.HTTPLoadBalancer{
						PassHostHeader: &passHost,
						Sticky:         &config.StickyConfig{Cookie: &config.StickyCookie{Name: "SESSION"}},
						Servers: []config.HTTPServer{
							{URL: "http://127.0.0.1:9991"},
							{URL: "http://127.0.0.2:9991"},
						},
					},
				}
				dyn.HTTP.Routers["multi-web"] = &config.HTTPRouter{
					Rule: "Host(\"multi.test\")", EntryPoints: []string{"web"}, Middlewares: []string{"strip-twice", "allow60"}, Service: "multi",
				}
				dyn.HTTP.Routers["multi-tls"] = &config.HTTPRouter{
					Rule: "Host(\"multi.test\")", EntryPoints: []string{"websecure"}, Middlewares: []string{"redir8443"}, Service: "multi", TLS: &config.RouterTLS{},
				}
				bigIPs := make([]string, 65)
				for i := range bigIPs {
					bigIPs[i] = fmt.Sprintf("`10.9.%d.1`", i)
				}
				bigOR := make([]string, 35)
				for i := range bigOR {
					bigOR[i] = fmt.Sprintf("PathRegexp(`^/route%d/`)", i)
				}
				dyn.HTTP.Routers["big-acl"] = &config.HTTPRouter{
					Rule: fmt.Sprintf("ClientIP(%s)", strings.Join(bigIPs, ", ")), EntryPoints: []string{"web"}, Service: "ping@internal",
				}
				dyn.HTTP.Routers["big-or"] = &config.HTTPRouter{
					Rule: strings.Join(bigOR, " || "), EntryPoints: []string{"web"}, Service: "ping@internal",
				}
				dyn.TCP.Services["sni"] = &config.TCPService{LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "127.0.0.1:8443"}}}}
				dyn.TCP.Routers["sni"] = &config.TCPRouter{EntryPoints: []string{"websecure"}, Rule: "HostSNI(\"sni.test\")", Service: "sni", TLS: &config.TCPRouterTLS{Passthrough: true}}
				dyn.TCP.Services["pg"] = &config.TCPService{LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "127.0.0.1:5432"}}}}
				dyn.TCP.Routers["pg"] = &config.TCPRouter{EntryPoints: []string{"pg"}, Rule: "HostSNI(\"*\")", Service: "pg"}
			case "deep-audit-hardening":
				opts.StealthEntryPath, opts.StealthGateCookie, opts.StealthDropUnmatched, opts.StealthAllowWebhooks = loadStealthGateConfig()
				passHost := false
				dyn.HTTP.Services["dokploy-service-app@file"] = &config.HTTPService{
					Provider:     "file",
					LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:3000"}}},
				}
				dyn.HTTP.Routers["dokploy-router-app@file"] = &config.HTTPRouter{
					Provider: "file", Rule: "Host(`panel.test`)", EntryPoints: []string{"web", "websecure"}, Service: "dokploy-service-app",
				}
				dyn.HTTP.Services["multi@file"] = &config.HTTPService{
					Provider: "file",
					LoadBalancer: &config.HTTPLoadBalancer{
						PassHostHeader: &passHost,
						Servers:        []config.HTTPServer{{URL: "http://127.0.0.1:9991"}, {URL: "http://127.0.0.2:9992"}},
					},
				}
				dyn.HTTP.Middlewares["all-excl@file"] = &config.HTTPMiddleware{
					Provider: "file",
					Compress: &config.CompressMW{ExcludedContentTypes: []string{
						"text/html", "text/plain", "text/css", "text/javascript", "text/xml",
						"application/javascript", "application/x-javascript", "application/json",
						"application/xml", "application/rss+xml", "application/atom+xml",
						"application/wasm", "image/svg+xml", "font/ttf", "font/otf",
						"application/vnd.ms-fontobject",
					}},
				}
				dyn.HTTP.Middlewares["cors-sec@file"] = &config.HTTPMiddleware{
					Provider: "file",
					Headers: &config.HeadersMW{
						SSLRedirect:                  true,
						STSSeconds:                   31536000,
						AccessControlAllowOriginList: []string{"https://app.test"},
						AccessControlAllowMethods:    []string{"GET", "POST"},
					},
				}
				dyn.HTTP.Middlewares["spr@file"] = &config.HTTPMiddleware{
					Provider:         "file",
					StripPrefixRegex: &config.StripPrefixRegexMW{Regex: []string{"/v(1|2)/{id:[0-9]{1,4}}", "/api"}},
				}
				dyn.HTTP.Middlewares["buf@file"] = &config.HTTPMiddleware{
					Provider:  "file",
					Buffering: &config.BufferingMW{MaxRequestBodyBytes: 8192},
				}
				dyn.HTTP.Middlewares["rl@file"] = &config.HTTPMiddleware{
					Provider:  "file",
					RateLimit: &config.RateLimitMW{Average: 50, Burst: 100, Period: "1s"},
				}
				dyn.HTTP.Middlewares["inflight@file"] = &config.HTTPMiddleware{
					Provider:    "file",
					InFlightReq: &config.InFlightReqMW{Amount: 20},
				}
				dyn.HTTP.Routers["app@file"] = &config.HTTPRouter{
					Provider: "file", Rule: "Host(`app.test`)", EntryPoints: []string{"web", "websecure"},
					Service:     "multi",
					Middlewares: []string{"all-excl", "cors-sec", "spr", "buf", "rl", "inflight"},
				}
				dyn.HTTP.Services["docker-svc@docker"] = &config.HTTPService{
					Provider:     "docker",
					LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:9993"}}},
				}
				dyn.HTTP.Routers["docker-catchall@docker"] = &config.HTTPRouter{
					Provider: "docker", Rule: "PathPrefix(`/public`)", EntryPoints: []string{"web"}, Service: "docker-svc",
				}
			case "cloudflare-mode", "cloudflare-origin-lock":
				opts.StealthEntryPath, opts.StealthGateCookie, opts.StealthDropUnmatched, opts.StealthAllowWebhooks = loadStealthGateConfig()
				tune.CloudflareMode = config.BoolPtr(true)
				tune.CloudflareOriginLock = config.BoolPtr(scenario == "cloudflare-origin-lock")
				tune.TrustedProxies = []string{"198.51.100.10"}
				staticCfg = &config.StaticConfig{
					EntryPoints: map[string]*config.EntryPoint{
						"web":       {Address: ":80"},
						"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{AdvertisedPort: 443}},
					},
					AccessLog: &config.AccessLogConfig{FilePath: "/tmp/access.log"},
				}
				dyn.HTTP.Middlewares["redirect-to-https@file"] = &config.HTTPMiddleware{
					Provider:       "file",
					RedirectScheme: &config.RedirectSchemeMW{Scheme: "https", Permanent: true},
				}
				dyn.HTTP.Services["dokploy-entry-service@file"] = &config.HTTPService{
					Provider:     "file",
					LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:3000"}}},
				}
				dyn.HTTP.Routers["dokploy-ip-entry@file"] = &config.HTTPRouter{
					Provider: "file", Rule: "Host(`187.126.31.113`)", EntryPoints: []string{"web"}, Service: "dokploy-entry-service",
				}
				dyn.HTTP.Services["cf-app@file"] = &config.HTTPService{
					Provider:     "file",
					LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:4210"}}},
				}
				dyn.HTTP.Routers["cf-app-web@file"] = &config.HTTPRouter{
					Provider: "file", Rule: "Host(`app.cf-example.com`)", EntryPoints: []string{"web"}, Middlewares: []string{"redirect-to-https"}, Service: "cf-app",
				}
				dyn.HTTP.Routers["cf-app-tls@file"] = &config.HTTPRouter{
					Provider: "file", Rule: "Host(`app.cf-example.com`)", EntryPoints: []string{"websecure"}, Service: "cf-app", TLS: &config.RouterTLS{CertResolver: "letsencrypt"},
				}
				if scenario == "cloudflare-origin-lock" {
					// Also verify SNI passthrough multiplex + Origin Lock passes HAProxy 3.5.1 -dW.
					dyn.TCP.Services["sni@file"] = &config.TCPService{Provider: "file", LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "127.0.0.1:8443"}}}}
					dyn.TCP.Routers["sni@file"] = &config.TCPRouter{Provider: "file", EntryPoints: []string{"websecure"}, Rule: "HostSNI(`sni.cf-example.com`)", Service: "sni", TLS: &config.TCPRouterTLS{Passthrough: true}}
				}
			}
			res, err := compiler.Compile(staticCfg, dyn, tune, opts)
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

func TestMalformedTuningFileRetainsOnlyFileOverrideLayer(t *testing.T) {
	dir := t.TempDir()
	staticPath := filepath.Join(dir, "traefik.yml")
	tuningPath := filepath.Join(dir, "haproxy-tuning.yml")
	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(staticPath, "haproxy:\n  maxconn: 3456\n  maxConnPerIP: 444\n")
	write(tuningPath, "connRatePerIP: 555\n")

	st1, err := config.LoadStaticConfig(staticPath)
	if err != nil {
		t.Fatal(err)
	}
	ft1, err := config.LoadTuningConfig(tuningPath)
	if err != nil {
		t.Fatal(err)
	}
	c := &controller{}
	c.setMeta(config.NewDynamicConfig(), config.DefaultTuning().Merge(st1.HAProxy).Merge(ft1), ft1, true, nil)

	// Static config updates while haproxy-tuning.yml becomes malformed.
	write(staticPath, "haproxy:\n  maxconn: 6543\n  maxConnPerIP: 777\n")
	write(tuningPath, "trustedProxies: [\n")
	st2, err := config.LoadStaticConfig(staticPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadTuningConfig(tuningPath); err == nil {
		t.Fatal("expected malformed tuning error")
	}
	merged := config.DefaultTuning().Merge(st2.HAProxy).Merge(c.lastGoodFileTuning)
	if merged.MaxConn != 6543 || *merged.MaxConnPerIP != 777 || *merged.ConnRatePerIP != 555 {
		t.Fatalf("expected fresh static edits + retained file override, got maxconn=%d maxConnPerIP=%d connRatePerIP=%d",
			merged.MaxConn, *merged.MaxConnPerIP, *merged.ConnRatePerIP)
	}
}
