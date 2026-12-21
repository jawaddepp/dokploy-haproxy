package compiler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dokploy/dokploy-haproxy/internal/config"
)

func requireDirectives(t *testing.T, cfg string, directives ...string) {
	t.Helper()
	for _, d := range directives {
		if !strings.Contains(cfg, d) {
			t.Errorf("missing %q", d)
		}
	}
}

func streamingService() *config.DynamicConfig {
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Services["api"] = &config.HTTPService{LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "h2c://127.0.0.1:9000"}}}}
	dyn.HTTP.Routers["api"] = &config.HTTPRouter{Rule: "Host(\"api.test\")", Service: "api"}
	return dyn
}

func TestProtocolAndPoolingDefaults(t *testing.T) {
	dyn := streamingService()
	res := compileRoutes(t, nil, dyn, config.TuningConfig{}, Options{})
	if len(res.Warnings) != 0 || res.UsesLua {
		t.Fatalf("unexpected warnings or Lua: %v", res.Warnings)
	}
	requireDirectives(t, res.Config,
		"ssl-default-bind-curves X25519:prime256v1:secp384r1", "ssl-default-server-curves X25519:prime256v1:secp384r1",
		"ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
		"ssl-skip-self-issued-ca", "tune.ssl.maxrecord 1370",
		"tune.h1.zero-copy-fwd-recv on", "tune.h1.zero-copy-fwd-send on", "tune.h2.zero-copy-fwd-send on",
		"tune.h2.fe.initial-window-size 262144", "tune.h2.be.initial-window-size 1048576",
		"tune.h2.fe.max-concurrent-streams 100", "tune.h2.be.max-concurrent-streams 64",
		"tune.h2.fe.glitches-threshold 100", "tune.h2.be.glitches-threshold 100", "tune.h2.be.max-frames-at-once 128", "tune.h2.fe.max-rst-at-once 32", "tune.h2.fe.max-frames-at-once 128",
		"tune.quic.zero-copy-fwd-send on", "tune.quic.fe.max-idle-timeout 60s", "tune.quic.fe.stream.max-concurrent 100",
		"tune.quic.fe.sec.glitches-threshold 100", "tune.quic.fe.sec.retry-threshold 128",
		"tune.quic.sec.stateless-reset-rate 100", "tune.quic.fe.tx.pacing on", "tune.quic.fe.tx.udp-gso on", "alpn h3 quic-cc-algo bbr",
		"option tcp-smart-accept", "option tcp-smart-connect", "option contstats", "option dontlognull", "option splice-auto", "http-reuse safe",
		"default-server pool-max-conn 128 pool-low-conn 0 pool-purge-delay 2s http-hardening dokploy",
		"mworker-max-reloads 10",
		"timeout http-request 10s", "timeout http-keep-alive 10s", "timeout client-fin 5s", "timeout server-fin 5s", "timeout queue 5s", "timeout tarpit 2s",
		"http-hardening dokploy from untrusted", "reject-duplicate-host-header on", "delete-underscore-in-header-name off", "delete-underscore-in-trailer-name off",
		"http-request del-header Proxy\n", "server s0 127.0.0.1:9000 proto h2 maxconn 8192",
		"quic-initial dgram-drop if !edge_exempt { src,ipmask(32,64),table_conn_cur(be_edge_limits) ge 1024 }",
		"quic-initial dgram-drop if !edge_exempt { src,ipmask(32,64),table_conn_rate(be_edge_limits) ge 3000 }",
		"http-request set-timeout client 1h if { req.hdr(Content-Type) -m beg -i application/grpc }",
		"set-timeout server 1h", "text/event-stream", "application/grpc")
	for _, bad := range []string{"accept-invalid-http", "normalize-uri", "del-header Origin", "del-header Cookie", "del-header Sec-Fetch-Site", "del-header Set-Cookie", "lua-load"} {
		if strings.Contains(res.Config, bad) {
			t.Errorf("unexpected %q", bad)
		}
	}

	dyn.HTTP.Services["api"].HAProxy = &config.ServiceTune{TimeoutServer: "90s"}
	cfg := compileRoutes(t, webEntryPoint(), dyn, config.TuningConfig{}, Options{}).Config
	requireDirectives(t, cfg, "timeout server 90s", "set-timeout server 1h if { req.hdr(Accept) -m sub text/event-stream }\n")
	dyn.HTTP.Services["api"].HAProxy = &config.ServiceTune{MaxConn: 55, TimeoutServer: "90s", TimeoutTunnel: "2h"}
	res = compileRoutes(t, nil, dyn, config.TuningConfig{HTTP3: config.BoolPtr(false), MaxServerConn: config.IntPtr(12)}, Options{})
	requireDirectives(t, res.Config, "proto h2 maxconn 55", "timeout server 90s", "set-timeout server 2h")
	for _, bad := range []string{"tune.quic.", "alpn h3", "alt-svc", "quic4@"} {
		if strings.Contains(res.Config, bad) {
			t.Errorf("HTTP/3 disabled but found %q", bad)
		}
	}
}

func TestEdgeAndRouteCountersAreIndependent(t *testing.T) {
	st := webEntryPoint()
	st.EntryPoints["web"].ForwardedHeaders = &config.ForwardedHeadersCfg{TrustedIPs: []string{"192.0.2.0/24"}}
	st.EntryPoints["web"].ProxyProtocol = &config.ProxyProtocolCfg{TrustedIPs: []string{"198.51.100.1"}}
	dyn := streamingService()
	dyn.HTTP.Routers["api"].HAProxy = &config.RouterTune{RateLimitRate: 22}
	tune := config.TuningConfig{TrustedProxies: []string{"203.0.113.1", "2001:db8::/32"}}
	cfg := compileRoutes(t, st, dyn, tune, Options{}).Config
	requireDirectives(t, cfg,
		"stick-table type ipv6 size 100000 expire 30s store conn_cur,conn_rate(10s),http_req_rate(10s),http_err_rate(10s)",
		"acl edge_exempt src 127.0.0.0/8 ::1 203.0.113.1 2001:db8::/32 192.0.2.0/24\n",
		"acl trusted_fwd_proxy src 192.0.2.0/24\n", "acl trusted_proxy_protocol fc_src 198.51.100.1\n",
		"tcp-request session track-sc1 src,ipmask(32,64) table be_edge_limits unless edge_exempt",
		"tcp-request session silent-drop if { sc_conn_cur(1) gt 1024 } || { sc_conn_rate(1) gt 3000 }",
		"http-request return status 429 content-type text/plain string \"429 Too Many Requests\\n\" if { sc_http_req_rate(1) gt 20000 } || { sc_http_err_rate(1) ge 2000 }",
		"http-request track-sc0 src,ipmask(32,64)", "sc_http_req_rate(0) gt 22")
	if strings.Contains(cfg, "acl edge_exempt src 127.0.0.0/8 ::1 203.0.113.1 2001:db8::/32 192.0.2.0/24 198.51.100.1") {
		t.Fatal("ProxyProtocol.TrustedIPs must not be auto-exempted at session stage where src is the decoded client")
	}
	if strings.Contains(cfg, "deny_status 429") {
		t.Fatal("rate-limit 429 responses must use http-request return, not deny, so they do not feed http_err_rate")
	}
	// Insecure external PROXY protocol must also use session-stage tracking.
	stInsecure := webEntryPoint()
	stInsecure.EntryPoints["web"].ProxyProtocol = &config.ProxyProtocolCfg{Insecure: true}
	cfgInsecure := compileRoutes(t, stInsecure, dyn, config.TuningConfig{}, Options{}).Config
	requireDirectives(t, cfgInsecure,
		"bind *:8081 tfo accept-proxy http-hardening dokploy",
		"tcp-request session track-sc1 src,ipmask(32,64) table be_edge_limits unless edge_exempt",
		"tcp-request session silent-drop if { sc_conn_cur(1) gt 1024 } || { sc_conn_rate(1) gt 3000 }")
	tune.EnableFloodProtection = config.BoolPtr(false)
	cfg = compileRoutes(t, st, dyn, tune, Options{}).Config
	if strings.Contains(cfg, "be_edge_limits") || strings.Contains(cfg, "track-sc1") {
		t.Fatal("disabled counters still allocated")
	}
	requireDirectives(t, cfg, "track-sc0 src", "sc_http_req_rate(0) gt 22")
}

func TestIndependentCeilingsAndExemptions(t *testing.T) {
	tune := config.TuningConfig{MaxConnPerIP: config.IntPtr(0), ConnRatePerIP: config.IntPtr(5), HTTPReqRatePerIP: config.IntPtr(0), HTTPErrRatePerIP: config.IntPtr(3), FloodTableSize: config.IntPtr(4096), MaxServerConn: config.IntPtr(0)}
	for i := range 256 {
		tune.TrustedProxies = append(tune.TrustedProxies, fmt.Sprintf("2001:db8::%x", i+1))
	}
	cfg := compileRoutes(t, webEntryPoint(), streamingService(), tune, Options{StealthDropUnmatched: true}).Config
	requireDirectives(t, cfg, "size 4096 expire 30s", "silent-drop if { sc_conn_rate(1) gt 5 }\n", "http-request silent-drop if { sc_http_err_rate(1) ge 3 }\n", "2001:db8::100")
	for _, bad := range []string{"sc_conn_cur(1)", "sc_http_req_rate(1)", "deny_status 429", "proto h2 maxconn"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("unexpected %q", bad)
		}
	}
	if strings.Count(cfg, "acl edge_exempt src ") != 9 {
		t.Fatal("expected chunked exemptions")
	}
	tune.ConnRatePerIP = config.IntPtr(0)
	tune.HTTPErrRatePerIP = config.IntPtr(0)
	if strings.Contains(compileRoutes(t, webEntryPoint(), nil, tune, Options{}).Config, "be_edge_limits") {
		t.Fatal("all counters are off")
	}
	tune.TrustedProxies = []string{"192.0.2.1\nbind :80"}
	if _, err := Compile(nil, nil, tune, Options{}); err == nil {
		t.Fatal("unsafe peers must fail compilation")
	}
}

func TestStealthMixedRouteAndMultiplexLimits(t *testing.T) {
	dyn := streamingService()
	dyn.HTTP.Services["panel@file"] = &config.HTTPService{LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://dokploy:3000"}}}}
	dyn.HTTP.Routers["gate"] = &config.HTTPRouter{Provider: "file", Rule: "Host(\"panel.test\")", Service: "panel", Priority: 1}
	dyn.HTTP.Routers["catch"] = &config.HTTPRouter{Provider: "docker", Rule: "PathPrefix(\"/\")", Service: "app", Priority: 999}
	dyn.HTTP.Services["app@docker"] = dyn.HTTP.Services["api"]
	dyn.HTTP.Routers["api"].Rule += " && PathPrefix(\"/grpc\")"
	for _, rt := range dyn.HTTP.Routers {
		rt.EntryPoints = []string{"websecure"}
	}
	dyn.TCP.Services["stream"] = &config.TCPService{LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "127.0.0.1:9001"}}}}
	dyn.TCP.Routers["stream"] = &config.TCPRouter{EntryPoints: []string{"websecure"}, Rule: "HostSNI(\"tcp.test\")", Service: "stream", TLS: &config.TCPRouterTLS{Passthrough: true}}
	st := &config.StaticConfig{EntryPoints: map[string]*config.EntryPoint{"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{}}}}
	opts := Options{StealthEntryPath: "LocalEntry123", StealthGateCookie: "LocalToken123", StealthDropUnmatched: true}
	res := compileRoutes(t, st, dyn, config.TuningConfig{}, opts)
	cfg := res.Config
	requireDirectives(t, cfg, "strict-sni alpn h2", "strict-sni alpn h3", "__stealth_magic_path", "__stealth_valid_cookie", "__dokploy_gate",
		"tcp-request connection track-sc1 src,ipmask(32,64) unless edge_exempt", "tcp-request session track-sc1 src,ipmask(32,64) table be_edge_limits unless edge_exempt", "http-request silent-drop if { sc_http_req_rate(1)",
		"backend be_default_404\n", "http-request silent-drop", "server s0 127.0.0.1:9001 maxconn 8192")
	if strings.Contains(cfg, "__stealth_wh_") {
		t.Fatal("webhooks enabled by default")
	}
	gateBe := SafeID("be", "gate_websecure")
	gatePos := strings.Index(cfg, "use_backend "+gateBe)
	if gatePos < 0 {
		// Trusted panel and @file routes may be combined into an O(1) prefix map evaluated before untrusted ACLs.
		gateInMap := false
		for _, content := range res.Maps {
			if strings.Contains(content, "panel.test: "+gateBe) {
				gateInMap = true
				break
			}
		}
		if !gateInMap {
			t.Fatal("trusted panel service missing from both direct use_backend and O(1) route maps")
		}
		gatePos = strings.Index(cfg, "use_backend %[var(txn.selected)] if { var(txn.route_key),map_beg(")
	}
	fallback := strings.Index(cfg, "use_backend "+SafeID("be", "catch_websecure"))
	if gatePos < 0 || gatePos >= fallback {
		t.Fatal("trusted panel service resolved through @file must retain precedence")
	}
	opts.StealthAllowWebhooks = true
	st.API = &config.APIConfig{Insecure: true}
	cfg = compileRoutes(t, st, dyn, config.TuningConfig{}, opts).Config
	requireDirectives(t, cfg, "/api/deploy/", "stats hide-version")
	if strings.Contains(cfg, "deny_status 429") {
		t.Fatal("dashboard must also silently drop edge floods in Ghost Mode")
	}
}

func TestFileDescriptorBudget(t *testing.T) {
	for _, tc := range []struct {
		hard    uint64
		maxconn int
		want    string
	}{
		{1048576, 20000, "global\n    maxconn 20000\n"},
		{1024, 100, "global\n    fd-hard-limit 1024\n"},
		{4096, 1025, "global\n    fd-hard-limit 4096\n"},
		{32768, 20000, "global\n    fd-hard-limit 32768\n"},
		{1048576, 1000000, "global\n    fd-hard-limit 1048576\n"},
	} {
		cfg := compileRoutes(t, nil, nil, config.TuningConfig{MaxConn: tc.maxconn}, Options{NoFileLimit: tc.hard}).Config
		requireDirectives(t, cfg, tc.want, fmt.Sprintf("defaults\n    mode http\n    maxconn %d\n", tc.maxconn))
	}
}

func TestNativeTuningValidation(t *testing.T) {
	for input, want := range map[string]string{
		"tune.quic.max-frame-loss 10":             "tune.quic.fe.cc.max-frame-loss 10",
		"tune.quic.frontend.max-idle-timeout 30s": "tune.quic.fe.max-idle-timeout 30s",
		"tune.quic.fe.tx.udp-gso off":             "tune.quic.fe.tx.udp-gso off",
		"tune.stick-counters 2":                   "tune.stick-counters 2",
		"timeout queue 2147483647ms":              "timeout queue 2147483647ms",
		"COMPRESSION TYPE text/html application/json": "compression type text/html application/json",
	} {
		got, err := SanitizeCustomDirective(input)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v, want %q", input, got, err, want)
		}
	}
	for _, bad := range []string{"tune.stick-counters 1", "tune.stick-counters 101", "tune.h2.fe.max-rst-at-once 0", "tune.h2.be.glitches-threshold -1",
		"tune.quic.fe.sec.retry-threshold 2147483648", "tune.quic.fe.max-idle-timeout 31d",
		"tune.quic.fe.tx.udp-gso 1", "tune.quic.fe.tx.udp-gso", "tune.quic.frontend.conn-tx-buffers.limit 20", "timeout queue 2147483648ms",
		"tune.bufsize banana", "tune.bufsize 512", "compression offload", "option httplog", "option forwardfor", "maxconn 100000", "nbthread 4"} {
		if _, err := SanitizeCustomDirective(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := SanitizeCustomGlobalDirective("http-reuse safe"); err == nil {
		t.Errorf("global sanitizer must reject defaults-only directives")
	}
	if _, err := SanitizeCustomDefaultsDirective("maxpipes 1024"); err == nil {
		t.Errorf("defaults sanitizer must reject global-only directives")
	}
	if got := SanitizeDuration("25d", "60s"); got != "60s" {
		t.Errorf("overflowing top-level duration should fall back: got %q", got)
	}
	tune := config.TuningConfig{
		TimeoutServer:  "120s",
		CustomGlobal:   []string{"ulimit-n 1024", "ulimit-n 2000000", "maxconn 100000", "nbthread 8", "http-reuse safe"},
		CustomDefaults: []string{"tune.h2.fe.max-rst-at-once 19", "compression offload", "maxpipes 100"},
	}
	res := compileRoutes(t, nil, nil, tune, Options{NoFileLimit: 1048576})
	if len(res.Warnings) != 8 || strings.Contains(res.Config, "ulimit-n ") || strings.Contains(res.Config, "maxconn 100000") || strings.Contains(res.Config, "nbthread 8") || strings.Contains(res.Config, "max-rst-at-once 19") || strings.Contains(res.Config, "compression offload") {
		t.Fatalf("conflicting or misplaced directives were not filtered: %v", res.Warnings)
	}
	requireDirectives(t, res.Config, "tune.quic.fe.max-idle-timeout 120s")
}
