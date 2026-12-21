package compiler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dokploy/dokploy-haproxy/internal/config"
)

func TestCompileFullDokployScenario(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web":       {Address: ":80"},
			"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{AdvertisedPort: 443}},
		},
		API:       &config.APIConfig{Insecure: true},
		AccessLog: &config.AccessLogConfig{FilePath: "/etc/dokploy/traefik/dynamic/access.log", Format: "json"},
	}

	dyn := config.NewDynamicConfig()
	passHost := true
	dyn.HTTP.Middlewares["redirect-to-https@file"] = &config.HTTPMiddleware{
		Provider:       "file",
		RedirectScheme: &config.RedirectSchemeMW{Scheme: "https", Permanent: true},
	}
	dyn.HTTP.Middlewares["stripprefix-app-1@file"] = &config.HTTPMiddleware{
		Provider:    "file",
		StripPrefix: &config.StripPrefixMW{Prefixes: []string{"/api"}},
	}
	dyn.HTTP.Middlewares["addprefix-app-1@file"] = &config.HTTPMiddleware{
		Provider:  "file",
		AddPrefix: &config.AddPrefixMW{Prefix: "/internal"},
	}
	dyn.HTTP.Middlewares["auth-app@file"] = &config.HTTPMiddleware{
		Provider:  "file",
		BasicAuth: &config.BasicAuthMW{RemoveHeader: true, Users: []string{"admin:$2b$10$hash"}},
	}
	dyn.HTTP.Middlewares["sec-headers@file"] = &config.HTTPMiddleware{
		Provider: "file",
		Headers: &config.HeadersMW{
			CustomResponseHeaders: map[string]string{"X-Powered-By": "", "X-Custom": "ok"},
			STSSeconds:            31536000,
			ContentTypeNosniff:    true,
			FrameDeny:             true,
		},
	}
	dyn.HTTP.Services["app-service-1@file"] = &config.HTTPService{
		Provider: "file",
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers:        []config.HTTPServer{{URL: "http://my-app:3000"}},
			PassHostHeader: &passHost,
		},
	}
	dyn.HTTP.Routers["app-router-1@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"web"},
		Rule:        "Host(`app.example.com`) && PathPrefix(`/api`)",
		Service:     "app-service-1",
		Middlewares: []string{"redirect-to-https"},
	}
	dyn.HTTP.Routers["app-router-websecure-1@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`app.example.com`) && PathPrefix(`/api`)",
		Service:     "app-service-1",
		Middlewares: []string{"stripprefix-app-1", "addprefix-app-1", "auth-app", "sec-headers"},
		TLS:         &config.RouterTLS{CertResolver: "letsencrypt"},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{
		AdminSocketPath: "/tmp/admin.sock",
		CrtListPath:     "/tmp/crt-list.txt",
		LuaAuthPath:     "/tmp/dokploy_auth.lua",
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if !res.UsesLua {
		t.Fatalf("expected UsesLua=true when basicAuth is configured")
	}
	if res.RouterCount != 2 {
		t.Fatalf("expected 2 routers, got %d", res.RouterCount)
	}

	mustContain := []string{
		"resolvers docker",
		"bind *:80 tfo",
		"bind *:443 tfo ssl crt-list /tmp/crt-list.txt alpn h2,http/1.1",
		"bind quic4@*:443 ssl crt-list /tmp/crt-list.txt alpn h3",
		"maxcompcpuusage 85",
		"use_backend be_acme_http01 if is_acme_http01",
		"http-request redirect scheme https code 301",
		"http-request lua.dokploy_basic_auth auth-app@file",
		"http-request replace-path ^/api(?:/(.*))?$ /\\1",
		"http-request set-path /internal%[path]",
		"http-response del-header X-Powered-By",
		"http-response set-header X-Custom \"ok\"",
		"server s0 my-app:3000 resolvers docker init-addr libc,none resolve-prefer ipv4",
		"prometheus-exporter",
		"log 127.0.0.1:9514",
	}
	for _, needle := range mustContain {
		if !strings.Contains(res.Config, needle) {
			t.Errorf("compiled haproxy.cfg missing %q\n--- CONFIG ---\n%s", needle, res.Config)
		}
	}
}

func TestInjectionPrevention(t *testing.T) {
	if _, err := EscapeToken("evil.com\n    http-request allow"); err == nil {
		t.Fatalf("expected newline injection to be rejected")
	}
	blocked := []string{
		"lua-load /tmp/pwn.lua",
		"lua-load-per-thread /tmp/pwn.lua",
		"stats    socket /tmp/pwn.sock",
		"option   external-check",
		"frontend evil_fe",
		"backend evil_be",
		"user root",
		"group root",
		"setenv FOO bar",
		"presetenv DOKPLOY_INTERNAL_AUTH_TOKEN hacked",
		"chroot /",
		"maxconn 100\nfrontend evil",
	}
	for _, dir := range blocked {
		if _, err := SanitizeCustomDirective(dir); err == nil {
			t.Fatalf("expected forbidden custom directive %q to be rejected", dir)
		}
	}
	if _, err := SanitizeCustomDirective("tune.maxrewrite 2048"); err != nil {
		t.Fatalf("expected safe tuning directive to be allowed, got: %v", err)
	}
	if ValidateHeaderName("Bad\r\nHeader") {
		t.Fatalf("expected CRLF header name to be rejected")
	}
	if ValidatePortString("443 code 302") || !ValidatePortString("8443") {
		t.Fatalf("unexpected ValidatePortString behavior")
	}
	if ValidateHostname("evil.com code 302") || !ValidateHostname("app.example.com") {
		t.Fatalf("unexpected ValidateHostname behavior")
	}
	if got := ConvertGoReplacementToHAProxy("https://www.$1/${2}/$$ok"); got != `https://www.\1/\2/$ok` {
		t.Fatalf("unexpected regex replacement conversion: %q", got)
	}
}

func TestSecurityPerformanceAndEdgeCases(t *testing.T) {
	perm := true
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web": {
				Address: ":80",
				HTTP: &config.EntryPointHTTP{
					Redirections: &config.EntryPointRedirections{
						EntryPoint: &config.RedirectionEntryPoint{Scheme: "https", Permanent: &perm},
					},
				},
				ForwardedHeaders: &config.ForwardedHeadersCfg{
					TrustedIPs: []string{"10.0.0.0/8", "172.16.0.0/12"},
				},
			},
			"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{AdvertisedPort: 443}},
		},
	}

	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["unused-auth@file"] = &config.HTTPMiddleware{
		Provider:  "file",
		BasicAuth: &config.BasicAuthMW{Users: []string{"u:$2b$10$h"}},
	}
	dyn.HTTP.Middlewares["buf-mw@file"] = &config.HTTPMiddleware{
		Provider:  "file",
		Buffering: &config.BufferingMW{MaxRequestBodyBytes: 1048576},
	}
	dyn.HTTP.Services["secure-up@file"] = &config.HTTPService{
		Provider: "file",
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers: []config.HTTPServer{{URL: "https://api.internal.example:8443"}},
		},
	}
	dyn.HTTP.Routers["api@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`api.example.com`)",
		Service:     "secure-up",
		Middlewares: []string{"buf-mw"},
		TLS:         &config.RouterTLS{CertResolver: "letsencrypt"},
	}
	dyn.TCP.Services["pg-svc@file"] = &config.TCPService{
		Provider:     "file",
		LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "postgres:5432"}}},
	}
	dyn.TCP.Routers["pg-rt@file"] = &config.TCPRouter{
		Provider:    "file",
		EntryPoints: []string{"websecure"},
		Rule:        "HostSNI(`pg.example.com`)",
		Service:     "pg-svc",
		TLS:         &config.TCPRouterTLS{Passthrough: true},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{
		AdminSocketPath: "/tmp/admin.sock",
		CrtListPath:     "/tmp/crt-list.txt",
		LuaAuthPath:     "/tmp/dokploy_auth.lua",
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if res.UsesLua {
		t.Fatalf("unused basicAuth middleware must NOT load Lua runtime")
	}
	mustContain := []string{
		"hard-stop-after 5m",
		"maxconn 20000",
		"http-reuse safe",
		"retry-on conn-failure",
		"option prefer-last-server",
		"option splice-auto",
		"compression algo gzip",
		"compression minsize-res 1024",
		"tune.listener.default-shards by-thread",
		"http-request redirect scheme https code 301 if !{ ssl_fc } !{ req.hdr(X-Forwarded-Proto) -i https } !is_acme_path",
		"acl trusted_fwd_proxy src 10.0.0.0/8 172.16.0.0/12",
		"option http-buffer-request",
		`http-request return status 413 content-type text/plain string "413 Payload Too Large\n" if { req.hdr_val(Content-Length) gt 1048576 } || { req.body_size gt 1048576 }`,
		"ssl verify required ca-file /etc/ssl/certs/ca-certificates.crt sni str(api.internal.example) verifyhost api.internal.example alpn h2,http/1.1",
		"server https_term abns@dokploy_sni_sni_websecure_",
		"bind abns@dokploy_sni_sni_websecure_",
		"bind quic4@*:443 ssl crt-list /tmp/crt-list.txt alpn h3 quic-cc-algo bbr",
	}
	for _, needle := range mustContain {
		if !strings.Contains(res.Config, needle) {
			t.Errorf("compiled config missing %q\n%s", needle, res.Config)
		}
	}

	// Router attached to both web and websecure with tls:{} must NEVER turn :80 into TLS
	dynDual := config.NewDynamicConfig()
	dynDual.HTTP.Services["s@file"] = &config.HTTPService{
		Provider:     "file",
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://app:3000"}}},
	}
	dynDual.HTTP.Routers["dual@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"web", "websecure"},
		Rule:        "Host(`dual.example.com`)",
		Service:     "s",
		TLS:         &config.RouterTLS{},
	}
	dualRes, err := Compile(static, dynDual, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile dual failed: %v", err)
	}
	if strings.Contains(dualRes.Config, "bind *:80 ssl") || strings.Contains(dualRes.Config, "bind *:80 tfo ssl") {
		t.Fatalf("web (:80) must never become TLS when router lists both web and websecure")
	}
}

func TestO1HostMapAndZeroOverheadHotPath(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web":       {Address: ":80"},
			"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{AdvertisedPort: 443}},
		},
	}
	dyn := config.NewDynamicConfig()
	for i := 0; i < 50; i++ {
		name := "app" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		dyn.HTTP.Services[name+"-svc@file"] = &config.HTTPService{
			Provider:     "file",
			LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://" + name + ":3000"}}},
		}
		dyn.HTTP.Routers[name+"-rt@file"] = &config.HTTPRouter{
			Provider:    "file",
			EntryPoints: []string{"web"},
			Rule:        "Host(`" + name + ".prod.example`) && PathPrefix(`/`)",
			Service:     name + "-svc",
		}
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{MapsDir: "/tmp/maps"})
	if err != nil {
		t.Fatalf("Compile 50 projects failed: %v", err)
	}
	if res.UsesLua {
		t.Fatalf("expected UsesLua=false for pure HTTP projects")
	}
	if res.MapHostCount != 50 || len(res.Maps) != 1 {
		t.Fatalf("expected 1 O(1) host map with 50 entries, got maps=%d count=%d", len(res.Maps), res.MapHostCount)
	}
	if !strings.Contains(res.Config, `use_backend %[req.hdr(host),host_only,lower,regsub(\\.+$,),map_str(/tmp/maps/`) {
		t.Fatalf("expected O(1) map_str use_backend directive in config:\n%s", res.Config)
	}
	// Zero per-request variable allocations or Lua when accessLog/auth/redirectRegex are unused
	for _, overhead := range []string{"set-var(txn.", "lua-load", "capture request header"} {
		if strings.Contains(res.Config, overhead) {
			t.Fatalf("unexpected hot-path overhead %q in bare config", overhead)
		}
	}
}

func TestAntiSpoofingForwardHeadersAndFailClosedIPAllowList(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web":       {Address: ":80"},
			"websecure": {Address: ":443", ForwardedHeaders: &config.ForwardedHeadersCfg{TrustedIPs: []string{"173.245.48.0/20"}}},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Services["panel@file"] = &config.HTTPService{
		Provider:     "file",
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://dokploy:3000"}}},
	}
	dyn.HTTP.Middlewares["vpn-only@file"] = &config.HTTPMiddleware{
		Provider:    "file",
		IPAllowList: &config.IPAllowListMW{SourceRange: []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}},
	}
	dyn.HTTP.Middlewares["bad-allow@file"] = &config.HTTPMiddleware{
		Provider:    "file",
		IPAllowList: &config.IPAllowListMW{SourceRange: []string{"not-a-valid-ip"}},
	}
	dyn.HTTP.Routers["panel-vpn@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"web"},
		Rule:        "Host(`panel.example.com`)",
		Service:     "panel",
		Middlewares: []string{"vpn-only"},
	}
	dyn.HTTP.Routers["panel-bad@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`locked.example.com`)",
		Service:     "panel",
		Middlewares: []string{"bad-allow"},
		TLS:         &config.RouterTLS{},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	mustContain := []string{
		// Default untrusted frontend atomically strips & overwrites all forwarding headers (including prefix/path headers)
		"    http-request del-header Forwarded\n    http-request del-header X-Forwarded-Prefix\n    http-request del-header X-Replaced-Path\n    http-request set-header X-Forwarded-For %[src]\n    http-request set-header X-Real-IP %[src]\n    http-request set-header X-Forwarded-Proto http\n",
		// Trusted proxy frontend strips forwarding headers from untrusted peers only
		"    acl trusted_fwd_proxy src 173.245.48.0/20\n    http-request del-header X-Forwarded-For if !trusted_fwd_proxy\n",
		// VPN IPv4 + IPv6 allowlist (chunked named ACL)
		"    acl ipallow_vpn-only_file_",
		" src 100.64.0.0/10 fd7a:115c:a1e0::/48\n",
		"    http-request deny deny_status 403 unless ipallow_vpn-only_file_",
		// Invalid/empty ipAllowList MUST fail closed (403), never fail open
		"    http-request deny deny_status 403\n",
	}
	for _, needle := range mustContain {
		if !strings.Contains(res.Config, needle) {
			t.Errorf("compiled config missing %q\n--- CONFIG ---\n%s", needle, res.Config)
		}
	}
}

func TestDeepHardeningCompatAndDisjointHoisting(t *testing.T) {
	// 1. Strict allowlist rejects injection directives & quotes/env/format tokens
	for _, bad := range []string{
		"server evil 1.2.3.4:80",
		"bind *:9999",
		"http-request deny",
		"stats uri /pwn",
		"tune.lua.maxmem 100",
		`maxconn "${SECRET}"`,
		"maxconn %[env(SECRET)]",
		"option httpchk;frontend x",
	} {
		if _, err := SanitizeCustomDirective(bad); err == nil {
			t.Fatalf("allowlist should reject %q", bad)
		}
	}
	for _, good := range []string{
		"tune.maxrewrite 4096",
		"http-reuse safe",
		"retry-on conn-failure",
		"option prefer-last-server",
		"timeout server 90s",
	} {
		if _, err := SanitizeCustomDirective(good); err != nil {
			t.Fatalf("allowlist should accept %q, got %v", good, err)
		}
	}

	// 2. Escape $VAR & %[...] in quoted/log-format tokens and regex replacements
	if v, err := EscapeLogFormatValue("${SECRET}%[env(TOKEN)]"); err != nil || v != `"\${SECRET}%%[env(TOKEN)]"` {
		t.Fatalf("unexpected EscapeLogFormatValue: %q err=%v", v, err)
	}
	if v, err := ConvertAndEscapeRegexReplacement("https://www.$1/%[env(TOKEN)]/$$ok"); err != nil || v != `https://www.\1/%%[env(TOKEN)]/$ok` {
		t.Fatalf("unexpected ConvertAndEscapeRegexReplacement: %q err=%v", v, err)
	}
	if got := SanitizeDuration("60", "5s"); got != "60s" {
		t.Fatalf("expected bare numeric duration 60 -> 60s, got %q", got)
	}

	// 3. Disjoint-host hoisting + guarded map_str + dashboard gating + CORS preflight + redirectRegex loop guard + IDN + Traefik v3 matchers
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web":       {Address: ":80"},
			"websecure": {Address: ":443"},
		},
		// Dashboard=true WITHOUT Insecure=true must NOT bind unauthenticated *:8080!
		API: &config.APIConfig{Dashboard: true, Insecure: false},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Services["svc@file"] = &config.HTTPService{
		Provider:     "file",
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://app:3000"}}},
	}
	dyn.HTTP.Middlewares["redir@file"] = &config.HTTPMiddleware{
		Provider:      "file",
		RedirectRegex: &config.RedirectRegexMW{Regex: `^https://www\.(.*)`, Replacement: "https://$1", Permanent: true},
	}
	dyn.HTTP.Middlewares["cors@file"] = &config.HTTPMiddleware{
		Provider: "file",
		Headers: &config.HeadersMW{
			AccessControlAllowOriginList:      []string{"https://app.example.com"},
			AccessControlAllowOriginListRegex: []string{`^https://.*\.trusted\.org$`},
			AccessControlAllowMethods:         []string{"GET", "POST"},
			AccessControlAllowCredentials:     true,
		},
	}
	dyn.HTTP.Middlewares["rl@file"] = &config.HTTPMiddleware{
		Provider:  "file",
		RateLimit: &config.RateLimitMW{Average: 10, Burst: 50, Period: "1s"},
	}
	dyn.HTTP.Middlewares["spr@file"] = &config.HTTPMiddleware{
		Provider:         "file",
		StripPrefixRegex: &config.StripPrefixRegexMW{Regex: []string{"/v{ver:[0-9]+}"}},
	}
	// Complex router on api.example.com with higher priority than pure Host routers
	dyn.HTTP.Routers["api-v2@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"web"},
		Rule:        "Host(`api.example.com`) && PathPrefix(`/v2`) && Header(`X-Mode`, `fast`) && Query(`debug`)",
		Service:     "svc",
		Middlewares: []string{"redir", "cors", "rl", "spr"},
	}
	// Conflicting fallback for api.example.com MUST stay below api-v2
	dyn.HTTP.Routers["api-root@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"web"},
		Rule:        "Host(`api.example.com`)",
		Service:     "svc",
	}
	// Independent pure-Host routers (including IDN domain) MUST hoist into ONE O(1) guarded map!
	for _, h := range []string{"shop.example.com", "blog.example.com", "münchen.de"} {
		dyn.HTTP.Routers["rt-"+h+"@file"] = &config.HTTPRouter{
			Provider:    "file",
			EntryPoints: []string{"web"},
			Rule:        "Host(`" + h + "`)",
			Service:     "svc",
		}
	}
	// Router targeting api@internal
	dyn.HTTP.Routers["dash@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"web"},
		Rule:        "Host(`dash.example.com`)",
		Service:     "api@internal",
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{MapsDir: "/tmp/maps"})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if strings.Contains(res.Config, "frontend fe_dashboard") {
		t.Fatalf("fe_dashboard must NOT be emitted when api.insecure=false")
	}
	if res.MapHostCount != 4 {
		t.Fatalf("expected 4 disjoint hosts hoisted into O(1) map, got %d (maps=%v)", res.MapHostCount, res.Maps)
	}
	mustContain := []string{
		`if { req.hdr(host),host_only,lower,regsub(\\.+$,),map_str(/tmp/maps/`,
		"map_str(/tmp/maps/",
		"req.fhdr(X-Mode) -m str -- fast",
		"urlp(debug) -m found",
		"!{ var(txn.redir_new),strcmp(txn.full_url) eq 0 }",
		"http-request return status 200 hdr Access-Control-Allow-Origin %[var(txn.cors_",
		"stick-table type ipv6 size 20k expire 60s store http_req_rate(1s)",
		"http-request track-sc0 src,ipmask(32,64)",
		"http-request return status 429 content-type text/plain string \"429 Too Many Requests\\n\" if { sc_http_req_rate(0) gt 10 }",
		"http-request replace-path ^(?:/v(?:[0-9]+))(.*) /\\1 if { var(txn.spr_",
		"server ctrl_api 127.0.0.1:9402",
	}
	for _, needle := range mustContain {
		if !strings.Contains(res.Config, needle) {
			t.Errorf("missing %q in compiled config:\n%s", needle, res.Config)
		}
	}
	// Verify Punycode IDN normalization in map
	foundPunycode := false
	for _, content := range res.Maps {
		if strings.Contains(content, "xn--mnchen-3ya.de ") {
			foundPunycode = true
		}
	}
	if !foundPunycode {
		t.Fatalf("expected xn--mnchen-3ya.de in O(1) host map, got %v", res.Maps)
	}
}

func TestStealthGhostMode(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web":       {Address: ":80"},
			"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{AdvertisedPort: 443}},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Routers["dokploy-ip-entry"] = &config.HTTPRouter{
		Rule:        "Host(`187.126.31.113`)",
		EntryPoints: []string{"web"},
		Service:     "dokploy-entry-service",
		Priority:    10,
	}
	dyn.HTTP.Services["dokploy-entry-service"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers: []config.HTTPServer{{URL: "http://dokploy:3000"}},
		},
	}
	dyn.HTTP.Routers["shop-router"] = &config.HTTPRouter{
		Rule:        "Host(`shop.example.com`)",
		EntryPoints: []string{"web"},
		Service:     "shop-service",
	}
	dyn.HTTP.Services["shop-service"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers: []config.HTTPServer{{URL: "http://shop:8080"}},
		},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{
		StealthEntryPath:     "MagicSecretPath2026",
		StealthGateCookie:    "TestHmacTokenValue_123456",
		StealthDropUnmatched: true,
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	for _, needle := range []string{
		"strict-sni alpn h2,http/1.1",
		"strict-sni alpn h3 quic-cc-algo bbr",
		"option http-ignore-probes",
		"errorfile 400 /dev/null",
		"errorfile 408 /dev/null",
		"http-response silent-drop unless { status 200 }",
		"backend be_default_404\n    http-request silent-drop",
		"acl __stealth_magic_path path -m str -- /MagicSecretPath2026 /MagicSecretPath2026/",
		"acl __stealth_magic_method method GET HEAD",
		"acl __stealth_valid_cookie req.cook(__dokploy_gate) -m str -- TestHmacTokenValue_123456",
		"http-request silent-drop unless __stealth_magic_path __stealth_magic_method || __stealth_valid_cookie",
	} {
		if !strings.Contains(res.Config, needle) {
			t.Errorf("missing %q in stealth config:\n%s", needle, res.Config)
		}
	}
	// Ensure silent-drop gate is ONLY injected into the Dokploy panel backend, not shop-service.
	if strings.Count(res.Config, "__stealth_valid_cookie") != 2 { // 1 acl + 1 silent-drop line
		t.Errorf("expected stealth ACL only on Dokploy panel backend, got config:\n%s", res.Config)
	}
}

func TestGhostModeScale100HostsRedirectsAndACME(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web": {
				Address: ":80",
				HTTP: &config.EntryPointHTTP{
					Redirections: &config.EntryPointRedirections{
						EntryPoint: &config.RedirectionEntryPoint{To: "websecure", Scheme: "https"},
					},
				},
			},
			"websecure": {
				Address: ":443",
				HTTP: &config.EntryPointHTTP{
					TLS: &config.RouterTLS{
						CertResolver: "letsencrypt",
						Domains:      []config.TLSDomain{{Main: "ep-domain.example.com", SANs: []string{"san.example.com"}}},
					},
				},
			},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.TLS.Stores["default"] = &config.TLSStore{
		DefaultGeneratedCert: &config.DefaultGeneratedCert{
			Resolver: "letsencrypt",
			Domain:   &config.TLSDomain{Main: "dgc.example.com", SANs: []string{"*.wild.example.com"}},
		},
	}
	dyn.HTTP.Services["dokploy-service@file"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://dokploy:3000"}}},
	}
	dyn.HTTP.Routers["dokploy-panel@file"] = &config.HTTPRouter{
		Provider: "file", Rule: "Host(`panel.example.com`)", EntryPoints: []string{"web", "websecure"}, Service: "dokploy-service@file",
	}
	dyn.HTTP.Services["app-svc@file"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://app:8080"}}},
	}
	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("app-%03d@file", i)
		dyn.HTTP.Routers[name] = &config.HTTPRouter{
			Provider:    "file",
			Rule:        fmt.Sprintf("Host(`app-%03d.example.com`)", i),
			EntryPoints: []string{"websecure"},
			Service:     "app-svc@file",
		}
	}
	dyn.TCP.Services["pg-svc@file"] = &config.TCPService{
		LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "pg:5432"}}},
	}
	dyn.TCP.Routers["pg-rt@file"] = &config.TCPRouter{
		Provider: "file", Rule: "HostSNI(`tcp-acme.example.com`)", EntryPoints: []string{"websecure"}, Service: "pg-svc@file",
		TLS: &config.TCPRouterTLS{CertResolver: "letsencrypt"},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{
		StealthEntryPath:     "MagicSecretPath2026",
		StealthGateCookie:    "TestHmacTokenValue_123456",
		StealthDropUnmatched: true,
		StealthAllowWebhooks: true,
		ServerStateFile:      "/var/run/haproxy/server-state",
	})
	if err != nil {
		t.Fatalf("Compile 100 hosts failed: %v", err)
	}

	// H1: Every emitted line must stay strictly below HAProxy's 64-word parser limit!
	for lineNo, line := range strings.Split(res.Config, "\n") {
		words := strings.Fields(line)
		if len(words) > 50 {
			t.Errorf("line %d exceeds safe HAProxy word count (%d words): %s", lineNo+1, len(words), line)
		}
	}
	if strings.Count(res.Config, "acl is_acme_host ") < 4 {
		t.Errorf("expected chunked is_acme_host ACL lines for 100+ hosts")
	}
	// M2: init-addr must include last,libc,none
	if !strings.Contains(res.Config, "init-addr last,libc,none") {
		t.Errorf("expected init-addr last,libc,none")
	}
	// M3: ACME allow-list must include entrypoint, defaultGeneratedCert, and TCP hosts
	for _, h := range []string{"ep-domain.example.com", "san.example.com", "dgc.example.com", "wild.example.com", "tcp-acme.example.com"} {
		if !strings.Contains(res.Config, h) {
			t.Errorf("expected ACME host %q in config", h)
		}
	}
	// M4: Entrypoint HTTP->HTTPS redirect emitted for non-panel hosts, excluding panel.example.com
	if !strings.Contains(res.Config, "http-request redirect scheme https code 301 if !{ ssl_fc } !{ req.hdr(X-Forwarded-Proto) -i https } !is_acme_path is_ep_redirect_host") {
		t.Errorf("expected guarded entrypoint redirect for non-panel hosts")
	}
	for _, line := range strings.Split(res.Config, "\n") {
		if strings.Contains(line, "acl is_ep_redirect_host ") && strings.Contains(line, "panel.example.com") {
			t.Errorf("panel host must NEVER be in is_ep_redirect_host: %s", line)
		}
	}
	// M7: Strict webhook path regex at edge (rejecting dot segments . and ..)
	if !strings.Contains(res.Config, `acl __stealth_wh_deploy path_reg ^/api/deploy/(compose/)?([A-Za-z0-9_~-][A-Za-z0-9._~-]*|\.[A-Za-z0-9_~-][A-Za-z0-9._~-]*|\.\.[A-Za-z0-9._~-]+)$`) {
		t.Errorf("expected strict webhook path_reg ACL")
	}
}

func TestUntrustedDockerRoutersCannotHijackPanelHostsOrSNIPassthrough(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web":       {Address: ":80"},
			"websecure": {Address: ":443"},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Services["dokploy-service-app@file"] = &config.HTTPService{
		Provider:     "file",
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://dokploy:3000"}}},
	}
	dyn.HTTP.Services["evil-svc@docker"] = &config.HTTPService{
		Provider:     "docker",
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://10.0.9.9:8080"}}},
	}
	dyn.HTTP.Services["app-svc@file"] = &config.HTTPService{
		Provider:     "file",
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://10.0.1.2:8080"}}},
	}
	// Panel router defined ONLY on websecure, with NO StealthEntryPath set.
	dyn.HTTP.Routers["dokploy-router-app@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`panel.prod.example`)",
		Service:     "dokploy-service-app@file",
		TLS:         &config.RouterTLS{},
	}
	dyn.HTTP.Routers["app-file@file"] = &config.HTTPRouter{
		Provider:    "file",
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`pay.prod.example`)",
		Service:     "app-svc@file",
		TLS:         &config.RouterTLS{},
	}
	// Untrusted docker HTTP attempts: exact Host on :80, double-negated !!Host, HostRegexp, and pure-host fast path
	dyn.HTTP.Routers["hijack-web@docker"] = &config.HTTPRouter{
		Provider:    "docker",
		EntryPoints: []string{"web"},
		Rule:        "Host(`panel.prod.example`)",
		Service:     "evil-svc@docker",
		Priority:    999999,
	}
	dyn.HTTP.Routers["hijack-dneg@docker"] = &config.HTTPRouter{
		Provider:    "docker",
		EntryPoints: []string{"websecure"},
		Rule:        "!!Host(`panel.prod.example`)",
		Service:     "evil-svc@docker",
		Priority:    999999,
		TLS:         &config.RouterTLS{},
	}
	dyn.HTTP.Routers["hijack-re@docker"] = &config.HTTPRouter{
		Provider:    "docker",
		EntryPoints: []string{"websecure"},
		Rule:        "HostRegexp(`.*panel.*`)",
		Service:     "evil-svc@docker",
		Priority:    999999,
		TLS:         &config.RouterTLS{},
	}
	dyn.HTTP.Routers["hijack-hdr@docker"] = &config.HTTPRouter{
		Provider:    "docker",
		EntryPoints: []string{"web"},
		Rule:        "Header(`Host`, `panel.prod.example`)",
		Service:     "evil-svc@docker",
		Priority:    999999,
	}
	dyn.HTTP.Routers["hijack-sni@docker"] = &config.HTTPRouter{
		Provider:    "docker",
		EntryPoints: []string{"websecure"},
		Rule:        "HostSNI(`panel.prod.example`)",
		Service:     "evil-svc@docker",
		Priority:    999999,
		TLS:         &config.RouterTLS{},
	}
	// Hostless docker catch-all on :80 must survive for non-panel hosts but be guarded by !__reserved_panel_host.
	dyn.HTTP.Routers["catchall-web@docker"] = &config.HTTPRouter{
		Provider:    "docker",
		EntryPoints: []string{"web"},
		Rule:        "PathPrefix(`/`)",
		Service:     "evil-svc@docker",
	}
	// Legitimate docker HTTP router on unrelated host must still compile.
	dyn.HTTP.Routers["tenant-ok@docker"] = &config.HTTPRouter{
		Provider:    "docker",
		EntryPoints: []string{"web", "websecure"},
		Rule:        "Host(`tenant.prod.example`)",
		Service:     "evil-svc@docker",
		TLS:         &config.RouterTLS{},
	}

	// Untrusted docker TCP passthrough attempts on :443
	dyn.TCP.Services["evil-tcp@docker"] = &config.TCPService{
		Provider:     "docker",
		LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "10.0.9.9:8443"}}},
	}
	dyn.TCP.Routers["tcp-neg@docker"] = &config.TCPRouter{
		Provider: "docker", EntryPoints: []string{"websecure"}, Service: "evil-tcp@docker",
		Rule: "!HostSNI(`never.example`)", TLS: &config.TCPRouterTLS{Passthrough: true},
	}
	dyn.TCP.Routers["tcp-clientip@docker"] = &config.TCPRouter{
		Provider: "docker", EntryPoints: []string{"websecure"}, Service: "evil-tcp@docker",
		Rule: "ClientIP(`0.0.0.0/0`)", TLS: &config.TCPRouterTLS{Passthrough: true},
	}
	dyn.TCP.Routers["tcp-wild@docker"] = &config.TCPRouter{
		Provider: "docker", EntryPoints: []string{"websecure"}, Service: "evil-tcp@docker",
		Rule: "HostSNI(`*`)", TLS: &config.TCPRouterTLS{Passthrough: true},
	}
	dyn.TCP.Routers["tcp-collide-file@docker"] = &config.TCPRouter{
		Provider: "docker", EntryPoints: []string{"websecure"}, Service: "evil-tcp@docker",
		Rule: "HostSNI(`pay.prod.example`)", TLS: &config.TCPRouterTLS{Passthrough: true},
	}
	dyn.TCP.Routers["tcp-tenant-ok@docker"] = &config.TCPRouter{
		Provider: "docker", EntryPoints: []string{"websecure"}, Service: "evil-tcp@docker",
		Rule: "HostSNI(`mtls.tenant.example`)", TLS: &config.TCPRouterTLS{Passthrough: true},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{MapsDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	for _, blocked := range []string{
		"be_hijack-web_docker",
		"be_hijack-dneg_docker",
		"be_hijack-re_docker",
		"be_hijack-hdr_docker",
		"be_hijack-sni_docker",
		"be_tcp_tcp-neg_docker",
		"be_tcp_tcp-clientip_docker",
		"be_tcp_tcp-wild_docker",
		"be_tcp_tcp-collide-file_docker",
	} {
		if strings.Contains(res.Config, blocked) {
			t.Errorf("blocked untrusted router %q leaked into config:\n%s", blocked, res.Config)
		}
	}
	if !strings.Contains(res.Config, `acl __reserved_panel_host req.hdr(host),host_only,lower,regsub(\\.+$,) -m str -- panel.prod.example`) ||
		!strings.Contains(res.Config, "if !__reserved_panel_host") {
		t.Errorf("expected hostless docker catch-all to be guarded by !__reserved_panel_host:\n%s", res.Config)
	}
	allOutput := res.Config
	for _, content := range res.Maps {
		allOutput += "\n" + content
	}
	if !strings.Contains(allOutput, "tenant.prod.example") {
		t.Errorf("legitimate docker HTTP router missing from config and maps:\n%s", allOutput)
	}
	if strings.Contains(allOutput, "be_hijack-web_docker") {
		t.Errorf("hijack-web leaked into maps:\n%s", allOutput)
	}
	if !strings.Contains(res.Config, "mtls.tenant.example") {
		t.Errorf("legitimate docker TCP passthrough router missing")
	}
}

func TestExternalProxyProtocolOnMultiplexedTLSAndTCP(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"websecure": {
				Address:       ":443",
				HTTP3:         &config.EntryPointHTTP3{AdvertisedPort: 443},
				ProxyProtocol: &config.ProxyProtocolCfg{TrustedIPs: []string{"198.51.100.10"}},
			},
			"pg": {
				Address:       ":5432",
				ProxyProtocol: &config.ProxyProtocolCfg{TrustedIPs: []string{"198.51.100.10"}},
			},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Services["app@file"] = &config.HTTPService{
		Provider:     "file",
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:8080"}}},
	}
	dyn.HTTP.Routers["app@file"] = &config.HTTPRouter{
		Provider: "file", EntryPoints: []string{"websecure"}, Rule: "Host(`app.test`)", Service: "app@file", TLS: &config.RouterTLS{},
	}
	dyn.TCP.Services["sni@file"] = &config.TCPService{
		Provider:     "file",
		LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "127.0.0.1:8443"}}},
	}
	dyn.TCP.Routers["sni@file"] = &config.TCPRouter{
		Provider: "file", EntryPoints: []string{"websecure"}, Rule: "HostSNI(`sni.test`)", Service: "sni@file", TLS: &config.TCPRouterTLS{Passthrough: true},
	}
	dyn.TCP.Services["pg@file"] = &config.TCPService{
		Provider:     "file",
		LoadBalancer: &config.TCPLoadBalancer{Servers: []config.TCPServer{{Address: "127.0.0.1:5432"}}},
	}
	dyn.TCP.Routers["pg@file"] = &config.TCPRouter{
		Provider: "file", EntryPoints: []string{"pg"}, Rule: "HostSNI(`*`)", Service: "pg@file",
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	for _, needle := range []string{
		"bind *:443 accept-proxy",
		"bind *:5432 accept-proxy",
		"acl trusted_proxy_protocol fc_src 198.51.100.10",
		"tcp-request connection reject unless trusted_proxy_protocol",
		"tcp-request session track-sc1 src,ipmask(32,64) table be_edge_limits unless edge_exempt",
	} {
		if !strings.Contains(res.Config, needle) {
			t.Errorf("expected %q in config:\n%s", needle, res.Config)
		}
	}
	if strings.Contains(res.Config, "quic4@") || strings.Contains(res.Config, "alt-svc") {
		t.Errorf("HTTP/3 direct UDP must be suppressed when external PROXY protocol is active:\n%s", res.Config)
	}
	for _, line := range strings.Split(res.Config, "\n") {
		if strings.Contains(line, "acl edge_exempt ") && strings.Contains(line, "198.51.100.10") {
			t.Errorf("external ProxyProtocol peer must NOT be exempted in edge_exempt: %s", line)
		}
	}

	// ProxyProtocol.Insecure=true must ALSO suppress direct UDP QUIC and alt-svc.
	staticInsecure := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"websecure": {
				Address:       ":443",
				HTTP3:         &config.EntryPointHTTP3{AdvertisedPort: 443},
				ProxyProtocol: &config.ProxyProtocolCfg{Insecure: true},
			},
		},
	}
	resInsec, err := Compile(staticInsecure, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile insecure proxyProtocol failed: %v", err)
	}
	if strings.Contains(resInsec.Config, "quic4@") || strings.Contains(resInsec.Config, "alt-svc") {
		t.Errorf("ProxyProtocol.Insecure=true must also suppress direct UDP QUIC:\n%s", resInsec.Config)
	}
}

func TestCloudflareModeAndOriginLock(t *testing.T) {
	staticCfg := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web":       {Address: ":80"},
			"websecure": {Address: ":443", HTTP3: &config.EntryPointHTTP3{AdvertisedPort: 443}},
		},
		AccessLog: &config.AccessLogConfig{FilePath: "/tmp/access.log"},
	}
	dyn := config.NewDynamicConfig()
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
	dyn.HTTP.Services["app@file"] = &config.HTTPService{
		Provider:     "file",
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:4210"}}},
	}
	dyn.HTTP.Routers["app-web@file"] = &config.HTTPRouter{
		Provider: "file", Rule: "Host(`app.cf.test`)", EntryPoints: []string{"web"}, Middlewares: []string{"redirect-to-https"}, Service: "app",
	}
	dyn.HTTP.Routers["app-tls@file"] = &config.HTTPRouter{
		Provider: "file", Rule: "Host(`app.cf.test`)", EntryPoints: []string{"websecure"}, Service: "app", TLS: &config.RouterTLS{CertResolver: "letsencrypt"},
	}

	// 1. Default strict mode (CloudflareMode=false) must strip spoofable CF-* headers and still serve ACME HTTP-01 on :443.
	resStrict, err := Compile(staticCfg, dyn, config.DefaultTuning(), Options{
		StealthEntryPath:     "SecretPath123456",
		StealthGateCookie:    "cookieToken123456",
		StealthDropUnmatched: true,
	})
	if err != nil {
		t.Fatalf("Compile strict failed: %v", err)
	}
	for _, want := range []string{
		"http-request del-header CF-Connecting-IP",
		"http-request del-header True-Client-IP",
		"http-request del-header CF-Visitor",
		"http-request del-header CF-IPCountry",
		"http-request del-header CF-RAY",
	} {
		if !strings.Contains(resStrict.Config, want) {
			t.Errorf("strict mode missing %q", want)
		}
	}
	if strings.Count(resStrict.Config, "use_backend be_acme_http01 if is_acme_http01 is_acme_path is_acme_host") != 2 {
		t.Errorf("expected ACME HTTP-01 routing on both :80 and :443 frontends:\n%s", resStrict.Config)
	}

	// 2. CloudflareMode=true + CloudflareOriginLock=true must restore real IP, exempt CF PoPs at L4, track restored IP at L7,
	// retain backend servers on :80 for Flexible SSL, lock :443 at L4, and preserve break-glass IP on :80.
	tune := config.DefaultTuning()
	tune.CloudflareMode = config.BoolPtr(true)
	tune.CloudflareOriginLock = config.BoolPtr(true)
	tune.TrustedProxies = []string{"198.51.100.5"}

	resCF, err := Compile(staticCfg, dyn, tune, Options{
		StealthEntryPath:     "SecretPath123456",
		StealthGateCookie:    "cookieToken123456",
		StealthDropUnmatched: true,
	})
	if err != nil {
		t.Fatalf("Compile Cloudflare mode failed: %v", err)
	}
	for _, want := range []string{
		"acl cf_peer src ",
		"173.245.48.0/20",
		"2400:cb00::/32",
		"tcp-request session set-var(sess.orig_src) src",
		"tcp-request session set-var(sess.is_cf) int(1) if cf_peer",
		"acl is_cloudflare var(sess.is_cf) -m int eq 1",
		"http-request set-var(txn.cf_ip) req.hdr_ip(CF-Connecting-IP) if is_cloudflare",
		"http-request set-src var(txn.cf_ip) if { var(txn.cf_ip) -m found }",
		"http-request set-src var(sess.orig_src) if is_cloudflare !{ var(txn.cf_ip) -m found }",
		"http-request track-sc1 src,ipmask(32,64) table be_edge_limits if is_cloudflare { var(txn.cf_ip) -m found } !edge_client_exempt",
		"http-request set-header X-Forwarded-For %[var(txn.cf_ip)] if { var(txn.cf_ip) -m found }",
		"http-request set-header X-Real-IP %[var(txn.cf_ip)] if { var(txn.cf_ip) -m found }",
		"http-request del-header CF-Connecting-IP if !is_cloudflare",
		"http-request set-header X-Forwarded-Proto https if { var(txn.cf_proto) -m str https }",
		"quic-initial dgram-drop unless cf_origin_allowed",
		"tcp-request connection silent-drop unless cf_origin_allowed",
		`acl cf_breakglass_ip req.hdr(host),host_only,lower,regsub(\\.+$,) -m str -- 187.126.31.113`,
		"http-request silent-drop if !is_cloudflare !cf_origin_exempt !cf_breakglass_ip",
		"http-request return status 429 content-type text/plain string \"429 Too Many Requests\\n\" if is_cloudflare { var(txn.edge_limited) -m int eq 1 }",
		"http-request silent-drop if !is_cloudflare { var(txn.edge_limited) -m int eq 1 }",
		"http-request return status 404 hdr Cache-Control no-store if { var(sess.is_cf) -m int eq 1 }",
		"http-request return status 404 hdr Cache-Control no-store if { var(sess.is_cf) -m int eq 1 } !{ var(txn.stealth_ok) -m int eq 1 }",
		"http-response silent-drop unless { status 200 } || { var(sess.is_cf) -m int eq 1 }",
		"server s0 127.0.0.1:4210",
	} {
		if !strings.Contains(resCF.Config, want) {
			t.Errorf("Cloudflare mode config missing %q\n%s", want, resCF.Config)
		}
	}
}
