package compiler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dokploy/dokploy-haproxy/internal/config"
)

func TestRedirectSchemeToHTTPKeepsBackendServers(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web": {Address: ":80"},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["to-http"] = &config.HTTPMiddleware{
		RedirectScheme: &config.RedirectSchemeMW{Scheme: "http"},
	}
	dyn.HTTP.Routers["http-router"] = &config.HTTPRouter{
		Rule:        "Host(`http.test`)",
		EntryPoints: []string{"web"},
		Middlewares: []string{"to-http"},
		Service:     "http-svc",
	}
	dyn.HTTP.Services["http-svc"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers: []config.HTTPServer{{URL: "http://127.0.0.1:8080"}},
		},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if !strings.Contains(res.Config, "server s0 127.0.0.1:8080") {
		t.Fatalf("expected redirectScheme.scheme=http on :80 to keep backend server, got:\n%s", res.Config)
	}
}

func TestPassHostHeaderFalseMultipleServersUsesPerServerAuthority(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web": {Address: ":80"},
		},
	}
	passHost := false
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Routers["multi"] = &config.HTTPRouter{
		Rule:        "Host(`multi.test`)",
		EntryPoints: []string{"web"},
		Service:     "multi-svc",
	}
	dyn.HTTP.Services["multi-svc"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{
			PassHostHeader: &passHost,
			Sticky:         &config.StickyConfig{Cookie: &config.StickyCookie{Name: "SESSION"}},
			Servers: []config.HTTPServer{
				{URL: "http://127.0.0.1:9991"},
				{URL: "http://127.0.0.2:9991"},
			},
		},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	for _, needle := range []string{
		"no option redispatch",
		"req.cook(SESSION) -m str -- s0",
		"http-request set-var(txn.rr) rand(2) unless { var(txn.srv) -m found }",
		"{ srv_is_up(s0) }",
		"http-request set-header Host 127.0.0.1:9991 if { var(txn.srv) -m int eq 0 }",
		"http-request set-header Host 127.0.0.2:9991 if { var(txn.srv) -m int eq 1 }",
		"use-server s1 if { var(txn.srv) -m int eq 1 }",
	} {
		if !strings.Contains(res.Config, needle) {
			t.Fatalf("expected %q in multi-server PassHostHeader=false config, got:\n%s", needle, res.Config)
		}
	}
}

func TestMiddlewareChainAllowsRepeatedMiddlewareAndBreaksCycles(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web": {Address: ":80"},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["add-v1"] = &config.HTTPMiddleware{
		AddPrefix: &config.AddPrefixMW{Prefix: "/v1"},
	}
	dyn.HTTP.Middlewares["double-prefix"] = &config.HTTPMiddleware{
		Chain: &config.ChainMW{Middlewares: []string{"add-v1", "add-v1"}},
	}
	dyn.HTTP.Routers["chain-r"] = &config.HTTPRouter{
		Rule:        "Host(`chain.test`)",
		EntryPoints: []string{"web"},
		Middlewares: []string{"double-prefix"},
		Service:     "svc",
	}
	dyn.HTTP.Services["svc"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers: []config.HTTPServer{{URL: "http://127.0.0.1:8080"}},
		},
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if strings.Count(res.Config, "http-request set-path /v1%[path]") != 2 {
		t.Fatalf("expected repeated middleware emitted twice, got:\n%s", res.Config)
	}
}

func TestWeightedServiceNormalizesAcrossUnequalReplicaCounts(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"web": {Address: ":80"},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Services["one-rep"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers: []config.HTTPServer{{URL: "http://10.0.0.1:8080"}},
		},
	}
	dyn.HTTP.Services["two-rep"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers: []config.HTTPServer{
				{URL: "http://10.0.0.2:8080"},
				{URL: "http://10.0.0.3:8080"},
			},
		},
	}
	dyn.HTTP.Services["split"] = &config.HTTPService{
		Weighted: &config.HTTPWeighted{
			Services: []config.WeightedServiceRef{
				{Name: "one-rep", Weight: 1},
				{Name: "two-rep", Weight: 1},
			},
		},
	}
	dyn.HTTP.Routers["split-r"] = &config.HTTPRouter{
		Rule:        "Host(`split.test`)",
		EntryPoints: []string{"web"},
		Service:     "split",
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	// one-rep (1 replica, weight 1) must get weight 2; two-rep (2 replicas, weight 1) must each get weight 1 -> 50/50 split!
	if !strings.Contains(res.Config, "server s0 10.0.0.1:8080 weight 2") ||
		!strings.Contains(res.Config, "server s1 10.0.0.2:8080 weight 1") ||
		!strings.Contains(res.Config, "server s2 10.0.0.3:8080 weight 1") {
		t.Fatalf("expected normalized weights (2, 1, 1), got:\n%s", res.Config)
	}
}

func TestStripPrefixMultiPrefixDoesNotTrustClientForwardedPrefix(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{"web": {Address: ":80"}},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["sp"] = &config.HTTPMiddleware{
		StripPrefix: &config.StripPrefixMW{Prefixes: []string{"/api////", "/api/v1"}},
	}
	dyn.HTTP.Middlewares["sp-twice"] = &config.HTTPMiddleware{
		Chain: &config.ChainMW{Middlewares: []string{"sp", "sp"}},
	}
	dyn.HTTP.Services["svc"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:8080"}}},
	}
	dyn.HTTP.Routers["r"] = &config.HTTPRouter{
		Rule:        "Host(`sp.test`)",
		EntryPoints: []string{"web"},
		Middlewares: []string{"sp-twice"},
		Service:     "svc",
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if strings.Contains(res.Config, "req.hdr(X-Forwarded-Prefix) -m found") {
		t.Fatalf("multi-prefix StripPrefix must not guard second prefix on client-supplied X-Forwarded-Prefix:\n%s", res.Config)
	}
	if strings.Count(res.Config, "http-request unset-var(txn.sp_") != 2 {
		t.Fatalf("expected unset-var before each repeated StripPrefix invocation:\n%s", res.Config)
	}
	// Trimming before sorting must place /api/v1 (index 1) ahead of /api (index 2).
	v1Idx := strings.Index(res.Config, "int(1) if !{ var(txn.sp_")
	if v1Idx < 0 || !strings.Contains(res.Config[v1Idx:v1Idx+140], "/api/v1") {
		t.Fatalf("expected /api/v1 sorted ahead of trimmed /api:\n%s", res.Config)
	}
}

func TestNumericClampingChunkedIPAllowListAndHostOnlyRedirect(t *testing.T) {
	static := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{"web": {Address: ":80"}},
	}
	cidrs := make([]string, 60)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("10.0.%d.0/24", i)
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["big-allow"] = &config.HTTPMiddleware{
		IPAllowList: &config.IPAllowListMW{SourceRange: cidrs},
	}
	dyn.HTTP.Middlewares["huge-rl"] = &config.HTTPMiddleware{
		RateLimit: &config.RateLimitMW{Average: 100, Period: "1500000s"},
	}
	dyn.HTTP.Middlewares["huge-comp"] = &config.HTTPMiddleware{
		Compress: &config.CompressMW{MinResponseBodyBytes: 99_999_999},
	}
	dyn.HTTP.Middlewares["huge-retry"] = &config.HTTPMiddleware{
		Retry: &config.RetryMW{Attempts: 500},
	}
	dyn.HTTP.Middlewares["redir-port"] = &config.HTTPMiddleware{
		RedirectScheme: &config.RedirectSchemeMW{Scheme: "https", Port: "8443", Permanent: true},
	}
	dyn.HTTP.Services["svc"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{Servers: []config.HTTPServer{{URL: "http://127.0.0.1:8080"}}},
		HAProxy:      &config.ServiceTune{MaxConn: 99_999_999},
	}
	dyn.HTTP.Routers["r1"] = &config.HTTPRouter{
		Rule:        "Host(`clamp.test`)",
		EntryPoints: []string{"web"},
		Middlewares: []string{"big-allow", "huge-rl", "huge-comp", "huge-retry"},
		Service:     "svc",
	}
	dyn.HTTP.Routers["r2"] = &config.HTTPRouter{
		Rule:        "Host(`[2001:db8::1]`)",
		EntryPoints: []string{"web"},
		Middlewares: []string{"redir-port"},
		Service:     "svc",
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	for _, needle := range []string{
		"expire 2147483s",
		"compression minsize-res 10485760",
		"retries 20",
		"maxconn 1000000",
		"req.hdr(host),host_only",
	} {
		if !strings.Contains(res.Config, needle) {
			t.Errorf("expected %q in config:\n%s", needle, res.Config)
		}
	}
	// Chunked ACL must keep every line well under HAProxy's 64-arg limit.
	aclLines := 0
	for _, line := range strings.Split(res.Config, "\n") {
		if strings.Contains(line, "acl ipallow_big-allow_") {
			aclLines++
			if len(strings.Fields(line)) > 40 {
				t.Errorf("ipAllowList ACL line too long (%d words): %s", len(strings.Fields(line)), line)
			}
		}
	}
	if aclLines < 2 {
		t.Errorf("expected 60 CIDRs to be split across >=2 ACL lines, got %d", aclLines)
	}
}

func TestPositiveDurationsChunkedMatchersAndValidMapHost(t *testing.T) {
	if got := SanitizePositiveDuration("0s", "10s"); got != "10s" {
		t.Fatalf("expected 0s rejected by SanitizePositiveDuration, got %q", got)
	}
	if got := SanitizePositiveDuration("500us", "10s"); got != "10s" {
		t.Fatalf("expected sub-ms 500us rejected by SanitizePositiveDuration, got %q", got)
	}
	if got := SanitizeDuration("0s", "5s"); got != "0s" {
		t.Fatalf("expected SanitizeDuration to keep 0s for timeouts, got %q", got)
	}
	if _, err := SanitizeCustomDefaultsDirective("compression minsize-res 4294967296"); err == nil {
		t.Fatalf("expected huge compression minsize-res to be rejected")
	}
	if validMapHost("[2001") || ValidateHostname("[2001") {
		t.Fatalf("malformed IPv6 bracket fragment must be rejected by validMapHost and ValidateHostname")
	}
	if !ValidateHostname("[2001:db8::1]") || validMapHost("[2001:db8::1]") {
		t.Fatalf("valid IPv6 literal should pass ValidateHostname and bypass colon-delimited map")
	}

	static := &config.StaticConfig{EntryPoints: map[string]*config.EntryPoint{"web": {Address: ":80"}}}
	dyn := config.NewDynamicConfig()
	ips := make([]string, 65)
	for i := range ips {
		ips[i] = fmt.Sprintf("`10.2.%d.1`", i)
	}
	orPaths := make([]string, 35)
	for i := range orPaths {
		orPaths[i] = fmt.Sprintf("PathRegexp(`^/p%d/`)", i)
	}
	dyn.HTTP.Services["v6"] = &config.HTTPService{
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers:     []config.HTTPServer{{URL: "http://[fd00::10]:8080", Weight: 999}},
			HealthCheck: &config.HealthCheckCfg{Path: "/health", Interval: "0s", Timeout: "500us"},
		},
	}
	dyn.HTTP.Routers["big-ip"] = &config.HTTPRouter{
		Rule: fmt.Sprintf("ClientIP(%s)", strings.Join(ips, ", ")), EntryPoints: []string{"web"}, Service: "v6",
	}
	dyn.HTTP.Routers["big-or"] = &config.HTTPRouter{
		Rule: strings.Join(orPaths, " || "), EntryPoints: []string{"web"}, Service: "v6",
	}

	res, err := Compile(static, dyn, config.DefaultTuning(), Options{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	for lineNo, line := range strings.Split(res.Config, "\n") {
		if n := len(strings.Fields(line)); n > 50 {
			t.Errorf("line %d exceeds safe HAProxy word count (%d): %s", lineNo+1, n, line)
		}
	}
	for _, needle := range []string{
		"hdr Host [fd00::10]",
		"check inter 10s",
		"timeout check 5s",
		"weight 256",
	} {
		if !strings.Contains(res.Config, needle) {
			t.Errorf("expected %q in config:\n%s", needle, res.Config)
		}
	}
}
