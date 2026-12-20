package compiler

import (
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
	if !strings.Contains(res.Config, "http-request set-header Host 127.0.0.1:9991 if { var(txn.rr) -m int eq 0 }") ||
		!strings.Contains(res.Config, "http-request set-header Host 127.0.0.2:9991 if { var(txn.rr) -m int eq 1 }") ||
		!strings.Contains(res.Config, "use-server s1 if { var(txn.rr) -m int eq 1 }") {
		t.Fatalf("expected per-server Host rewrite + use-server, got:\n%s", res.Config)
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
