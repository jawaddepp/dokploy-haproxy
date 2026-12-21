package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dokploy/dokploy-haproxy/internal/config"
	"github.com/dokploy/dokploy-haproxy/internal/haproxy"
)

type stubProvider struct {
	dyn         *config.DynamicConfig
	ready       bool
	readyReason string
}

func (s *stubProvider) HAProxyStatus() haproxy.StatusSnapshot {
	return haproxy.StatusSnapshot{Running: true, Ready: s.ready, Version: "3.5.1"}
}
func (s *stubProvider) Ready() (bool, string)                 { return s.ready, s.readyReason }
func (s *stubProvider) CurrentDynamic() *config.DynamicConfig { return s.dyn }
func (s *stubProvider) CurrentTuning() config.TuningConfig    { return config.DefaultTuning() }
func (s *stubProvider) CurrentConfig() (string, error)        { return "global\n", nil }
func (s *stubProvider) CertSummary() CertSummary              { return CertSummary{} }
func (s *stubProvider) Warnings() []string                    { return nil }

func TestAPIRedactsBasicAuthPasswordHashes(t *testing.T) {
	dyn := config.NewDynamicConfig()
	secretHash := "$2b$10$abcdefghijklmnopqrstuv1234567890ABCDEFGHIJKLMNOPQRSTUV"
	dyn.HTTP.Middlewares["admin-auth@file"] = &config.HTTPMiddleware{
		Provider: "file",
		BasicAuth: &config.BasicAuthMW{
			Users: []string{"alice:" + secretHash, "bob:{SHA}secretsha1hash"},
			Realm: "Restricted",
		},
	}

	dyn.HTTP.Middlewares["hdrs@file"] = &config.HTTPMiddleware{
		Provider: "file",
		Headers: &config.HeadersMW{
			CustomRequestHeaders:  map[string]string{"Authorization": "Bearer reqSecret"},
			CustomResponseHeaders: map[string]string{"X-Api-Key": "resSecret", "X-Safe": "public"},
		},
	}
	dyn.HTTP.Services["svc@file"] = &config.HTTPService{
		Provider: "file",
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers: []config.HTTPServer{{URL: "http://admin:urlSecret@127.0.0.1:8080"}},
			HealthCheck: &config.HealthCheckCfg{
				Path:    "/health",
				Headers: map[string]string{"Authorization": "Bearer hcSecret", "X-Probe": "ok"},
			},
		},
	}

	srv := NewServer("127.0.0.1:0", &stubProvider{dyn: dyn})
	handler := srv.Handler()

	for _, ep := range []string{"/api/rawdata", "/api/http/middlewares", "/api/http/services"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned status %d", ep, rec.Code)
		}
		body := rec.Body.String()
		for _, leaked := range []string{secretHash, "secretsha1hash", "reqSecret", "resSecret", "urlSecret", "hcSecret"} {
			if strings.Contains(body, leaked) {
				t.Fatalf("%s leaked %q in response: %s", ep, leaked, body)
			}
		}
		if ep != "/api/http/services" && (!strings.Contains(body, "alice:[redacted]") || !strings.Contains(body, "bob:[redacted]")) {
			t.Fatalf("%s expected redacted usernames, got: %s", ep, body)
		}
		var parsed any
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatalf("%s returned invalid JSON: %v", ep, err)
		}
	}

	// Ensure original in-memory BasicAuth config was NOT mutated by redaction
	if dyn.HTTP.Middlewares["admin-auth@file"].BasicAuth.Users[0] != "alice:"+secretHash {
		t.Fatalf("redaction mutated original BasicAuth users slice")
	}
}

func TestReadyEndpointReflectsProxyReadiness(t *testing.T) {
	unreadySrv := NewServer("127.0.0.1:0", &stubProvider{ready: false, readyReason: "haproxy not running"})
	rec := httptest.NewRecorder()
	unreadySrv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when not ready, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "haproxy not running") {
		t.Fatalf("expected failure reason in body, got %q", rec.Body.String())
	}

	readySrv := NewServer("127.0.0.1:0", &stubProvider{ready: true})
	rec2 := httptest.NewRecorder()
	readySrv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 when ready, got %d", rec2.Code)
	}
}

func TestRedactGeneratedConfigKeepsGateSecretsPrivate(t *testing.T) {
	const cfg = "    acl __stealth_magic_path path -m str -- /privateEntry /privateEntry/\n" +
		"    acl __stealth_valid_cookie req.cook(__dokploy_gate) -m str -- privateToken\n" +
		"    http-request set-header Authorization \"Bearer privateBearer\"\n" +
		"    http-response set-header X-Api-Key \"privateKey\"\n" +
		"    http-request add-header X-Auth-Token privateAdd\n" +
		"    http-check send meth GET uri /health?api_key=privateQuery ver HTTP/1.1 hdr Host app.test hdr Authorization \"Bearer privateHC\"\n" +
		"    acl acl_r0_0 req.hdr(X-Secret-Header) -m str -- privateACL\n" +
		"    acl acl_r0_1 urlp(token) -m str -- privateQP\n" +
		"    acl acl_r0_2 urlp(debug) -m found\n" +
		"    acl acl_r0_3 req.cook(session_id) -m str -- privateCookie\n" +
		"    http-request set-header X-Forwarded-Proto https\n" +
		"    http-request silent-drop unless __stealth_valid_cookie\n"
	got := redactGeneratedConfig(cfg)
	if strings.Contains(got, "private") ||
		!strings.Contains(got, "uri /health?api_key=%5Bredacted%5D ver HTTP/1.1 hdr Host app.test hdr Authorization <REDACTED>") ||
		!strings.Contains(got, "acl acl_r0_2 urlp(debug) -m found") ||
		!strings.Contains(got, "http-request set-header X-Forwarded-Proto https") ||
		!strings.Contains(got, "silent-drop unless __stealth_valid_cookie") {
		t.Fatalf("configuration must redact stealth + sensitive headers/healthchecks/ACLs/queries/cookies while retaining safe lines, got:\n%s", got)
	}
}

func TestRedactsRouterRulesAndURLSecretsInAPI(t *testing.T) {
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Routers["sec@file"] = &config.HTTPRouter{
		Provider: "file",
		Rule:     "Host(`api.test`) && Header(`X-Api-Key`, `superSecretHdr`) && Query(`token`, `superSecretQry`)",
		Service:  "svc",
	}
	dyn.HTTP.Services["svc@file"] = &config.HTTPService{
		Provider: "file",
		LoadBalancer: &config.HTTPLoadBalancer{
			Servers:     []config.HTTPServer{{URL: "http://user:superSecretPass@app:8080/?api_key=superSecretUrl"}},
			HealthCheck: &config.HealthCheckCfg{Path: "/health?token=superSecretHC"},
		},
	}
	dyn.HTTP.Middlewares["fa@file"] = &config.HTTPMiddleware{
		Provider: "file",
		ForwardAuth: &config.ForwardAuthMW{
			Address: "https://svc:superSecretFA@auth.example.com/verify?secret=superSecretFAQ",
		},
	}
	srv := NewServer("127.0.0.1:0", &stubProvider{dyn: dyn, ready: true})
	for _, ep := range []string{"/api/rawdata", "/api/http/routers", "/api/http/services", "/api/http/middlewares"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ep, nil))
		body := rec.Body.String()
		if strings.Contains(body, "superSecret") {
			t.Fatalf("%s leaked secret in JSON: %s", ep, body)
		}
	}
}
