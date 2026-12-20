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

	srv := NewServer("127.0.0.1:0", &stubProvider{dyn: dyn})
	handler := srv.Handler()

	for _, ep := range []string{"/api/rawdata", "/api/http/middlewares"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned status %d", ep, rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, secretHash) || strings.Contains(body, "secretsha1hash") {
			t.Fatalf("%s leaked password hash in response: %s", ep, body)
		}
		if !strings.Contains(body, "alice:[redacted]") || !strings.Contains(body, "bob:[redacted]") {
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
		"    http-request set-header X-Forwarded-Proto https\n" +
		"    http-request silent-drop unless __stealth_valid_cookie\n"
	got := redactGeneratedConfig(cfg)
	if strings.Contains(got, "private") || strings.Count(got, "<REDACTED>") != 4 ||
		!strings.Contains(got, "http-request set-header X-Forwarded-Proto https") ||
		!strings.Contains(got, "silent-drop unless __stealth_valid_cookie") {
		t.Fatalf("configuration must redact stealth + sensitive headers while retaining safe lines, got:\n%s", got)
	}
}
