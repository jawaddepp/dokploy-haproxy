package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokploy/dokploy-haproxy/internal/config"
	"golang.org/x/crypto/bcrypt"
)

func TestBasicAuthBcryptAPR1TokenAndACME(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cr3t!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	// Exact vector from `openssl passwd -apr1 -salt a1b2c3d4 mypassword`
	const apr1Hash = "$apr1$a1b2c3d4$DfGeyPqAAor.m67u34fB//"

	srv := NewServerWithToken("127.0.0.1:0", "boot-secret-token")
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["auth-demo@file"] = &config.HTTPMiddleware{
		BasicAuth: &config.BasicAuthMW{
			Users:        []string{"alice:" + string(hash), "bob:" + apr1Hash},
			Realm:        "Secret\"Inject\r\n",
			RemoveHeader: true,
			HeaderField:  "X-Auth-User",
		},
	}
	srv.UpdateMiddlewares(dyn)
	_ = srv.Present("example.com", "tok123", "tok123.thumb")

	// Missing internal token -> 403 Forbidden
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/internal/basic-auth?mw=auth-demo@file", nil)
	req.SetBasicAuth("alice", "s3cr3t!")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without internal token, got %d", rec.Code)
	}

	// Missing auth with valid token -> 401 + sanitized realm
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/basic-auth?mw=auth-demo@file", nil)
	req.Header.Set(InternalTokenHeader, "boot-secret-token")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if strings.ContainsAny(rec.Header().Get("X-Auth-Realm"), "\"\r\n") {
		t.Fatalf("realm was not sanitized: %q", rec.Header().Get("X-Auth-Realm"))
	}

	// Valid bcrypt credentials -> 200
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/basic-auth?mw=auth-demo@file", nil)
	req.Header.Set(InternalTokenHeader, "boot-secret-token")
	req.SetBasicAuth("alice", "s3cr3t!")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Dokploy-Remove-Header") != "true" || rec.Header().Get("X-Dokploy-Auth-User") != "alice" {
		t.Fatalf("unexpected headers: %+v", rec.Header())
	}

	// Valid APR1-MD5 credentials verified against real OpenSSL vector -> 200
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/basic-auth?mw=auth-demo@file", nil)
	req.Header.Set(InternalTokenHeader, "boot-secret-token")
	req.SetBasicAuth("bob", "mypassword")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for APR1-MD5 user, got %d", rec.Code)
	}

	// Wrong password -> 401
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/basic-auth?mw=auth-demo@file", nil)
	req.Header.Set(InternalTokenHeader, "boot-secret-token")
	req.SetBasicAuth("alice", "wrong")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", rec.Code)
	}

	// ACME HTTP-01 challenge response (public, no internal token required)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok123", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "tok123.thumb" {
		t.Fatalf("unexpected ACME challenge response: %d %q", rec.Code, rec.Body.String())
	}

	// ACME path traversal rejected
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/..%2Fsecret", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for malformed ACME token, got %d", rec.Code)
	}
}

func TestForwardAuthHeaderSpoofingAndErrorsRewrite(t *testing.T) {
	// Mock upstream auth server
	authUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Allowed-Key") == "valid" {
			// Verify non-allowlisted header was NOT sent to auth service
			if r.Header.Get("X-Secret-Body") != "" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Add("X-Auth-Request-User", "verified-user")
			w.Header().Add("X-Auth-Request-Groups", "ops")
			w.Header().Add("X-Auth-Request-Groups", "finance")
			// Intentionally omit X-Auth-Request-Role so we verify spoofed client header gets stripped!
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("X-Trigger-403") == "1" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authUpstream.Close()

	srv := NewServerWithToken("127.0.0.1:0", "tok")
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["sso@file"] = &config.HTTPMiddleware{
		ForwardAuth: &config.ForwardAuthMW{
			Address:                  authUpstream.URL + "/oauth2/auth",
			AuthRequestHeaders:       []string{"X-Allowed-Key", "X-Trigger-403"},
			AuthResponseHeaders:      []string{"X-Auth-Request-User", "X-Auth-Request-Role", "X-Auth-Request-Groups"},
			AuthResponseHeadersRegex: "^x-custom-auth-",
		},
	}
	dyn.HTTP.Middlewares["sso-errors@file"] = &config.HTTPMiddleware{
		Errors: &config.ErrorsMW{
			Status:         []string{"401", "403"},
			Query:          "/oauth2/sign_in?rd={url}",
			StatusRewrites: map[string]int{"401": 302},
		},
	}
	srv.UpdateMiddlewares(dyn)

	// 0. SSRF defense: loopback target MUST be blocked by default (502)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/internal/forward-auth?mw=sso@file&errors=sso-errors@file", nil)
	req.Header.Set(InternalTokenHeader, "tok")
	req.Header.Set("X-Allowed-Key", "valid")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected SSRF dialer to block loopback with 502, got %d", rec.Code)
	}

	// Enable loopback explicitly for mock upstream assertions
	srv.AllowLoopbackForTesting = true

	// 1. Authenticated request with spoofed client headers + multi-value response headers
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/forward-auth?mw=sso@file&errors=sso-errors@file", nil)
	req.Header.Set(InternalTokenHeader, "tok")
	req.Header.Set("X-Allowed-Key", "valid")
	req.Header.Set("X-Secret-Body", "should-not-forward")
	req.Header.Set("X-Auth-Request-Role", "superadmin-spoof")
	req.Header.Set("X-Custom-Auth-Admin", "true")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	delHeaders := strings.ToLower(rec.Header().Get("X-Dokploy-Del-Headers"))
	for _, mustStrip := range []string{"x-auth-request-user", "x-auth-request-role", "x-custom-auth-admin"} {
		if !strings.Contains(delHeaders, mustStrip) {
			t.Fatalf("expected %q in X-Dokploy-Del-Headers, got %q", mustStrip, delHeaders)
		}
	}
	if rec.Header().Get("X-Copy-Back-X-Auth-Request-User") != "verified-user" {
		t.Fatalf("expected verified user header, got %q", rec.Header().Get("X-Copy-Back-X-Auth-Request-User"))
	}
	if groups := rec.Header().Values("X-Copy-Back-X-Auth-Request-Groups"); len(groups) != 2 {
		t.Fatalf("expected 2 copied group header values, got %+v", groups)
	}

	// 2. Unauthenticated 401 -> paired errors middleware rewrites 401 to 302
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/forward-auth?mw=sso@file&errors=sso-errors@file", nil)
	req.Header.Set(InternalTokenHeader, "tok")
	req.Header.Set("X-Dokploy-Scheme", "https")
	req.Header.Set("X-Dokploy-Host", "panel.example.com")
	req.Header.Set("X-Forwarded-Uri", "/settings")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 rewrite, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Location"), "/oauth2/sign_in?rd=https%3A%2F%2Fpanel.example.com%2Fsettings") {
		t.Fatalf("unexpected redirect location: %q", rec.Header().Get("Location"))
	}

	// 3. 403 Forbidden is NOT rewritten to 302 when only 401 is mapped in statusRewrites
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/forward-auth?mw=sso@file&errors=sso-errors@file", nil)
	req.Header.Set(InternalTokenHeader, "tok")
	req.Header.Set("X-Trigger-403", "1")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 to be preserved, got %d", rec.Code)
	}
}

func TestBasicAuthUsersFileJail(t *testing.T) {
	allowedDir := t.TempDir()
	outsideDir := t.TempDir()

	const apr1Hash = "$apr1$a1b2c3d4$DfGeyPqAAor.m67u34fB//"
	allowedFile := filepath.Join(allowedDir, "htpasswd")
	outsideFile := filepath.Join(outsideDir, "secret")
	if err := os.WriteFile(allowedFile, []byte("inside:"+apr1Hash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, []byte("outside:"+apr1Hash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := NewServerWithToken("127.0.0.1:0", "tok")
	srv.AllowedUsersDir = allowedDir
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["ok@file"] = &config.HTTPMiddleware{BasicAuth: &config.BasicAuthMW{UsersFile: allowedFile}}
	dyn.HTTP.Middlewares["escape@file"] = &config.HTTPMiddleware{BasicAuth: &config.BasicAuthMW{UsersFile: outsideFile}}
	srv.UpdateMiddlewares(dyn)

	// Allowed path works
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/internal/basic-auth?mw=ok@file", nil)
	req.Header.Set(InternalTokenHeader, "tok")
	req.SetBasicAuth("inside", "mypassword")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for jailed usersFile, got %d", rec.Code)
	}

	// Escaped path MUST be rejected (401)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/basic-auth?mw=escape@file", nil)
	req.Header.Set(InternalTokenHeader, "tok")
	req.SetBasicAuth("outside", "mypassword")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for usersFile outside jail, got %d", rec.Code)
	}

	// Overlong password (>256 bytes) MUST be rejected before hashing
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/internal/basic-auth?mw=ok@file", nil)
	req.Header.Set(InternalTokenHeader, "tok")
	req.SetBasicAuth("inside", strings.Repeat("A", 300))
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for >256 byte password, got %d", rec.Code)
	}
}

func TestForwardAuthSSRFAndProtectedHeaders(t *testing.T) {
	srv := NewServerWithToken("127.0.0.1:0", "tok")
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Middlewares["docker-panel@docker"] = &config.HTTPMiddleware{
		Provider:    "docker",
		ForwardAuth: &config.ForwardAuthMW{Address: "http://dokploy:3000/api/health"},
	}
	dyn.HTTP.Middlewares["docker-rfc1918@docker"] = &config.HTTPMiddleware{
		Provider:    "docker",
		ForwardAuth: &config.ForwardAuthMW{Address: "http://10.0.0.5:8080/auth"},
	}
	dyn.HTTP.Middlewares["file-gcp-meta@file"] = &config.HTTPMiddleware{
		Provider:    "file",
		ForwardAuth: &config.ForwardAuthMW{Address: "http://metadata.google.internal/computeMetadata/v1/"},
	}
	srv.UpdateMiddlewares(dyn)

	for _, mw := range []string{"docker-panel@docker", "docker-rfc1918@docker", "file-gcp-meta@file"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/internal/forward-auth?mw="+mw, nil)
		req.Header.Set(InternalTokenHeader, "tok")
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 SSRF block for %s, got %d", mw, rec.Code)
		}
	}

	// Verify protected headers are never forwarded by authResponseHeadersRegex
	if !isProtectedHeaderName("host") || !isProtectedHeaderName("x-forwarded-for") || !isProtectedHeaderName("x-dokploy-token") {
		t.Fatalf("expected host, x-forwarded-for, x-dokploy-* to be protected")
	}
	if isProtectedHeaderName("x-auth-user") {
		t.Fatalf("legitimate x-auth-user should not be blocked")
	}
}
