package acme

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokploy/dokploy-haproxy/internal/config"
)

func TestSyncDefaultCertAndDesiredDomains(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(Options{
		CertsDir:    filepath.Join(dir, "certs"),
		CrtListPath: filepath.Join(dir, "crt-list.txt"),
	})

	static := &config.StaticConfig{
		CertificatesResolvers: map[string]*config.CertificateResolver{
			"letsencrypt": {
				ACME: &config.ACMEConfig{
					Email:   "ops@example.org",
					Storage: filepath.Join(dir, "acme.json"),
				},
			},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Routers["r1@file"] = &config.HTTPRouter{
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`app.prod.org`)",
		TLS:         &config.RouterTLS{CertResolver: "letsencrypt"},
	}

	changed, err := mgr.SyncStaticAndCustom(static, dyn)
	if err != nil {
		t.Fatalf("SyncStaticAndCustom: %v", err)
	}
	if !changed {
		t.Fatalf("expected initial crt-list sync to report changed=true")
	}

	raw, err := os.ReadFile(mgr.CrtListPath())
	if err != nil {
		t.Fatalf("read crt-list: %v", err)
	}
	if !strings.Contains(string(raw), "default.pem default.invalid") {
		t.Fatalf("expected default.pem in crt-list, got %q", string(raw))
	}

	// Second sync with no changes must be a no-op
	changed2, err := mgr.SyncStaticAndCustom(static, dyn)
	if err != nil || changed2 {
		t.Fatalf("expected second sync changed=false err=nil, got changed=%v err=%v", changed2, err)
	}

	if !isPublicDomain("app.prod.org") {
		t.Fatalf("expected app.prod.org to be public")
	}
	if isPublicDomain("dokploy.docker.localhost") || isPublicDomain("127.0.0.1") {
		t.Fatalf("expected local hostnames/IPs to be excluded from ACME")
	}

	// Verify Traefik certResolver inheritance semantics:
	// - r.TLS = {} (explicit empty) does NOT inherit entrypoint ACME
	// - r.TLS = nil on websecure with default certResolver DOES inherit unless covered by custom cert
	staticWithDefault := &config.StaticConfig{
		EntryPoints: map[string]*config.EntryPoint{
			"websecure": {
				Address: ":443",
				HTTP: &config.EntryPointHTTP{
					TLS: &config.RouterTLS{CertResolver: "letsencrypt"},
				},
			},
		},
	}
	dynInherit := config.NewDynamicConfig()
	dynInherit.HTTP.Routers["custom-only@file"] = &config.HTTPRouter{
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`custom.prod.org`)",
		TLS:         &config.RouterTLS{},
	}
	dynInherit.HTTP.Routers["inherit-me@file"] = &config.HTTPRouter{
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`auto.prod.org`)",
	}
	dynInherit.HTTP.Routers["covered-by-custom@file"] = &config.HTTPRouter{
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`sub.wildcard.org`)",
	}
	desired := collectDesiredCerts(staticWithDefault, dynInherit, map[string]bool{"*.wildcard.org": true})
	if _, ok := desired["letsencrypt|custom.prod.org"]; ok {
		t.Fatalf("explicit tls:{} without certResolver must NOT inherit entrypoint ACME")
	}
	if _, ok := desired["letsencrypt|auto.prod.org"]; !ok {
		t.Fatalf("router without tls block on TLS entrypoint should inherit entrypoint ACME")
	}
	if _, ok := desired["letsencrypt|sub.wildcard.org"]; ok {
		t.Fatalf("domain covered by wildcard custom cert should not trigger inherited ACME")
	}
}

func TestDNSChallengeProviderOffline(t *testing.T) {
	// RAW mode hands challenge values directly to a local provider. It needs
	// neither public DNS resolution nor an ACME account.
	events := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var challenge struct{ Domain, Token, KeyAuth string }
		if err := json.NewDecoder(r.Body).Decode(&challenge); err != nil || r.Method != "POST" || challenge.Domain != "app.example.org" || challenge.Token != "local-test" || challenge.KeyAuth != "local-auth" {
			t.Errorf("invalid challenge request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		events <- r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("HTTPREQ_ENDPOINT", srv.URL)
	t.Setenv("HTTPREQ_MODE", "RAW")
	t.Setenv("HTTPREQ_USERNAME", "test")
	t.Setenv("HTTPREQ_PASSWORD", "test")
	provider, err := buildDNSProvider("httpreq")
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Present("app.example.org", "local-test", "local-auth"); err != nil {
		t.Fatal(err)
	}
	if err := provider.CleanUp("app.example.org", "local-test", "local-auth"); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || <-events != "/present" || <-events != "/cleanup" {
		t.Fatal("missing or out-of-order DNS-01 callback")
	}
}

func TestAppendCrtListEntryDetectsSNIChange(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(Options{
		CertsDir:    filepath.Join(dir, "certs"),
		CrtListPath: filepath.Join(dir, "crt-list.txt"),
	})
	if err := os.MkdirAll(mgr.certsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(mgr.certsDir, "acme-app.pem")
	if err := os.WriteFile(mgr.crtListPath, []byte(mgr.defaultCert+" default.invalid\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	changed, _, _, err := mgr.appendCrtListEntry(certPath, []string{"app.example.org"})
	if err != nil || changed {
		t.Fatalf("new entry should report existingSNIChanged=false, got changed=%v err=%v", changed, err)
	}
	// Identical renewal keeps existingSNIChanged=false (zero-reload eligible)
	changed, _, _, err = mgr.appendCrtListEntry(certPath, []string{"app.example.org"})
	if err != nil || changed {
		t.Fatalf("unchanged SNI list should report existingSNIChanged=false, got changed=%v err=%v", changed, err)
	}
	// Adding a SAN to an existing cert MUST report existingSNIChanged=true so HAProxy reloads crt-list
	changed, _, _, err = mgr.appendCrtListEntry(certPath, []string{"app.example.org", "www.example.org"})
	if err != nil || !changed {
		t.Fatalf("modified SNI list must report existingSNIChanged=true, got changed=%v err=%v", changed, err)
	}
}

func TestSyncRetainsLastGoodStoreOnUnexpectedTruncation(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "acme.json")
	mgr := NewManager(Options{
		CertsDir:    filepath.Join(dir, "certs"),
		CrtListPath: filepath.Join(dir, "crt-list.txt"),
	})
	static := &config.StaticConfig{
		CertificatesResolvers: map[string]*config.CertificateResolver{
			"letsencrypt": {ACME: &config.ACMEConfig{Email: "ops@example.org", Storage: storePath}},
		},
	}
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Routers["r1@file"] = &config.HTTPRouter{
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`alpha.example.org`)",
		TLS:         &config.RouterTLS{CertResolver: "letsencrypt"},
	}
	dyn.HTTP.Routers["r2@file"] = &config.HTTPRouter{
		EntryPoints: []string{"websecure"},
		Rule:        "Host(`beta.example.org`)",
		TLS:         &config.RouterTLS{CertResolver: "letsencrypt"},
	}

	// Generate a real self-signed cert/key pair and seed acme.json with 2 real certificates.
	if err := os.MkdirAll(mgr.certsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ensureDefaultCertLocked(); err != nil {
		t.Fatal(err)
	}
	pemBytes, err := os.ReadFile(mgr.defaultCert)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(string(pemBytes), "-----BEGIN EC PRIVATE KEY-----", 2)
	if len(parts) != 2 {
		t.Fatalf("expected combined cert+key in default.pem")
	}
	certB64 := base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(parts[0]) + "\n"))
	keyB64 := base64.StdEncoding.EncodeToString([]byte("-----BEGIN EC PRIVATE KEY-----" + parts[1]))
	initialStore := traefikAcmeStore{
		"letsencrypt": {
			Certificates: []*traefikStoredCert{
				{Domain: traefikDomain{Main: "alpha.example.org"}, Certificate: certB64, Key: keyB64},
				{Domain: traefikDomain{Main: "beta.example.org"}, Certificate: certB64, Key: keyB64},
			},
		},
	}
	if err := saveAcmeStore(storePath, initialStore); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SyncStaticAndCustom(static, dyn); err != nil {
		t.Fatalf("initial SyncStaticAndCustom failed: %v", err)
	}
	// Drain notifyCh from healthy initial sync.
	select {
	case <-mgr.notifyCh:
	default:
	}
	if mgr.Summary().ACME != 2 {
		t.Fatalf("expected 2 installed ACME certs, got %d", mgr.Summary().ACME)
	}

	// Unexpectedly truncate acme.json to 0 bytes.
	if err := os.WriteFile(storePath, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SyncStaticAndCustom(static, dyn); err == nil {
		t.Fatalf("expected degraded error when previously populated acme.json is truncated to 0 bytes")
	}
	if mgr.Summary().ACME != 2 {
		t.Fatalf("expected both live ACME certs preserved during truncation, got %d", mgr.Summary().ACME)
	}
	// Degraded sync must NOT wake notifyCh.
	select {
	case <-mgr.notifyCh:
		t.Fatalf("degraded SyncStaticAndCustom must not wake background ACME loop")
	default:
	}
	// Background reconcileACME MUST also refuse to overwrite the truncated store.
	mgr.reconcileACME(context.Background())
	rawAfter, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(rawAfter) != 0 {
		t.Fatalf("reconcileACME must never overwrite truncated acme.json, got %q", string(rawAfter))
	}
}

func TestAppendCrtListEntryPropagatesReadError(t *testing.T) {
	dir := t.TempDir()
	// Make crtListPath a directory so os.ReadFile returns EISDIR (non-ENOENT error).
	badPath := filepath.Join(dir, "crt-list-dir")
	if err := os.MkdirAll(badPath, 0o700); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(Options{
		CertsDir:    filepath.Join(dir, "certs"),
		CrtListPath: badPath,
	})
	if _, _, _, err := mgr.appendCrtListEntry(filepath.Join(dir, "certs", "a.pem"), []string{"a.example.org"}); err == nil {
		t.Fatalf("expected appendCrtListEntry to propagate non-ENOENT read error")
	}
}

func TestSanitizeACMEEmailAndWildcardCoverage(t *testing.T) {
	for _, placeholder := range []string{"", "admin@localhost.localdomain", "test@localhost.com", "foo@bar.local", "x@host.invalid"} {
		if got := sanitizeACMEEmail(placeholder); got != "" {
			t.Errorf("expected placeholder email %q to sanitize to empty, got %q", placeholder, got)
		}
	}
	if got := sanitizeACMEEmail("ops@acecodex.com"); got != "ops@acecodex.com" {
		t.Errorf("expected real email preserved, got %q", got)
	}
	if !dnsNameCovers("*.acecodex.com", "preview.acecodex.com") {
		t.Errorf("expected wildcard cert to cover single-label subdomain")
	}
	if dnsNameCovers("*.acecodex.com", "a.b.acecodex.com") {
		t.Errorf("expected wildcard cert NOT to cover multi-label subdomain")
	}
	if dnsNameCovers("*.acecodex.com", "acecodex.com") {
		t.Errorf("expected wildcard cert NOT to cover apex domain")
	}
}
