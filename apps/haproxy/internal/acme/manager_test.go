package acme

import (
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
