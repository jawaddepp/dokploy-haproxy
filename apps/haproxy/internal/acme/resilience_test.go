package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dokploy/dokploy-haproxy/internal/config"
)

type spyPusher struct {
	pushes  int
	reloads int
	failPush bool
}

func (s *spyPusher) PushCertZeroReload(_, _ string, _ []byte, _ []string) error {
	s.pushes++
	if s.failPush {
		return os.ErrInvalid
	}
	return nil
}

func (s *spyPusher) ForceReload() error {
	s.reloads++
	return nil
}

func makeSelfSignedPEM(t *testing.T, dnsName string, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeAcmeStoreJSON(t *testing.T, path, domain string, serial int64) {
	t.Helper()
	certPEM, keyPEM := makeSelfSignedPEM(t, domain, serial)
	store := traefikAcmeStore{
		"letsencrypt": {
			Certificates: []*traefikStoredCert{
				{
					Domain:      traefikDomain{Main: domain},
					Certificate: base64.StdEncoding.EncodeToString(certPEM),
					Key:         base64.StdEncoding.EncodeToString(keyPEM),
					Store:       "default",
				},
			},
		},
	}
	raw, _ := json.Marshal(store)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write acme.json: %v", err)
	}
}

func TestAcmeSameFilenameRotationAndUnreadableStoreRetention(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "acme.json")
	certsDir := filepath.Join(dir, "certs")
	crtListPath := filepath.Join(dir, "crt-list.txt")

	writeAcmeStoreJSON(t, storePath, "site.example.com", 101)

	staticCfg := &config.StaticConfig{
		CertificatesResolvers: map[string]*config.CertificateResolver{
			"letsencrypt": {ACME: &config.ACMEConfig{Storage: storePath}},
		},
	}
	dynCfg := config.NewDynamicConfig()

	pusher := &spyPusher{}
	mgr := NewManager(Options{
		CertsDir:    certsDir,
		CrtListPath: crtListPath,
		Pusher:      pusher,
	})

	// 1. Initial sync loads serial 101
	changed1, err := mgr.SyncStaticAndCustom(staticCfg, dynCfg)
	if err != nil || !changed1 {
		t.Fatalf("initial sync failed: changed=%v err=%v", changed1, err)
	}
	if mgr.Summary().ACME != 1 {
		t.Fatalf("expected ACME=1, got %d", mgr.Summary().ACME)
	}

	// 2. Replace cert under SAME domain/filename with serial 202 (crt-list text stays identical!)
	writeAcmeStoreJSON(t, storePath, "site.example.com", 202)
	_, err2 := mgr.SyncStaticAndCustom(staticCfg, dynCfg)
	if err2 != nil {
		t.Fatalf("rotation sync failed: %v", err2)
	}
	if pusher.pushes != 1 {
		t.Fatalf("expected PushCertZeroReload called on same-filename cert rotation, got pushes=%d", pusher.pushes)
	}

	// 3. When PushCertZeroReload fails on rotation, SyncStaticAndCustom MUST return needsReload=true!
	pusher.failPush = true
	writeAcmeStoreJSON(t, storePath, "site.example.com", 303)
	needsReload, err3 := mgr.SyncStaticAndCustom(staticCfg, dynCfg)
	if err3 != nil || !needsReload {
		t.Fatalf("expected needsReload=true when runtime cert push fails, got needsReload=%v err=%v", needsReload, err3)
	}

	// 4. Corrupt acme.json -> MUST retain previous cert (ACME=1, PEM file NOT deleted) and surface an error!
	if err := os.WriteFile(storePath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatalf("write corrupt acme.json: %v", err)
	}
	_, err4 := mgr.SyncStaticAndCustom(staticCfg, dynCfg)
	if err4 == nil {
		t.Fatalf("expected error on corrupt acme.json")
	}
	if mgr.Summary().ACME != 1 {
		t.Fatalf("expected ACME=1 retained during unreadable acme.json, got %d", mgr.Summary().ACME)
	}
	pemPath := mgr.acmeCertFilePath("letsencrypt", "site.example.com")
	if _, statErr := os.Stat(pemPath); statErr != nil {
		t.Fatalf("expected existing PEM file retained during unreadable acme.json: %v", statErr)
	}

	// 5. Explicit valid empty JSON `{}` resets the store cleanly (not treated as accidental 0-byte truncation)
	if err := os.WriteFile(storePath, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write empty {} acme.json: %v", err)
	}
	if _, err5 := mgr.SyncStaticAndCustom(staticCfg, dynCfg); err5 != nil {
		t.Fatalf("explicit {} reset must succeed cleanly, got %v", err5)
	}
	if mgr.Summary().ACME != 0 {
		t.Fatalf("expected ACME=0 after explicit {} reset, got %d", mgr.Summary().ACME)
	}
	if mgr.Summary().LastError != "" {
		t.Fatalf("expected sync error cleared on clean recovery, got %q", mgr.Summary().LastError)
	}
}

func TestCollectDesiredCertsMergesSANsAndSkipsNegatedHosts(t *testing.T) {
	dyn := config.NewDynamicConfig()
	dyn.HTTP.Routers["r1"] = &config.HTTPRouter{
		Rule: "Host(`a.example.com`) && !Host(`excluded.example.com`)",
		TLS: &config.RouterTLS{
			CertResolver: "letsencrypt",
			Domains:      []config.TLSDomain{{Main: "example.com", SANs: []string{"b.example.com"}}},
		},
	}
	dyn.HTTP.Routers["r2"] = &config.HTTPRouter{
		Rule: "Host(`c.example.com`)",
		TLS: &config.RouterTLS{
			CertResolver: "letsencrypt",
			Domains:      []config.TLSDomain{{Main: "example.com", SANs: []string{"a.example.com"}}},
		},
	}
	dyn.HTTP.Routers["r3"] = &config.HTTPRouter{
		Rule: "Host(`pos.example.com`) && !Host(`neg.example.com`)",
		TLS:  &config.RouterTLS{CertResolver: "letsencrypt"},
	}

	desired := collectDesiredCerts(nil, dyn, nil)
	merged, ok := desired["letsencrypt|example.com"]
	if !ok {
		t.Fatalf("expected merged example.com desired cert")
	}
	if len(merged.sans) != 2 || merged.sans[0] != "a.example.com" || merged.sans[1] != "b.example.com" {
		t.Fatalf("expected deterministic merged SANs [a.example.com b.example.com], got %v", merged.sans)
	}
	if _, ok := desired["letsencrypt|pos.example.com"]; !ok {
		t.Fatalf("expected positive host pos.example.com")
	}
	if _, ok := desired["letsencrypt|neg.example.com"]; ok {
		t.Fatalf("expected negated !Host(neg.example.com) excluded from ACME desired certs")
	}
}
