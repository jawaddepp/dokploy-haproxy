package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDynamicDirRetainsLastKnownGoodOnMalformedYAML(t *testing.T) {
	dir := t.TempDir()
	siteFile := filepath.Join(dir, "site.yml")

	validYAML := `http:
  routers:
    site-r:
      rule: "Host(` + "`site.test`" + `)"
      entryPoints: [web]
      service: site-svc
  services:
    site-svc:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8080"
`
	if err := os.WriteFile(siteFile, []byte(validYAML), 0o644); err != nil {
		t.Fatalf("write valid yaml: %v", err)
	}
	res1 := LoadDynamicDir(dir)
	if len(res1.Errors) != 0 {
		t.Fatalf("unexpected errors on valid yaml: %v", res1.Errors)
	}
	if _, ok := res1.Dynamic.HTTP.Routers["site-r@file"]; !ok {
		t.Fatalf("expected site-r@file in initial load, got %+v", res1.Dynamic.HTTP.Routers)
	}

	// Corrupt the YAML file (simulating mid-edit / malformed save).
	if err := os.WriteFile(siteFile, []byte("http: [broken\n"), 0o644); err != nil {
		t.Fatalf("write malformed yaml: %v", err)
	}
	res2 := LoadDynamicDir(dir)
	if len(res2.Errors) == 0 {
		t.Fatalf("expected parse error warning on malformed yaml")
	}
	if _, ok := res2.Dynamic.HTTP.Routers["site-r@file"]; !ok {
		t.Fatalf("expected site-r@file retained from last-known-good cache during malformed yaml, got %+v", res2.Dynamic.HTTP.Routers)
	}

	// Actually deleting the file MUST remove the route.
	if err := os.Remove(siteFile); err != nil {
		t.Fatalf("remove yaml: %v", err)
	}
	res3 := LoadDynamicDir(dir)
	if _, ok := res3.Dynamic.HTTP.Routers["site-r@file"]; ok {
		t.Fatalf("expected site-r@file removed after file deletion")
	}
}
