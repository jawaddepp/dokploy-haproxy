package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDynamicDirFaultIsolation(t *testing.T) {
	dir := t.TempDir()
	// Valid config
	validYAML := `http:
  routers:
    app1:
      rule: "Host(` + "`good.example.com`" + `)"
      service: "svc1"
  services:
    svc1:
      loadBalancer:
        servers:
          - url: "http://app1:3000"
`
	if err := os.WriteFile(filepath.Join(dir, "good.yml"), []byte(validYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	// Broken config must NOT stop good.yml from loading
	if err := os.WriteFile(filepath.Join(dir, "broken.yml"), []byte(":\t\tnot: [valid yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Tuning file must be skipped by LoadDynamicDir
	if err := os.WriteFile(filepath.Join(dir, "haproxy-tuning.yml"), []byte("maxconn: 50000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := LoadDynamicDir(dir)
	if len(res.Errors) != 1 {
		t.Fatalf("expected 1 isolated parse error, got %v", res.Errors)
	}
	if _, ok := res.Dynamic.HTTP.Routers["app1@file"]; !ok {
		t.Fatalf("expected good.yml router app1@file to load despite broken.yml")
	}
}

func TestMergeDynamicDockerReplicasAndTuningOverrides(t *testing.T) {
	dst := NewDynamicConfig()
	for _, ip := range []string{"10.0.0.3", "10.0.0.1", "10.0.0.2", "10.0.0.1"} {
		doc := NewDynamicConfig()
		doc.HTTP.Services["scaled-app"] = &HTTPService{
			Provider:     "docker",
			LoadBalancer: &HTTPLoadBalancer{Servers: []HTTPServer{{URL: "http://" + ip + ":3000"}}},
		}
		MergeDynamic(dst, doc, "docker")
	}
	svc := dst.HTTP.Services["scaled-app@docker"]
	if svc == nil || svc.LoadBalancer == nil || len(svc.LoadBalancer.Servers) != 3 {
		t.Fatalf("expected 3 deduplicated servers, got %+v", svc)
	}
	if svc.LoadBalancer.Servers[0].URL != "http://10.0.0.1:3000" || svc.LoadBalancer.Servers[2].URL != "http://10.0.0.3:3000" {
		t.Fatalf("expected deterministic sorted server order, got %+v", svc.LoadBalancer.Servers)
	}

	// Verify TuningConfig defaults & explicit false overrides
	base := DefaultTuning()
	if !base.CompressionEnabled() || !base.SecurityHeadersEnabled() || base.MaxConn != 20000 {
		t.Fatalf("unexpected DefaultTuning: %+v", base)
	}
	merged := base.Merge(&TuningConfig{
		EnableCompression:     BoolPtr(false),
		EnableSecurityHeaders: BoolPtr(false),
	})
	if merged.CompressionEnabled() || merged.SecurityHeadersEnabled() {
		t.Fatalf("expected explicit false overrides to disable defaults")
	}
}

func TestYAMLBoolTLSAndSecurityIsolation(t *testing.T) {
	dir := t.TempDir()
	yamlDoc := `http:
  routers:
    tls-true:
      rule: "Host(` + "`a.example.com`" + `)"
      service: "s1"
      tls: true
    tls-false:
      rule: "Host(` + "`b.example.com`" + `)"
      service: "s1"
      tls: false
  services:
    s1:
      loadBalancer:
        servers:
          - url: "http://app:3000"
`
	if err := os.WriteFile(filepath.Join(dir, "bool-tls.yml"), []byte(yamlDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlink pointing outside dynamic dir must be rejected
	outside := filepath.Join(t.TempDir(), "outside.yml")
	_ = os.WriteFile(outside, []byte(yamlDoc), 0o644)
	_ = os.Symlink(outside, filepath.Join(dir, "evil-link.yml"))

	res := LoadDynamicDir(dir)
	if res.Dynamic.HTTP.Routers["tls-true@file"] == nil || res.Dynamic.HTTP.Routers["tls-true@file"].TLS == nil {
		t.Fatalf("expected tls: true to produce non-nil RouterTLS")
	}
	if res.Dynamic.HTTP.Routers["tls-false@file"] == nil || res.Dynamic.HTTP.Routers["tls-false@file"].TLS != nil {
		t.Fatalf("expected tls: false to produce nil RouterTLS")
	}
	if len(res.Errors) == 0 {
		t.Fatalf("expected symlink to be skipped with error")
	}

	// Untrusted docker provider must NOT hijack @file namespace
	evil := NewDynamicConfig()
	evil.HTTP.Middlewares["redirect-to-https@file"] = &HTTPMiddleware{
		Provider:    "docker",
		IPAllowList: &IPAllowListMW{SourceRange: []string{"0.0.0.0/0"}},
	}
	MergeDynamic(res.Dynamic, evil, "docker")
	if _, hijacked := res.Dynamic.HTTP.Middlewares["redirect-to-https@file"]; hijacked {
		t.Fatalf("docker provider must never inject or overwrite @file resources")
	}

	// Legitimate two-stage MergeDynamic (watcher.Discover -> main.reconcile) must preserve @docker and @swarm entries
	stage1 := NewDynamicConfig()
	rawDocker := NewDynamicConfig()
	rawDocker.HTTP.Routers["compose-web"] = &HTTPRouter{Rule: "Host(`c.local`)", Service: "compose-web", Provider: "docker"}
	MergeDynamic(stage1, rawDocker, "docker")
	MergeDynamic(res.Dynamic, stage1, "docker")
	if res.Dynamic.HTTP.Routers["compose-web@docker"] == nil {
		t.Fatalf("two-stage MergeDynamic dropped legitimate @docker router")
	}
}
