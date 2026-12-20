package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrafficLimitLayers(t *testing.T) {
	base := DefaultTuning()
	if !*base.EnableFloodProtection || *base.MaxServerConn != 8192 || *base.FloodTableSize != 100000 ||
		*base.MaxConnPerIP != 1024 || *base.ConnRatePerIP != 3000 || *base.HTTPReqRatePerIP != 20000 || *base.HTTPErrRatePerIP != 2000 || base.TrustedProxies == nil {
		t.Fatal("unexpected traffic limit defaults")
	}
	dir := t.TempDir()
	staticPath := filepath.Join(dir, "traefik.yml")
	tunePath := filepath.Join(dir, "haproxy-tuning.yml")
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(staticPath, "haproxy:\n  floodTableSize: 8192\n  maxConnPerIP: 222\n  trustedProxies: [192.0.2.0/24]\n  customGlobal: ['tune.maxrewrite 4096']\n  customDefaults: ['timeout queue 8s']\n")
	st, err := LoadStaticConfig(staticPath)
	if err != nil {
		t.Fatal(err)
	}
	write(tunePath, "enableFloodProtection: false\nmaxServerConn: 0\nmaxConnPerIP: 0\nconnRatePerIP: 0\nhttpReqRatePerIP: 0\nhttpErrRatePerIP: 0\ntrustedProxies: []\ncustomGlobal: []\ncustomDefaults: []\n")
	override, err := LoadTuningConfig(tunePath)
	if err != nil {
		t.Fatal(err)
	}
	got := base.Merge(st.HAProxy).Merge(override)
	if *got.EnableFloodProtection || *got.MaxServerConn != 0 || *got.MaxConnPerIP != 0 || *got.ConnRatePerIP != 0 ||
		*got.HTTPReqRatePerIP != 0 || *got.HTTPErrRatePerIP != 0 || *got.FloodTableSize != 8192 ||
		len(got.TrustedProxies) != 0 || len(got.CustomGlobal) != 0 || len(got.CustomDefaults) != 0 {
		t.Fatal("omitted fields must inherit, explicit zero/false/empty must override")
	}
	write(tunePath, "trustedProxies: ['2001:db8::/32', '2001:db8::1', '192.0.2.1', '100.64.0.0/10']\n")
	override, err = LoadTuningConfig(tunePath)
	if err != nil {
		t.Fatal(err)
	}
	got = base.Merge(st.HAProxy).Merge(override)
	override.TrustedProxies[0] = "edited"
	if *got.MaxConnPerIP != 222 || got.TrustedProxies[0] != "2001:db8::/32" || len(got.TrustedProxies) != 4 {
		t.Fatal("merged settings must be independent of the input")
	}
}

func TestRejectInvalidLimitsOnBothConfigPaths(t *testing.T) {
	dir := t.TempDir()
	for _, field := range []string{
		"maxconn: 1000001", "maxServerConn: -1", "maxConnPerIP: 1000001",
		"connRatePerIP: -1", "httpReqRatePerIP: 10000001", "httpErrRatePerIP: -1",
		"floodTableSize: 0", "floodTableSize: 1023", "floodTableSize: 1000001",
		"trustedProxies: [example.com]", "trustedProxies: ['::1/129']", "trustedProxies: ['fe80::1%eth0']",
		"trustedProxies: ['192.0.2.1 extra']", "trustedProxies: ['192.0.2.1/33']",
		"trustedProxies: [" + strings.Repeat("127.0.0.1,", 257) + "]",
	} {
		for _, static := range []bool{false, true} {
			body := field + "\n"
			path := filepath.Join(dir, "haproxy-tuning.yml")
			if static {
				path = filepath.Join(dir, "traefik.yml")
				body = "haproxy:\n  " + body
			}
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			if static {
				_, err = LoadStaticConfig(path)
			} else {
				_, err = LoadTuningConfig(path)
			}
			if err == nil {
				t.Errorf("accepted invalid setting %q in %s", field, path)
			}
		}
	}
}
