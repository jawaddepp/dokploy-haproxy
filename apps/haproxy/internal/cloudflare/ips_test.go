package cloudflare

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultCIDRsValid(t *testing.T) {
	v4, err := ParseCIDRList(strings.Join(DefaultIPv4CIDRs(), "\n"), false)
	if err != nil {
		t.Fatalf("embedded IPv4 CIDRs invalid: %v", err)
	}
	if len(v4) != 15 {
		t.Fatalf("expected 15 IPv4 CIDRs, got %d", len(v4))
	}
	v6, err := ParseCIDRList(strings.Join(DefaultIPv6CIDRs(), "\n"), true)
	if err != nil {
		t.Fatalf("embedded IPv6 CIDRs invalid: %v", err)
	}
	if len(v6) != 7 {
		t.Fatalf("expected 7 IPv6 CIDRs, got %d", len(v6))
	}
}

func TestParseCIDRListRejectsUnsafeRanges(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		v6   bool
	}{
		{"wildcard v4", "0.0.0.0/0", false},
		{"too wide v4", "104.0.0.0/4", false},
		{"private v4", "10.0.0.0/8", false},
		{"loopback v4", "127.0.0.0/8", false},
		{"v6 in v4 list", "2400:cb00::/32", false},
		{"wildcard v6", "::/0", true},
		{"too wide v6", "2400::/8", true},
		{"ula v6", "fd00::/16", true},
		{"v4 in v6 list", "104.16.0.0/13", true},
	}
	for _, tc := range cases {
		if _, err := ParseCIDRList(tc.raw, tc.v6); err == nil {
			t.Errorf("case %q (%s) unexpectedly accepted", tc.name, tc.raw)
		}
	}
}

func TestManagerRefreshAndCachePersistence(t *testing.T) {
	v4Body := strings.Join(append(DefaultIPv4CIDRs(), "198.51.100.0/24"), "\n") + "\n"
	v6Body := strings.Join(DefaultIPv6CIDRs(), "\n") + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ips-v4":
			_, _ = w.Write([]byte(v4Body))
		case "/ips-v6":
			_, _ = w.Write([]byte(v6Body))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), "cloudflare-ips.json")
	changes := 0
	mgr := NewManager(cachePath, func() { changes++ })
	mgr.ipv4URL = srv.URL + "/ips-v4"
	mgr.ipv6URL = srv.URL + "/ips-v6"
	mgr.httpClient = srv.Client()

	changed, err := mgr.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh failed: %v", err)
	}
	if !changed || changes != 1 {
		t.Fatalf("expected changed=true and 1 callback, got changed=%v changes=%d", changed, changes)
	}
	st := mgr.Status(true, true)
	if !st.Enabled || !st.OriginLock || st.IPv4Count != 16 || st.IPv6Count != 7 || st.Source != "live" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Second refresh with identical list must not fire onChange again.
	changed2, err := mgr.Refresh(context.Background())
	if err != nil || changed2 || changes != 1 {
		t.Fatalf("expected no-op second refresh, got changed=%v err=%v changes=%d", changed2, err, changes)
	}

	// New manager must hydrate from the atomic cache file cleanly.
	mgr2 := NewManager(cachePath, nil)
	st2 := mgr2.Status(true, false)
	if st2.Source != "cache" || st2.IPv4Count != 16 || st2.IPv6Count != 7 {
		t.Fatalf("expected cached status with 16 IPv4 + 7 IPv6, got %+v", st2)
	}
}
