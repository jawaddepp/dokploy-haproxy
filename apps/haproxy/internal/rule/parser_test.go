package rule

import (
	"reflect"
	"testing"
)

func TestParseAndDNF(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantClauses int
		wantHosts   []string
	}{
		{
			name:        "simple host",
			input:       "Host(`example.com`)",
			wantClauses: 1,
			wantHosts:   []string{"example.com"},
		},
		{
			name:        "host and pathprefix",
			input:       "Host(`api.example.com`) && PathPrefix(`/v1`)",
			wantClauses: 1,
			wantHosts:   []string{"api.example.com"},
		},
		{
			name:        "distributive or inside and",
			input:       "(Host(`a.com`) || Host(`b.com`)) && PathPrefix(`/app`)",
			wantClauses: 2,
			wantHosts:   []string{"a.com", "b.com"},
		},
		{
			name:        "de morgan negation",
			input:       "Host(`example.com`) && !(PathPrefix(`/admin`) || PathPrefix(`/internal`))",
			wantClauses: 1,
			wantHosts:   []string{"example.com"},
		},
		{
			name:        "multi-arg host",
			input:       "Host(`a.com`, `b.com`) && Method(`GET`, `POST`)",
			wantClauses: 1,
			wantHosts:   []string{"a.com", "b.com"},
		},
		{
			name:        "tcp host sni wildcard",
			input:       "HostSNI(`*`)",
			wantClauses: 1,
			wantHosts:   nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			node, err := Parse(tc.input)
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tc.input, err)
			}
			clauses, err := ToDNF(node)
			if err != nil {
				t.Fatalf("ToDNF(%q) unexpected error: %v", tc.input, err)
			}
			if len(clauses) != tc.wantClauses {
				t.Fatalf("got %d clauses, want %d", len(clauses), tc.wantClauses)
			}
			gotHosts := ExtractHosts(tc.input)
			if !reflect.DeepEqual(gotHosts, tc.wantHosts) {
				t.Fatalf("ExtractHosts(%q) = %v, want %v", tc.input, gotHosts, tc.wantHosts)
			}
		})
	}
}

func TestConvertTraefikRegexp(t *testing.T) {
	got := ConvertTraefikRegexp("{subdomain:[a-z0-9-]+}.example.com")
	want := "([a-z0-9-]+).example.com"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// Preserve standard quantifiers and nested quantifiers inside named groups
	q := ConvertTraefikRegexp("^/v[0-9]{1,3}/items$")
	if q != "^/v[0-9]{1,3}/items$" {
		t.Fatalf("quantifier mangled: %q", q)
	}
	nested := ConvertTraefikRegexp("/users/{id:[0-9]{1,4}}/name/{slug:\\p{L}{2,8}}")
	if nested != "/users/([0-9]{1,4})/name/(\\p{L}{2,8})" {
		t.Fatalf("nested quantifier/unicode mangled: %q", nested)
	}
	nonCap := MakeRegexpNonCapturing(`/v(1|2)/[a(b)]/\(lit\)/(?:already)/(?P<x>foo)`)
	if nonCap != `/v(?:1|2)/[a(b)]/\(lit\)/(?:already)/(?:foo)` {
		t.Fatalf("MakeRegexpNonCapturing mismatch: %q", nonCap)
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	bad := []string{"", "Host(`unterminated)", "Host(`a.com`) & Path(`/x`)", "&& Host(`a.com`)"}
	for _, b := range bad {
		if _, err := Parse(b); err == nil {
			t.Fatalf("expected error for %q, got nil", b)
		}
	}
}
