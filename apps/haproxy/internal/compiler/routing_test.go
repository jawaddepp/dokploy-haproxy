package compiler

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/dokploy/dokploy-haproxy/internal/config"
)

func webEntryPoint() *config.StaticConfig {
	return &config.StaticConfig{EntryPoints: map[string]*config.EntryPoint{"web": {Address: ":8081"}}}
}

func compileRoutes(t testing.TB, st *config.StaticConfig, dyn *config.DynamicConfig, tune config.TuningConfig, opts Options) *CompileResult {
	t.Helper()
	res, err := Compile(st, dyn, tune, opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func manyRoutes(n int, matcher string) *config.DynamicConfig {
	dyn := config.NewDynamicConfig()
	for i := range n {
		rule := fmt.Sprintf("Host(\"h%04d.test\")", i)
		if matcher != "" {
			rule += fmt.Sprintf(" && %s(\"/v%04d\")", matcher, i)
		}
		dyn.HTTP.Routers[fmt.Sprintf("r%04d", i)] = &config.HTTPRouter{Rule: rule, Service: "ping@internal"}
	}
	return dyn
}

func TestSingleLookupDispatch(t *testing.T) {
	for _, tc := range []struct {
		n                  int
		matcher, converter string
	}{
		{10, "", "map_str"}, {1000, "", "map_str"},
		{1000, "PathPrefix", "map_beg"}, {1000, "Path", "map_str"},
	} {
		t.Run(fmt.Sprintf("%s-%d", tc.matcher, tc.n), func(t *testing.T) {
			dyn := manyRoutes(tc.n, tc.matcher)
			res := compileRoutes(t, webEntryPoint(), dyn, config.TuningConfig{}, Options{})
			if len(res.Warnings) != 0 || res.UsesLua || res.RouterCount != tc.n || res.MapHostCount != tc.n || len(res.Maps) != 1 {
				t.Fatalf("routes=%d maps=%d Lua=%v warnings=%v", res.RouterCount, len(res.Maps), res.UsesLua, res.Warnings)
			}
			if strings.Count(res.Config, tc.converter+"(") != 1 || strings.Contains(res.Config, "acl acl_r") ||
				!strings.Contains(res.Config, ",be_default_404)]") || strings.Contains(res.Config, "txn.selected") {
				t.Error("expected a single map lookup with a native fallback")
			}
			if strings.Contains(res.Config, "txn.route_key") != (tc.matcher != "") {
				t.Error("only mixed rules should build a path key")
			}
			for _, content := range res.Maps {
				if strings.Count(content, "\n") != tc.n {
					t.Fatal("missing map rows")
				}
			}
			again := compileRoutes(t, webEntryPoint(), dyn, config.TuningConfig{}, Options{})
			if again.Hash != res.Hash {
				t.Fatal("unstable map hash")
			}
			dyn.HTTP.Routers["r0000"].Rule = strings.Replace(dyn.HTTP.Routers["r0000"].Rule, "h0000", "new", 1)
			if compileRoutes(t, webEntryPoint(), dyn, config.TuningConfig{}, Options{}).Hash == res.Hash {
				t.Fatal("map-only update did not change configuration hash")
			}
		})
	}
}

// Compare the exact-then-longest-prefix maps to the original ordered rule
// list, including duplicates, overlapping prefixes and unrelated hosts.
func TestPathMapsPreserveFirstMatch(t *testing.T) {
	rng := rand.New(rand.NewSource(79))
	hosts := []string{"a.test", "a.test.org", "b.test"}
	paths := []string{"", "/", "/x", "/x/", "/x/y", "/x/yz", "/x%2Fy", "/X", "//x", "/../x"}
	for trial := range 300 {
		var routes []mapRoute
		for i := range 60 {
			path := paths[rng.Intn(len(paths))]
			routes = append(routes, mapRoute{host: hosts[rng.Intn(len(hosts))], path: path, exact: path != "" && rng.Intn(2) == 0, backend: fmt.Sprintf("b%d", i)})
		}
		exact, prefix, _ := pathMaps(routes)
		readMap := func(content string) map[string]string {
			out := make(map[string]string)
			for line := range strings.Lines(content) {
				k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
				if out[k] != "" {
					t.Fatalf("duplicate key %q", k)
				}
				out[k] = v
			}
			return out
		}
		em, pm := readMap(exact), readMap(prefix)
		for _, host := range append(hosts, "unknown.test") {
			for _, path := range append(paths[1:], "/x/y/deep", "/x2", "/new") {
				want := ""
				for _, r := range routes {
					if host == r.host && (path == r.path || (!r.exact && strings.HasPrefix(path, r.path))) {
						want = r.backend
						break
					}
				}
				key := host + ":" + path
				got := em[key]
				if got == "" {
					for n := len(key); n > 0; n-- {
						if got = pm[key[:n]]; got != "" {
							break
						}
					}
				}
				if got != want {
					t.Fatalf("trial %d %s got %s want %s", trial, key, got, want)
				}
			}
		}
	}
}

func TestMixedMapAndACLBarriers(t *testing.T) {
	dyn := config.NewDynamicConfig()
	add := func(name, rule string, priority int) {
		dyn.HTTP.Routers[name] = &config.HTTPRouter{Rule: rule, Service: "ping@internal", Priority: priority}
	}
	add("alpha", "Host(\"A.test\") && Path(\"/v1\")", 60)
	add("header", "Host(\"a.test\") && Header(\"X-Preview\",\"yes\")", 50)
	add("fallback", "Host(\"a.test\") && PathPrefix(\"/v\")", 40)
	add("disjoint", "Host(\"bücher.test\", \"b.test\") && PathPrefix(\"/docs\", \"/help\")", 30)
	add("wide", "PathRegexp(\"^/private\")", 20)
	add("later", "Host(\"c.test\") && Path(\"/private\")", 10)
	res := compileRoutes(t, webEntryPoint(), dyn, config.TuningConfig{}, Options{})
	if len(res.Warnings) > 0 {
		t.Fatal(res.Warnings)
	}
	mapFor := func(key string) string {
		t.Helper()
		for file, rows := range res.Maps {
			if strings.Contains(rows, key+" ") {
				return file
			}
		}
		t.Fatalf("missing map key %q", key)
		return ""
	}
	if mapFor("xn--bcher-kva.test:/docs") != mapFor("b.test:/help") {
		t.Fatal("multi-argument matchers should share a map")
	}
	prev := -1
	for _, token := range []string{mapFor("a.test:/v1"), mapFor("b.test:/help"), "X-Preview", mapFor("a.test:/v"), "^/private", mapFor("c.test:/private")} {
		index := strings.Index(res.Config, token)
		if index <= prev {
			t.Fatalf("incorrect dispatch order at %q after %d", token, prev)
		}
		prev = index
	}
	if strings.Count(res.Config, "set-var(txn.selected)") != 3 {
		t.Fatal("each nonterminal map must save exactly one lookup")
	}
}

func BenchmarkCompileIndexedRoutes(b *testing.B) {
	for _, matcher := range []string{"", "PathPrefix"} {
		dyn := manyRoutes(1000, matcher)
		st := webEntryPoint()
		b.Run("Host"+matcher, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				compileRoutes(b, st, dyn, config.TuningConfig{}, Options{})
			}
		})
	}
}
