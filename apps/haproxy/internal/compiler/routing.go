package compiler

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dokploy/dokploy-haproxy/internal/rule"
)

const hostSample = `req.hdr(host),host_only,lower,regsub(\\.+$,)`

type mapRoute struct {
	host, path, backend string
	exact               bool
}

func literalRoutes(clauses []rule.Clause) []mapRoute {
	var routes []mapRoute
	for _, clause := range clauses {
		var hosts, paths []string
		exact := false
		for _, lit := range clause {
			if lit.Negated || lit.Matcher == nil || len(lit.Matcher.Args) == 0 {
				return nil
			}
			switch strings.ToLower(lit.Matcher.Name) {
			case "host":
				if hosts != nil {
					return nil
				}
				hosts = lit.Matcher.Args
			case "path", "pathprefix":
				if paths != nil {
					return nil
				}
				paths = lit.Matcher.Args
				exact = strings.EqualFold(lit.Matcher.Name, "path")
			default:
				return nil
			}
		}
		if paths == nil {
			paths = []string{"/"}
		}
		// Bound the Cartesian product of multi-argument matchers. Other rules
		// retain the ordered ACL implementation, including any negations.
		if len(hosts) == 0 || len(routes)+len(hosts)*len(paths) > 256 {
			return nil
		}
		for _, raw := range hosts {
			host := NormalizeHostASCII(raw)
			if !validMapHost(host) {
				return nil
			}
			for _, path := range paths {
				if !strings.HasPrefix(path, "/") || HasControlChars(path) || strings.ContainsAny(path, " #\\") {
					return nil
				}
				if path == "/" && !exact {
					path = ""
				}
				routes = append(routes, mapRoute{host: host, path: path, exact: exact})
			}
		}
	}
	return routes
}

func validMapHost(host string) bool {
	// field(1,:) cannot return a colon, making it an unambiguous separator
	// even for a malformed Host header. Never accept brackets, colons, map comments or spaces.
	return ValidateHostname(host) && !strings.ContainsAny(host, ":[]")
}

type routeBlock struct {
	routes []mapRoute
	acl    string
}

type routePlan struct {
	blocks     []routeBlock
	blocked    map[string]bool
	blockedAll bool
	usesPath   bool
}

func newRoutePlan() *routePlan {
	return &routePlan{blocks: []routeBlock{{}}, blocked: make(map[string]bool)}
}

func (p *routePlan) addRoutes(routes []mapRoute, backend string) {
	for _, r := range routes {
		index := 0
		// Only hoist across ACLs that provably cannot match this host.
		if p.blockedAll || p.blocked[r.host] {
			index = len(p.blocks) - 1
			if p.blocks[index].acl != "" {
				p.blocks = append(p.blocks, routeBlock{})
				index++
			}
		}
		r.backend = backend
		p.usesPath = p.usesPath || r.path != ""
		p.blocks[index].routes = append(p.blocks[index].routes, r)
	}
}

func (p *routePlan) addACL(clauses []rule.Clause, lines []string, conds []string, backend string) {
	if hosts, ok := extractClauseConstrainedHosts(clauses); ok {
		for _, h := range hosts {
			p.blocked[h] = true
		}
	} else {
		p.blockedAll = true
	}
	var sb strings.Builder
	for _, line := range lines {
		fmt.Fprintf(&sb, "    %s\n", line)
	}
	if len(conds) == 0 {
		fmt.Fprintf(&sb, "    use_backend %s\n", backend)
	} else {
		for _, cond := range conds {
			if cond == "" {
				fmt.Fprintf(&sb, "    use_backend %s\n", backend)
			} else {
				fmt.Fprintf(&sb, "    use_backend %s if %s\n", backend, cond)
			}
		}
	}
	p.blocks = append(p.blocks, routeBlock{acl: sb.String()})
}

func (p *routePlan) write(sb *strings.Builder, acmeRule, mapBase string, res *CompileResult) {
	if p.usesPath {
		// Only the host is case-insensitive (and stripped of trailing FQDN dots).
		// Keep the log-format token unquoted so HAProxy does not parse `$` inside regsub as an env var.
		fmt.Fprintf(sb, "    http-request set-var-fmt(txn.route_key) %%[%s]:%%[path]\n", hostSample)
	}
	sb.WriteString(acmeRule)
	for i, block := range p.blocks {
		if block.acl != "" {
			sb.WriteString(block.acl)
			continue
		}
		if len(block.routes) == 0 {
			continue
		}
		last := i == len(p.blocks)-1
		base := fmt.Sprintf("%s_%d", mapBase, i)
		hasPath := false
		for _, r := range block.routes {
			if r.path != "" {
				hasPath = true
				break
			}
		}
		if !hasPath {
			seen := make(map[string]bool)
			var hosts strings.Builder
			for _, r := range block.routes {
				if !seen[r.host] {
					seen[r.host] = true
					fmt.Fprintf(&hosts, "%s %s\n", r.host, r.backend)
				}
			}
			if len(seen) == 1 {
				r := block.routes[0]
				fmt.Fprintf(sb, "    use_backend %s if { %s -m str -- %s }\n", r.backend, hostSample, r.host)
				continue
			}
			res.MapHostCount += len(seen)
			writeRouteMap(sb, res, hostSample, "map_str", base+".map", hosts.String(), last)
			continue
		}
		exact, prefixes, hosts := pathMaps(block.routes)
		res.MapHostCount += hosts
		if exact != "" {
			writeRouteMap(sb, res, "var(txn.route_key)", "map_str", base+"_exact.map", exact, last && prefixes == "")
		}
		if prefixes != "" {
			writeRouteMap(sb, res, "var(txn.route_key)", "map_beg", base+"_prefix.map", prefixes, last)
		}
	}
}

func writeRouteMap(sb *strings.Builder, res *CompileResult, sample, converter, path, content string, last bool) {
	res.Maps[path] = content
	if last {
		fmt.Fprintf(sb, "    use_backend %%[%s,%s(%s,be_default_404)]\n", sample, converter, path)
		return
	}
	// Save the successful lookup in the condition itself. A miss must fall
	// through to later ACLs, which a failed dynamic use_backend cannot do.
	fmt.Fprintf(sb, "    use_backend %%[var(txn.selected)] if { %s,%s(%s),set-var(txn.selected) -m found }\n", sample, converter, path)
}

// pathMaps converts first-match priority into longest-prefix priority. In
// lexicographic order, all descendants of a prefix are contiguous. A lower
// priority descendant hidden by an earlier prefix must never reach HAProxy.
func pathMaps(routes []mapRoute) (string, string, int) {
	type entry struct {
		key  string
		rank int
	}
	entries := make([]entry, len(routes))
	for i, r := range routes {
		entries[i] = entry{r.host + ":" + r.path, i}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.key != b.key {
			return a.key < b.key
		}
		// Consider a prefix at this key before deciding whether the exact
		// match outranks it. Equal kinds retain router order.
		return !routes[a.rank].exact && routes[b.rank].exact
	})
	var exact, prefixes strings.Builder
	var ancestors []entry
	var lastExact, lastHost string
	hosts := 0
	for _, e := range entries {
		for len(ancestors) > 0 && !strings.HasPrefix(e.key, ancestors[len(ancestors)-1].key) {
			ancestors = ancestors[:len(ancestors)-1]
		}
		if len(ancestors) > 0 && ancestors[len(ancestors)-1].rank < e.rank {
			continue
		}
		r := routes[e.rank]
		if r.host != lastHost {
			hosts++
			lastHost = r.host
		}
		if r.exact {
			if lastExact != e.key {
				fmt.Fprintf(&exact, "%s %s\n", e.key, r.backend)
				lastExact = e.key
			}
		} else {
			fmt.Fprintf(&prefixes, "%s %s\n", e.key, r.backend)
			ancestors = append(ancestors, e)
		}
	}
	return exact.String(), prefixes.String(), hosts
}
