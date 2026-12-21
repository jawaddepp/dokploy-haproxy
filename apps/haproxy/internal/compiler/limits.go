package compiler

import (
	"fmt"
	"strings"

	"github.com/dokploy/dokploy-haproxy/internal/config"
)

// Counter 0 belongs to Traefik rateLimit/inFlightReq and haproxy.ratelimit.
// Track once at connection establishment so keep-alive and multiplexed requests
// share counters without incrementing conn_rate for each request.
type edgeLimits struct {
	tableSize, maxServerConn    int
	maxConnPerIP, connRatePerIP int
	connection, request         string
	trusted                     []string
	cloudflareCIDRs             []string
}

func newEdgeLimits(t config.TuningConfig, cfCIDRs []string) edgeLimits {
	if !*t.EnableFloodProtection {
		return edgeLimits{maxServerConn: *t.MaxServerConn}
	}
	condition := func(first string, a int, second string, b int) string {
		var checks []string
		if a > 0 {
			checks = append(checks, fmt.Sprintf("{ %s %d }", first, a))
		}
		if b > 0 {
			checks = append(checks, fmt.Sprintf("{ %s %d }", second, b))
		}
		return strings.Join(checks, " || ")
	}
	// The active request is already counted, but its response is not. At
	// exactly the error ceiling the next request must therefore be limited.
	return edgeLimits{
		tableSize:       *t.FloodTableSize,
		maxServerConn:   *t.MaxServerConn,
		maxConnPerIP:    *t.MaxConnPerIP,
		connRatePerIP:   *t.ConnRatePerIP,
		connection:      condition("sc_conn_cur(1) gt", *t.MaxConnPerIP, "sc_conn_rate(1) gt", *t.ConnRatePerIP),
		request:         condition("sc_http_req_rate(1) gt", *t.HTTPReqRatePerIP, "sc_http_err_rate(1) ge", *t.HTTPErrRatePerIP),
		trusted:         t.TrustedProxies,
		cloudflareCIDRs: cfCIDRs,
	}
}

func (l edgeLimits) enabled() bool {
	return l.connection != "" || l.request != ""
}

func (l edgeLimits) writeTable(sb *strings.Builder) {
	if l.enabled() {
		sb.WriteString("backend be_edge_limits\n")
		fmt.Fprintf(sb, "    stick-table type ipv6 size %d expire 30s store conn_cur,conn_rate(10s),http_req_rate(10s),http_err_rate(10s)\n\n", l.tableSize)
	}
}

func (l edgeLimits) collectClientExemptPeers(ep *config.EntryPoint, includeProxyProtocolPeers bool) []string {
	peers := []string{"127.0.0.0/8", "::1"}
	seen := map[string]bool{"127.0.0.0/8": true, "::1": true}
	addPeers := func(candidates []string) {
		for _, peer := range candidates {
			if ValidateIPOrCIDR(peer) {
				p := strings.TrimSpace(peer)
				if !seen[p] {
					seen[p] = true
					peers = append(peers, p)
				}
			}
		}
	}
	addPeers(l.trusted)
	if ep != nil && ep.ForwardedHeaders != nil {
		addPeers(ep.ForwardedHeaders.TrustedIPs)
	}
	if includeProxyProtocolPeers && ep != nil && ep.ProxyProtocol != nil {
		addPeers(ep.ProxyProtocol.TrustedIPs)
	}
	return peers
}

func (l edgeLimits) writeExemptions(sb *strings.Builder, ep *config.EntryPoint, includeProxyProtocolPeers bool) {
	peers := l.collectClientExemptPeers(ep, includeProxyProtocolPeers)
	if len(l.cloudflareCIDRs) > 0 {
		seen := make(map[string]bool, len(peers))
		for _, p := range peers {
			seen[p] = true
		}
		for _, cidr := range l.cloudflareCIDRs {
			if ValidateIPOrCIDR(cidr) {
				c := strings.TrimSpace(cidr)
				if !seen[c] {
					seen[c] = true
					peers = append(peers, c)
				}
			}
		}
	}
	writeSourceACL(sb, "edge_exempt", "src", peers)
}

// Repeated ACLs with the same name are ORed. Bound line length even for
// large IPv6 lists supplied by the entry point or trustedProxies tuning.
func writeSourceACL(sb *strings.Builder, name, sample string, peers []string) {
	for len(peers) > 0 {
		n := min(len(peers), 32)
		fmt.Fprintf(sb, "    acl %s %s %s\n", name, sample, strings.Join(peers[:n], " "))
		peers = peers[n:]
	}
}

func (l edgeLimits) writeTCP(sb *strings.Builder, ep *config.EntryPoint, multiplex, usesAcceptProxy bool) {
	if l.connection == "" {
		return
	}
	table := " table be_edge_limits"
	if multiplex {
		// The TLS terminator receives the same client over PROXY v2. Keep the
		// outer pre-handshake guard separate to avoid double charging that IP.
		fmt.Fprintf(sb, "    stick-table type ipv6 size %d expire 30s store conn_cur,conn_rate(10s)\n", l.tableSize)
		table = ""
	}
	stage := "connection"
	if usesAcceptProxy {
		stage = "session"
	}
	l.writeExemptions(sb, ep, !usesAcceptProxy)
	// Mask IPv4 per-host and IPv6 per-/64 subnet so IPv6 suffix rotation cannot bypass limits or churn the table.
	fmt.Fprintf(sb, "    tcp-request %s track-sc1 src,ipmask(32,64)%s unless edge_exempt\n", stage, table)
	fmt.Fprintf(sb, "    tcp-request %s silent-drop if %s\n", stage, l.connection)
}

func (l edgeLimits) writeHTTPConnection(sb *strings.Builder, ep *config.EntryPoint, usesAcceptProxy, hasQUIC bool) {
	if !l.enabled() {
		return
	}
	stage := "connection"
	if usesAcceptProxy {
		// Only after the PROXY protocol handshake is src the decoded client IP.
		// Never auto-exempt ProxyProtocol.TrustedIPs at the session stage because src is already the client.
		stage = "session"
	}
	l.writeExemptions(sb, ep, !usesAcceptProxy)
	if hasQUIC && l.connection != "" {
		// Drop flooded QUIC Initial datagrams before TLS 1.3 handshake work using existing table counters.
		// Use `ge` because the current QUIC Initial has not incremented the table yet.
		if l.maxConnPerIP > 0 {
			fmt.Fprintf(sb, "    quic-initial dgram-drop if !edge_exempt { src,ipmask(32,64),table_conn_cur(be_edge_limits) ge %d }\n", l.maxConnPerIP)
		}
		if l.connRatePerIP > 0 {
			fmt.Fprintf(sb, "    quic-initial dgram-drop if !edge_exempt { src,ipmask(32,64),table_conn_rate(be_edge_limits) ge %d }\n", l.connRatePerIP)
		}
	}
	fmt.Fprintf(sb, "    tcp-request %s track-sc1 src,ipmask(32,64) table be_edge_limits unless edge_exempt\n", stage)
	if l.connection != "" {
		fmt.Fprintf(sb, "    tcp-request %s silent-drop if %s\n", stage, l.connection)
	}
}

func (l edgeLimits) writeHTTPRequest(sb *strings.Builder, ep *config.EntryPoint, usesAcceptProxy, stealth, trackRestoredCloudflare bool) {
	if !l.enabled() || l.request == "" {
		return
	}
	if trackRestoredCloudflare {
		// Cloudflare PoPs were exempted at L4 so shared keep-alive/H2 pools are never dropped,
		// while each restored end-user IP (from CF-Connecting-IP) is still tracked per-request at L7.
		clientExempt := l.collectClientExemptPeers(ep, !usesAcceptProxy)
		writeSourceACL(sb, "edge_client_exempt", "src", clientExempt)
		sb.WriteString("    http-request track-sc1 src,ipmask(32,64) table be_edge_limits if is_cloudflare { var(txn.cf_ip) -m found } !edge_client_exempt\n")
	}
	if stealth && trackRestoredCloudflare {
		// Never execute `silent-drop` on Cloudflare edge connections: tearing down the TCP socket
		// without FIN/RST destroys Cloudflare's multiplexed HTTP/2 origin pool for unrelated users
		// and triggers 45-100s stalls + Cloudflare 520 errors. Return a clean 429 to Cloudflare while
		// keeping silent-drop for direct non-Cloudflare peers.
		fmt.Fprintf(sb, "    http-request set-var(txn.edge_limited) int(1) if %s\n", l.request)
		sb.WriteString("    http-request return status 429 content-type text/plain string \"429 Too Many Requests\\n\" if is_cloudflare { var(txn.edge_limited) -m int eq 1 }\n")
		sb.WriteString("    http-request silent-drop if !is_cloudflare { var(txn.edge_limited) -m int eq 1 }\n")
	} else if stealth {
		fmt.Fprintf(sb, "    http-request silent-drop if %s\n", l.request)
	} else {
		// Use `return` (not `deny`) so 429 rate-limit rejections do not feed back into http_err_rate.
		fmt.Fprintf(sb, "    http-request return status 429 content-type text/plain string \"429 Too Many Requests\\n\" if %s\n", l.request)
	}
}

func (l edgeLimits) writeHTTP(sb *strings.Builder, ep *config.EntryPoint, usesAcceptProxy, hasQUIC, stealth bool) {
	l.writeHTTPConnection(sb, ep, usesAcceptProxy, hasQUIC)
	l.writeHTTPRequest(sb, ep, usesAcceptProxy, stealth, false)
}
