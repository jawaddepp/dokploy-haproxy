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
	tableSize, maxServerConn int
	connection, request      string
	trusted                  []string
}

func newEdgeLimits(t config.TuningConfig) edgeLimits {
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
		tableSize:     *t.FloodTableSize,
		maxServerConn: *t.MaxServerConn,
		connection:    condition("sc_conn_cur(1) gt", *t.MaxConnPerIP, "sc_conn_rate(1) gt", *t.ConnRatePerIP),
		request:       condition("sc_http_req_rate(1) gt", *t.HTTPReqRatePerIP, "sc_http_err_rate(1) ge", *t.HTTPErrRatePerIP),
		trusted:       t.TrustedProxies,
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

func (l edgeLimits) writeExemptions(sb *strings.Builder, ep *config.EntryPoint) {
	peers := []string{"127.0.0.0/8", "::1"}
	addPeers := func(candidates []string) {
		for _, peer := range candidates {
			if ValidateIPOrCIDR(peer) {
				peers = append(peers, strings.TrimSpace(peer))
			}
		}
	}
	addPeers(l.trusted)
	if ep.ForwardedHeaders != nil {
		addPeers(ep.ForwardedHeaders.TrustedIPs)
	}
	if ep.ProxyProtocol != nil {
		addPeers(ep.ProxyProtocol.TrustedIPs)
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

func (l edgeLimits) writeTCP(sb *strings.Builder, ep *config.EntryPoint, multiplex bool) {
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
	l.writeExemptions(sb, ep)
	fmt.Fprintf(sb, "    tcp-request connection track-sc1 src%s unless edge_exempt\n", table)
	fmt.Fprintf(sb, "    tcp-request connection silent-drop if %s\n", l.connection)
}

func (l edgeLimits) writeHTTP(sb *strings.Builder, ep *config.EntryPoint, multiplex, stealth bool) {
	if !l.enabled() {
		return
	}
	stage := "connection"
	if multiplex {
		// Only after the internal PROXY handshake is src the original peer.
		stage = "session"
	}
	l.writeExemptions(sb, ep)
	fmt.Fprintf(sb, "    tcp-request %s track-sc1 src table be_edge_limits unless edge_exempt\n", stage)
	if l.connection != "" {
		fmt.Fprintf(sb, "    tcp-request %s silent-drop if %s\n", stage, l.connection)
	}
	if l.request != "" {
		action := "deny deny_status 429"
		if stealth {
			action = "silent-drop"
		}
		fmt.Fprintf(sb, "    http-request %s if %s\n", action, l.request)
	}
}
