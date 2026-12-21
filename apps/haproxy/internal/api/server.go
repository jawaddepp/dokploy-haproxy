package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dokploy/dokploy-haproxy/internal/config"
	"github.com/dokploy/dokploy-haproxy/internal/haproxy"
)

type StatusProvider interface {
	HAProxyStatus() haproxy.StatusSnapshot
	Ready() (bool, string)
	CurrentDynamic() *config.DynamicConfig
	CurrentTuning() config.TuningConfig
	CurrentConfig() (string, error)
	CertSummary() CertSummary
	Warnings() []string
}

type CertSummary struct {
	Total       int      `json:"total"`
	ACME        int      `json:"acme"`
	Custom      int      `json:"custom"`
	Domains     []string `json:"domains"`
	LastError   string   `json:"lastError,omitempty"`
}

type Server struct {
	mu       sync.RWMutex
	addr     string
	provider StatusProvider
	srv      *http.Server
}

func NewServer(addr string, provider StatusProvider) *Server {
	if addr == "" {
		addr = "127.0.0.1:9402"
	}
	return &Server{addr: addr, provider: provider}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", s.handlePing)
	mux.HandleFunc("/ready", s.handleReady)
	mux.HandleFunc("/api/version", s.handleVersion)
	mux.HandleFunc("/api/overview", s.handleOverview)
	mux.HandleFunc("/api/rawdata", s.handleRawData)
	mux.HandleFunc("/api/http/routers", s.handleRouters)
	mux.HandleFunc("/api/http/services", s.handleServices)
	mux.HandleFunc("/api/http/middlewares", s.handleMiddlewares)
	mux.HandleFunc("/api/haproxy/status", s.handleHAProxyStatus)
	mux.HandleFunc("/api/haproxy/config", s.handleHAProxyConfig)
	mux.HandleFunc("/dashboard/", s.handleLanding)
	mux.HandleFunc("/", s.handleLanding)
	return mux
}

func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("api server listen %s: %w", s.addr, err)
	}
	s.srv = &http.Server{
		Addr:              s.addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.srv != nil {
		return s.srv.Shutdown(ctx)
	}
	return nil
}

func (s *Server) handlePing(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "OK\n")
}

func (s *Server) handleReady(w http.ResponseWriter, _ *http.Request) {
	ok, reason := s.provider.Ready()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		if reason == "" {
			reason = "not ready"
		}
		_, _ = io.WriteString(w, reason+"\n")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "READY\n")
}

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	st := s.provider.HAProxyStatus()
	writeJSON(w, map[string]any{
		"Version":  st.Version,
		"Codename": "dokploy-haproxy",
		"Engine":   "haproxy",
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	dyn := s.provider.CurrentDynamic()
	routers, services, middlewares, tcpRouters, tcpServices := 0, 0, 0, 0, 0
	if dyn != nil {
		if dyn.HTTP != nil {
			routers = len(dyn.HTTP.Routers)
			services = len(dyn.HTTP.Services)
			middlewares = len(dyn.HTTP.Middlewares)
		}
		if dyn.TCP != nil {
			tcpRouters = len(dyn.TCP.Routers)
			tcpServices = len(dyn.TCP.Services)
		}
	}
	writeJSON(w, map[string]any{
		"engine": "haproxy",
		"http": map[string]any{
			"routers":     map[string]int{"total": routers, "warnings": 0, "errors": 0},
			"services":    map[string]int{"total": services, "warnings": 0, "errors": 0},
			"middlewares": map[string]int{"total": middlewares, "warnings": 0, "errors": 0},
		},
		"tcp": map[string]any{
			"routers":  map[string]int{"total": tcpRouters, "warnings": 0, "errors": 0},
			"services": map[string]int{"total": tcpServices, "warnings": 0, "errors": 0},
		},
		"providers": []string{"file", "docker", "swarm"},
	})
}

func (s *Server) handleRawData(w http.ResponseWriter, _ *http.Request) {
	dyn := s.provider.CurrentDynamic()
	if dyn == nil || dyn.HTTP == nil {
		writeJSON(w, map[string]any{"routers": map[string]any{}, "services": map[string]any{}, "middlewares": map[string]any{}})
		return
	}
	writeJSON(w, map[string]any{
		"routers":     redactRouters(dyn.HTTP.Routers),
		"services":    redactServices(dyn.HTTP.Services),
		"middlewares": redactMiddlewares(dyn.HTTP.Middlewares),
	})
}

func (s *Server) handleRouters(w http.ResponseWriter, _ *http.Request) {
	dyn := s.provider.CurrentDynamic()
	if dyn == nil || dyn.HTTP == nil {
		writeJSON(w, []any{})
		return
	}
	redacted := redactRouters(dyn.HTTP.Routers)
	out := make([]map[string]any, 0, len(redacted))
	for name, r := range redacted {
		out = append(out, map[string]any{
			"name":        name,
			"rule":        r.Rule,
			"service":     r.Service,
			"entryPoints": r.EntryPoints,
			"middlewares": r.Middlewares,
			"provider":    r.Provider,
			"status":      "enabled",
		})
	}
	writeJSON(w, out)
}

func (s *Server) handleServices(w http.ResponseWriter, _ *http.Request) {
	dyn := s.provider.CurrentDynamic()
	if dyn == nil || dyn.HTTP == nil {
		writeJSON(w, []any{})
		return
	}
	redacted := redactServices(dyn.HTTP.Services)
	out := make([]map[string]any, 0, len(redacted))
	for name, svc := range redacted {
		out = append(out, map[string]any{
			"name":         name,
			"loadBalancer": svc.LoadBalancer,
			"provider":     svc.Provider,
			"status":       "enabled",
		})
	}
	writeJSON(w, out)
}

func (s *Server) handleMiddlewares(w http.ResponseWriter, _ *http.Request) {
	dyn := s.provider.CurrentDynamic()
	if dyn == nil || dyn.HTTP == nil {
		writeJSON(w, []any{})
		return
	}
	redacted := redactMiddlewares(dyn.HTTP.Middlewares)
	out := make([]map[string]any, 0, len(redacted))
	for name, mw := range redacted {
		out = append(out, map[string]any{
			"name":     name,
			"provider": mw.Provider,
			"status":   "enabled",
			"config":   mw,
		})
	}
	writeJSON(w, out)
}

func redactMiddlewares(src map[string]*config.HTTPMiddleware) map[string]*config.HTTPMiddleware {
	out := make(map[string]*config.HTTPMiddleware, len(src))
	for name, mw := range src {
		if mw == nil {
			continue
		}
		cp := *mw
		if mw.BasicAuth != nil {
			ba := *mw.BasicAuth
			if len(mw.BasicAuth.Users) > 0 {
				redactedUsers := make([]string, 0, len(mw.BasicAuth.Users))
				for _, entry := range mw.BasicAuth.Users {
					if idx := strings.IndexByte(entry, ':'); idx > 0 {
						redactedUsers = append(redactedUsers, entry[:idx]+":[redacted]")
					} else {
						redactedUsers = append(redactedUsers, "[redacted]")
					}
				}
				ba.Users = redactedUsers
			}
			cp.BasicAuth = &ba
		}
		if mw.ForwardAuth != nil {
			fa := *mw.ForwardAuth
			fa.Address = redactURLSecrets(fa.Address)
			cp.ForwardAuth = &fa
		}
		if mw.Headers != nil && (len(mw.Headers.CustomRequestHeaders) > 0 || len(mw.Headers.CustomResponseHeaders) > 0) {
			hdrs := *mw.Headers
			if len(mw.Headers.CustomRequestHeaders) > 0 {
				redactedReq := make(map[string]string, len(mw.Headers.CustomRequestHeaders))
				for k, v := range mw.Headers.CustomRequestHeaders {
					if isSensitiveHeaderName(k) && v != "" {
						redactedReq[k] = "[redacted]"
					} else {
						redactedReq[k] = v
					}
				}
				hdrs.CustomRequestHeaders = redactedReq
			}
			if len(mw.Headers.CustomResponseHeaders) > 0 {
				redactedRes := make(map[string]string, len(mw.Headers.CustomResponseHeaders))
				for k, v := range mw.Headers.CustomResponseHeaders {
					if isSensitiveHeaderName(k) && v != "" {
						redactedRes[k] = "[redacted]"
					} else {
						redactedRes[k] = v
					}
				}
				hdrs.CustomResponseHeaders = redactedRes
			}
			cp.Headers = &hdrs
		}
		out[name] = &cp
	}
	return out
}

func redactRouters(src map[string]*config.HTTPRouter) map[string]*config.HTTPRouter {
	out := make(map[string]*config.HTTPRouter, len(src))
	for name, rt := range src {
		if rt == nil {
			continue
		}
		cp := *rt
		cp.Rule = redactRuleSecrets(rt.Rule)
		out[name] = &cp
	}
	return out
}

// redactRuleSecrets scrubs literal/regex secret values inside Header/Headers/HeaderRegexp/
// HeadersRegexp/Query/QueryRegexp matchers whenever the header or query key is sensitive.
func redactRuleSecrets(ruleStr string) string {
	if ruleStr == "" {
		return ruleStr
	}
	var out strings.Builder
	out.Grow(len(ruleStr))
	i := 0
	for i < len(ruleStr) {
		// Find next identifier followed by '('
		start := i
		for i < len(ruleStr) && ((ruleStr[i] >= 'a' && ruleStr[i] <= 'z') || (ruleStr[i] >= 'A' && ruleStr[i] <= 'Z')) {
			i++
		}
		ident := ruleStr[start:i]
		if i < len(ruleStr) && ruleStr[i] == '(' && isSecretMatcherIdent(ident) {
			// Scan matching ')' respecting backtick and quote strings.
			j := i + 1
			var quote byte
			escaped := false
			for j < len(ruleStr) {
				c := ruleStr[j]
				if escaped {
					escaped = false
					j++
					continue
				}
				if quote != 0 {
					if c == '\\' && quote != '`' {
						escaped = true
					} else if c == quote {
						quote = 0
					}
					j++
					continue
				}
				if c == '`' || c == '"' || c == '\'' {
					quote = c
					j++
					continue
				}
				if c == ')' {
					break
				}
				j++
			}
			if j < len(ruleStr) && ruleStr[j] == ')' {
				args := ruleStr[i+1 : j]
				out.WriteString(ident)
				out.WriteByte('(')
				out.WriteString(redactMatcherArgs(args))
				out.WriteByte(')')
				i = j + 1
				continue
			}
		}
		out.WriteString(ident)
		if i < len(ruleStr) {
			out.WriteByte(ruleStr[i])
			i++
		}
	}
	return out.String()
}

func isSecretMatcherIdent(ident string) bool {
	switch strings.ToLower(ident) {
	case "header", "headers", "headerregexp", "headersregexp", "query", "queryregexp":
		return true
	default:
		return false
	}
}

func redactMatcherArgs(args string) string {
	// Parse up to 2 quoted args separated by comma, or 1 quoted `key=val` arg.
	type argSpan struct {
		raw   string
		quote byte
		val   string
	}
	var spans []argSpan
	i := 0
	for i < len(args) {
		for i < len(args) && (args[i] == ' ' || args[i] == '\t' || args[i] == ',') {
			i++
		}
		if i >= len(args) {
			break
		}
		q := args[i]
		if q != '`' && q != '"' && q != '\'' {
			return args
		}
		j := i + 1
		escaped := false
		for j < len(args) {
			c := args[j]
			if escaped {
				escaped = false
				j++
				continue
			}
			if c == '\\' && q != '`' {
				escaped = true
				j++
				continue
			}
			if c == q {
				break
			}
			j++
		}
		if j >= len(args) {
			return args
		}
		spans = append(spans, argSpan{raw: args[i : j+1], quote: q, val: args[i+1 : j]})
		i = j + 1
	}
	if len(spans) == 2 && isSensitiveHeaderName(spans[0].val) {
		q := string(spans[1].quote)
		return spans[0].raw + ", " + q + "[redacted]" + q
	}
	if len(spans) == 1 {
		if eq := strings.IndexByte(spans[0].val, '='); eq > 0 && isSensitiveHeaderName(spans[0].val[:eq]) {
			q := string(spans[0].quote)
			return q + spans[0].val[:eq] + "=[redacted]" + q
		}
	}
	return args
}

func redactURLSecrets(rawURL string) string {
	if rawURL == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	changed := false
	if u.User != nil {
		u.User = url.UserPassword("redacted", "redacted")
		changed = true
	}
	if u.RawQuery != "" {
		q := u.Query()
		qChanged := false
		for k := range q {
			if isSensitiveHeaderName(k) {
				q.Set(k, "[redacted]")
				qChanged = true
			}
		}
		if qChanged {
			u.RawQuery = q.Encode()
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	return u.String()
}

func redactServices(src map[string]*config.HTTPService) map[string]*config.HTTPService {
	out := make(map[string]*config.HTTPService, len(src))
	for name, svc := range src {
		if svc == nil {
			continue
		}
		cp := *svc
		if svc.LoadBalancer != nil {
			lb := *svc.LoadBalancer
			if len(svc.LoadBalancer.Servers) > 0 {
				servers := make([]config.HTTPServer, len(svc.LoadBalancer.Servers))
				for i, srv := range svc.LoadBalancer.Servers {
					srv.URL = redactURLSecrets(srv.URL)
					servers[i] = srv
				}
				lb.Servers = servers
			}
			if svc.LoadBalancer.HealthCheck != nil {
				hc := *svc.LoadBalancer.HealthCheck
				hc.Path = redactURLSecrets(hc.Path)
				if len(svc.LoadBalancer.HealthCheck.Headers) > 0 {
					redactedHdrs := make(map[string]string, len(svc.LoadBalancer.HealthCheck.Headers))
					for k, v := range svc.LoadBalancer.HealthCheck.Headers {
						if isSensitiveHeaderName(k) && v != "" {
							redactedHdrs[k] = "[redacted]"
						} else {
							redactedHdrs[k] = v
						}
					}
					hc.Headers = redactedHdrs
				}
				lb.HealthCheck = &hc
			}
			cp.LoadBalancer = &lb
		}
		out[name] = &cp
	}
	return out
}

func isSensitiveHeaderName(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	switch lk {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key":
		return true
	}
	return strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "key") || strings.Contains(lk, "password") || strings.Contains(lk, "auth")
}

func (s *Server) handleHAProxyStatus(w http.ResponseWriter, _ *http.Request) {
	st := s.provider.HAProxyStatus()
	dyn := s.provider.CurrentDynamic()
	routers, services, middlewares := 0, 0, 0
	if dyn != nil && dyn.HTTP != nil {
		routers = len(dyn.HTTP.Routers)
		services = len(dyn.HTTP.Services)
		middlewares = len(dyn.HTTP.Middlewares)
	}
	writeJSON(w, map[string]any{
		"engine":       "haproxy",
		"haproxy":      st,
		"routers":      routers,
		"services":     services,
		"middlewares":  middlewares,
		"certificates": s.provider.CertSummary(),
		"tuning":       s.provider.CurrentTuning(),
		"warnings":     s.provider.Warnings(),
	})
}

func (s *Server) handleHAProxyConfig(w http.ResponseWriter, _ *http.Request) {
	cfg, err := s.provider.CurrentConfig()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, redactGeneratedConfig(cfg))
}

func redactGeneratedConfig(cfg string) string {
	lines := strings.Split(cfg, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		if strings.HasPrefix(lower, "acl __stealth_magic_path ") {
			lines[i] = indent + "acl __stealth_magic_path path -m str -- <REDACTED>"
		} else if strings.HasPrefix(lower, "acl __stealth_valid_cookie ") {
			lines[i] = indent + "acl __stealth_valid_cookie req.cook(__dokploy_gate) -m str -- <REDACTED>"
		} else if strings.HasPrefix(lower, "http-request ") || strings.HasPrefix(lower, "http-response ") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 4 {
				act := strings.ToLower(fields[1])
				if (act == "set-header" || act == "add-header" || act == "replace-header" || act == "replace-value") && isSensitiveHeaderName(fields[2]) {
					lines[i] = fmt.Sprintf("%s%s %s %s <REDACTED>", indent, fields[0], fields[1], fields[2])
				}
			}
		} else if strings.HasPrefix(lower, "http-check send ") {
			lines[i] = indent + redactHTTPCheckSendLine(trimmed)
		} else if strings.HasPrefix(lower, "acl ") {
			if redacted, ok := redactSensitiveHeaderACLLine(trimmed); ok {
				lines[i] = indent + redacted
			}
		}
	}
	return strings.Join(lines, "\n")
}

func redactSensitiveHeaderACLLine(trimmed string) (string, bool) {
	fields := strings.Fields(trimmed)
	if len(fields) < 4 {
		return "", false
	}
	fetchLow := strings.ToLower(fields[2])
	isHdr := strings.HasPrefix(fetchLow, "req.hdr(") || strings.HasPrefix(fetchLow, "hdr(")
	isURLP := strings.HasPrefix(fetchLow, "urlp(")
	isCook := strings.HasPrefix(fetchLow, "req.cook(") || strings.HasPrefix(fetchLow, "cook(")
	if !isHdr && !isURLP && !isCook {
		return "", false
	}
	// Do not redact presence-only checks (`-m found`) that carry no secret values.
	if len(fields) == 5 && strings.EqualFold(fields[3], "-m") && strings.EqualFold(fields[4], "found") {
		return "", false
	}
	openIdx := strings.IndexByte(fields[2], '(')
	closeIdx := strings.IndexByte(fields[2], ')')
	if openIdx < 0 || closeIdx <= openIdx+1 {
		return "", false
	}
	keyName := fields[2][openIdx+1 : closeIdx]
	if !isCook && !isSensitiveHeaderName(keyName) {
		return "", false
	}
	if sepIdx := strings.Index(trimmed, " -- "); sepIdx >= 0 {
		return trimmed[:sepIdx+4] + "<REDACTED>", true
	}
	return strings.Join(fields[:3], " ") + " <REDACTED>", true
}

func redactHTTPCheckSendLine(trimmed string) string {
	tokens := splitHAProxyTokens(trimmed)
	for i := 0; i < len(tokens); i++ {
		if strings.EqualFold(tokens[i], "hdr") && i+2 < len(tokens) {
			if isSensitiveHeaderName(tokens[i+1]) {
				tokens[i+2] = "<REDACTED>"
			}
			i += 2
		} else if strings.EqualFold(tokens[i], "uri") && i+1 < len(tokens) {
			tokens[i+1] = redactURLSecrets(tokens[i+1])
			i++
		}
	}
	return strings.Join(tokens, " ")
}

func splitHAProxyTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	escaped := false
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if quote != 0 {
			cur.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ' ' || c == '\t' {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return tokens
}

func (s *Server) handleLanding(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, landingHTML)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

const landingHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dokploy HAProxy Engine</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#09090b;color:#fafafa;margin:0;padding:2rem}
  .card{max-width:760px;margin:0 auto;background:#18181b;border:1px solid #27272a;border-radius:12px;padding:1.5rem 2rem}
  h1{margin:0 0 .5rem;font-size:1.4rem;display:flex;align-items:center;gap:.6rem}
  .badge{background:#059669;color:#fff;font-size:.75rem;padding:.15rem .55rem;border-radius:999px}
  p{color:#a1a1aa;margin:.25rem 0 1.25rem}
  .links{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.75rem}
  a{display:block;padding:.85rem 1rem;background:#27272a;color:#fafafa;text-decoration:none;border-radius:8px;font-weight:500;border:1px solid #3f3f46}
  a:hover{background:#3f3f46}
  pre{background:#09090b;border:1px solid #27272a;border-radius:8px;padding:1rem;overflow:auto;font-size:.8rem;margin-top:1.25rem;max-height:360px}
</style>
</head>
<body>
<div class="card">
  <h1>Dokploy HAProxy Engine <span class="badge">ACTIVE</span></h1>
  <p>Ultra-lightweight HAProxy C data plane with full Dokploy compatibility (HTTP/2, HTTP/3 QUIC, ACME TLS, Docker &amp; Swarm discovery).</p>
  <div class="links">
    <a href="/stats">HAProxy Live Stats &rarr;</a>
    <a href="/metrics">Prometheus Metrics &rarr;</a>
    <a href="/api/haproxy/status">JSON Status API &rarr;</a>
    <a href="/api/haproxy/config">Generated haproxy.cfg &rarr;</a>
  </div>
  <pre id="status">Loading status...</pre>
</div>
<script>
fetch('/api/haproxy/status').then(r=>r.json()).then(d=>{document.getElementById('status').textContent=JSON.stringify(d,null,2)}).catch(e=>{document.getElementById('status').textContent=String(e)});
</script>
</body>
</html>`
