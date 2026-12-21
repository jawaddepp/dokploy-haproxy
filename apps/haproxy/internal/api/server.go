package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dokploy/dokploy-haproxy/internal/cloudflare"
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
	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	s.mu.Lock()
	s.srv = srv
	s.mu.Unlock()
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.RLock()
	srv := s.srv
	s.mu.RUnlock()
	if srv != nil {
		return srv.Shutdown(ctx)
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
		} else {
			reason = redactErrorText(reason)
		}
		_, _ = io.WriteString(w, reason+"\n")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "READY\n")
}

type versionProvider interface {
	HAProxyVersion() string
}

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	ver := ""
	if vp, ok := s.provider.(versionProvider); ok {
		ver = vp.HAProxyVersion()
	} else {
		ver = s.provider.HAProxyStatus().Version
	}
	writeJSON(w, map[string]any{
		"Version":  ver,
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
	httpRouters := map[string]*config.HTTPRouter{}
	httpServices := map[string]*config.HTTPService{}
	httpMiddlewares := map[string]*config.HTTPMiddleware{}
	tcpRouters := map[string]*config.TCPRouter{}
	tcpServices := map[string]*config.TCPService{}
	if dyn != nil {
		if dyn.HTTP != nil {
			httpRouters = redactRouters(dyn.HTTP.Routers)
			httpServices = redactServices(dyn.HTTP.Services)
			httpMiddlewares = redactMiddlewares(dyn.HTTP.Middlewares)
		}
		if dyn.TCP != nil {
			tcpRouters = redactTCPRouters(dyn.TCP.Routers)
			tcpServices = dyn.TCP.Services
		}
	}
	writeJSON(w, map[string]any{
		"routers":     httpRouters,
		"services":    httpServices,
		"middlewares": httpMiddlewares,
		"tcp": map[string]any{
			"routers":  tcpRouters,
			"services": tcpServices,
		},
	})
}

func redactTCPRouters(src map[string]*config.TCPRouter) map[string]*config.TCPRouter {
	out := make(map[string]*config.TCPRouter, len(src))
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

func (s *Server) handleRouters(w http.ResponseWriter, _ *http.Request) {
	dyn := s.provider.CurrentDynamic()
	if dyn == nil || dyn.HTTP == nil {
		writeJSON(w, []any{})
		return
	}
	redacted := redactRouters(dyn.HTTP.Routers)
	names := make([]string, 0, len(redacted))
	for name := range redacted {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		r := redacted[name]
		eps := r.EntryPoints
		if eps == nil {
			eps = []string{}
		}
		mws := r.Middlewares
		if mws == nil {
			mws = []string{}
		}
		out = append(out, map[string]any{
			"name":        name,
			"rule":        r.Rule,
			"service":     r.Service,
			"entryPoints": eps,
			"middlewares": mws,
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
	names := make([]string, 0, len(redacted))
	for name := range redacted {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		svc := redacted[name]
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
	names := make([]string, 0, len(redacted))
	for name := range redacted {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		mw := redacted[name]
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
		if mw.RedirectRegex != nil {
			rr := *mw.RedirectRegex
			rr.Replacement = redactURLSecrets(rr.Replacement)
			cp.RedirectRegex = &rr
		}
		if mw.ReplacePath != nil {
			rp := *mw.ReplacePath
			rp.Path = redactURLSecrets(rp.Path)
			cp.ReplacePath = &rp
		}
		if mw.ReplacePathRegex != nil {
			rpr := *mw.ReplacePathRegex
			rpr.Replacement = redactURLSecrets(rpr.Replacement)
			cp.ReplacePathRegex = &rpr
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
		// Allow optional whitespace/newlines between matcher identifier and '('.
		parenPos := i
		for parenPos < len(ruleStr) && (ruleStr[parenPos] == ' ' || ruleStr[parenPos] == '\t' || ruleStr[parenPos] == '\r' || ruleStr[parenPos] == '\n') {
			parenPos++
		}
		if parenPos < len(ruleStr) && ruleStr[parenPos] == '(' && isSecretMatcherIdent(ident) {
			// Scan matching ')' respecting backtick and quote strings.
			j := parenPos + 1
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
				args := ruleStr[parenPos+1 : j]
				out.WriteString(ident)
				out.WriteByte('(')
				out.WriteString(redactMatcherArgs(args))
				out.WriteByte(')')
				i = j + 1
				continue
			}
			// Fail closed on malformed/unterminated sensitive matcher so secrets cannot leak.
			out.WriteString(ident)
			out.WriteString("(`[redacted]`)")
			break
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
	// Parse quoted or unquoted args separated by commas; fail closed if syntax is unexpected/unterminated.
	type argSpan struct {
		raw   string
		quote byte
		val   string
	}
	var spans []argSpan
	i := 0
	for i < len(args) {
		for i < len(args) && (args[i] == ' ' || args[i] == '\t' || args[i] == '\r' || args[i] == '\n' || args[i] == ',') {
			i++
		}
		if i >= len(args) {
			break
		}
		q := args[i]
		if q == '`' || q == '"' || q == '\'' {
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
				return "`[redacted]`"
			}
			spans = append(spans, argSpan{raw: args[i : j+1], quote: q, val: args[i+1 : j]})
			i = j + 1
			continue
		}
		// Unquoted argument token (e.g. Header(Authorization, Bearer_secret))
		j := i
		for j < len(args) && args[j] != ',' && args[j] != ' ' && args[j] != '\t' && args[j] != '\r' && args[j] != '\n' {
			j++
		}
		if j == i {
			return "`[redacted]`"
		}
		tok := args[i:j]
		spans = append(spans, argSpan{raw: tok, quote: '`', val: tok})
		i = j
	}
	if len(spans) == 2 && isSensitiveMatcherKey(spans[0].val, spans[0].quote) {
		q := string(spans[1].quote)
		return spans[0].raw + ", " + q + "[redacted]" + q
	}
	if len(spans) == 1 {
		if eq := strings.IndexByte(spans[0].val, '='); eq > 0 && isSensitiveMatcherKey(spans[0].val[:eq], spans[0].quote) {
			q := string(spans[0].quote)
			return q + spans[0].val[:eq] + "=[redacted]" + q
		}
	}
	if len(spans) > 2 {
		return "`[redacted]`"
	}
	return args
}

func unescapeQuotedMatcherString(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func isSensitiveMatcherKey(raw string, quote byte) bool {
	if isSensitiveHeaderName(raw) {
		return true
	}
	candidate := raw
	if quote != '`' && strings.ContainsRune(candidate, '\\') {
		candidate = unescapeQuotedMatcherString(candidate)
		if isSensitiveHeaderName(candidate) {
			return true
		}
	}
	if dec, err := url.QueryUnescape(candidate); err == nil && dec != candidate {
		if isSensitiveHeaderName(dec) {
			return true
		}
	}
	return false
}

func redactRawQueryString(rawQuery string) (string, bool) {
	if rawQuery == "" {
		return rawQuery, false
	}
	// Manually walk `&` and `;` separators so malformed percent-escapes or semicolon params never bypass redaction.
	var sb strings.Builder
	sb.Grow(len(rawQuery))
	changed := false
	i := 0
	for i < len(rawQuery) {
		start := i
		for i < len(rawQuery) && rawQuery[i] != '&' && rawQuery[i] != ';' {
			i++
		}
		part := rawQuery[start:i]
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			rawKey := part[:eq]
			decKey, err := url.QueryUnescape(rawKey)
			if err != nil {
				decKey = rawKey
			}
			if isSensitiveHeaderName(rawKey) || isSensitiveHeaderName(decKey) {
				sb.WriteString(rawKey)
				sb.WriteString("=[redacted]")
				changed = true
			} else {
				sb.WriteString(part)
			}
		} else {
			sb.WriteString(part)
		}
		if i < len(rawQuery) {
			sb.WriteByte(rawQuery[i])
			i++
		}
	}
	return sb.String(), changed
}

func indexUnescapedHash(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '#' {
			return i
		}
	}
	return -1
}

func redactURLSecrets(rawURL string) string {
	if rawURL == "" {
		return rawURL
	}
	// Preserve surrounding single/double quotes (e.g. HAProxy-escaped config tokens).
	quotePrefix, quoteSuffix := "", ""
	inner := rawURL
	if len(inner) >= 2 && ((inner[0] == '"' && inner[len(inner)-1] == '"') || (inner[0] == '\'' && inner[len(inner)-1] == '\'')) {
		quotePrefix = inner[:1]
		quoteSuffix = inner[len(inner)-1:]
		inner = inner[1 : len(inner)-1]
	}
	// HAProxy escapes `#` as `\#`; avoid letting url.Parse truncate query params at `\#`.
	hasEscapedHash := strings.Contains(inner, `\#`)
	if !hasEscapedHash {
		if u, err := url.Parse(inner); err == nil {
			changed := false
			if u.User != nil {
				u.User = url.UserPassword("redacted", "redacted")
				changed = true
			}
			if u.RawQuery != "" {
				if rq, qChanged := redactRawQueryString(u.RawQuery); qChanged {
					u.RawQuery = rq
					changed = true
				}
			}
			if !changed {
				return rawURL
			}
			return quotePrefix + u.String() + quoteSuffix
		}
	}
	// Fail closed on unparseable URLs or HAProxy-escaped `\#` tokens: scrub inline credentials and sensitive query params manually.
	scrubbed := inner
	if schemeIdx := strings.Index(scrubbed, "://"); schemeIdx >= 0 {
		afterScheme := scrubbed[schemeIdx+3:]
		slashIdx := strings.IndexAny(afterScheme, "/?")
		if hashIdx := indexUnescapedHash(afterScheme); hashIdx >= 0 && (slashIdx < 0 || hashIdx < slashIdx) {
			slashIdx = hashIdx
		}
		authority := afterScheme
		rest := ""
		if slashIdx >= 0 {
			authority = afterScheme[:slashIdx]
			rest = afterScheme[slashIdx:]
		}
		if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
			scrubbed = scrubbed[:schemeIdx+3] + "redacted:redacted@" + authority[atIdx+1:] + rest
		}
	}
	if qIdx := strings.IndexByte(scrubbed, '?'); qIdx >= 0 {
		fragIdx := indexUnescapedHash(scrubbed[qIdx+1:])
		queryPart := scrubbed[qIdx+1:]
		fragPart := ""
		if fragIdx >= 0 {
			queryPart = scrubbed[qIdx+1 : qIdx+1+fragIdx]
			fragPart = scrubbed[qIdx+1+fragIdx:]
		}
		if rq, changed := redactRawQueryString(queryPart); changed {
			scrubbed = scrubbed[:qIdx+1] + rq + fragPart
		}
	}
	return quotePrefix + scrubbed + quoteSuffix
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

func redactErrorText(s string) string {
	if s == "" {
		return s
	}
	redacted := redactRuleSecrets(s)
	// Scrub any inline URLs/credentials/sensitive query tokens embedded inside error or warning strings.
	var out strings.Builder
	out.Grow(len(redacted))
	i := 0
	for i < len(redacted) {
		if redacted[i] == ' ' || redacted[i] == '\t' || redacted[i] == '\n' || redacted[i] == '\r' {
			out.WriteByte(redacted[i])
			i++
			continue
		}
		start := i
		for i < len(redacted) && redacted[i] != ' ' && redacted[i] != '\t' && redacted[i] != '\n' && redacted[i] != '\r' {
			i++
		}
		tok := redacted[start:i]
		if strings.Contains(tok, "://") || strings.Contains(tok, "?") {
			tok = redactURLSecrets(tok)
		}
		out.WriteString(tok)
	}
	return out.String()
}

type cloudflareStatusProvider interface {
	CloudflareStatus() cloudflare.Status
}

func (s *Server) handleHAProxyStatus(w http.ResponseWriter, _ *http.Request) {
	st := s.provider.HAProxyStatus()
	st.LastError = redactErrorText(st.LastError)
	certs := s.provider.CertSummary()
	certs.LastError = redactErrorText(certs.LastError)
	rawWarns := s.provider.Warnings()
	warns := make([]string, len(rawWarns))
	for i, wMsg := range rawWarns {
		warns[i] = redactErrorText(wMsg)
	}
	dyn := s.provider.CurrentDynamic()
	routers, services, middlewares := 0, 0, 0
	if dyn != nil && dyn.HTTP != nil {
		routers = len(dyn.HTTP.Routers)
		services = len(dyn.HTTP.Services)
		middlewares = len(dyn.HTTP.Middlewares)
	}
	payload := map[string]any{
		"engine":       "haproxy",
		"haproxy":      st,
		"routers":      routers,
		"services":     services,
		"middlewares":  middlewares,
		"certificates": certs,
		"tuning":       s.provider.CurrentTuning(),
		"warnings":     warns,
	}
	if cp, ok := s.provider.(cloudflareStatusProvider); ok {
		cfSt := cp.CloudflareStatus()
		cfSt.LastError = redactErrorText(cfSt.LastError)
		payload["cloudflare"] = cfSt
	}
	writeJSON(w, payload)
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
			tokens := splitHAProxyTokens(trimmed)
			if len(tokens) >= 4 {
				act := strings.ToLower(tokens[1])
				if (act == "set-header" || act == "add-header" || act == "replace-header" || act == "replace-value") && isSensitiveHeaderName(tokens[2]) {
					lines[i] = fmt.Sprintf("%s%s %s %s <REDACTED>", indent, tokens[0], tokens[1], tokens[2])
				} else if act == "replace-header" && strings.EqualFold(tokens[2], "X-Dokploy-Redir") && len(tokens) >= 5 {
					tokens[4] = redactURLSecrets(tokens[4])
					lines[i] = indent + strings.Join(tokens, " ")
				} else if act == "replace-path" && len(tokens) >= 4 {
					tokens[3] = redactURLSecrets(tokens[3])
					lines[i] = indent + strings.Join(tokens, " ")
				} else if act == "redirect" && len(tokens) >= 4 && strings.EqualFold(tokens[2], "location") {
					tokens[3] = redactURLSecrets(tokens[3])
					lines[i] = indent + strings.Join(tokens, " ")
				}
			} else if len(tokens) >= 3 && strings.EqualFold(tokens[1], "set-path") {
				tokens[2] = redactURLSecrets(tokens[2])
				lines[i] = indent + strings.Join(tokens, " ")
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
	isHdr := strings.HasPrefix(fetchLow, "req.hdr(") || strings.HasPrefix(fetchLow, "hdr(") || strings.HasPrefix(fetchLow, "req.fhdr(") || strings.HasPrefix(fetchLow, "fhdr(")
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

func (s *Server) handleLanding(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/dashboard/" {
		http.NotFound(w, r)
		return
	}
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
