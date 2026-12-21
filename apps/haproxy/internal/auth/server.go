package auth

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dokploy/dokploy-haproxy/internal/config"
	"golang.org/x/crypto/bcrypt"
)

const (
	InternalTokenHeader       = "X-Dokploy-Internal-Token"
	maxUsersFileBytes         = 1024 * 1024
	maxBasicAuthPasswordLen   = 256
	maxForwardAuthDenyBody    = 8192
	maxForwardAuthDenyHeaders = 16
	maxForwardAuthDenyHdrSize = 4096
	maxBcryptCostTrusted      = 14
	maxBcryptCostUntrusted    = 12
	usersFileStampCacheTTL    = time.Second
)

type forwardAuthCtxKey struct{}

var (
	validACMETokenRe   = regexp.MustCompile(`^[A-Za-z0-9_\-]{1,256}$`)
	validHeaderFieldRe = regexp.MustCompile(`^[A-Za-z0-9\-_]{1,128}$`)
	// Dummy hashes matching each supported htpasswd family to equalize timing against username enumeration.
	dummyBcryptHash = []byte("$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5E2I7sH9A8vQ5nZ9lF1K3jX6e9G2S")
	dummyBcryptMu   sync.RWMutex
	dummyBcryptByCost = map[int][]byte{
		10: []byte("$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5E2I7sH9A8vQ5nZ9lF1K3jX6e9G2S"),
	}
	dummyAPR1Salt   = "Dokploy1"
	hopByHopHeaders = map[string]bool{
		"connection":               true,
		"keep-alive":               true,
		"proxy-authenticate":       true,
		"proxy-authorization":      true,
		"te":                       true,
		"trailer":                  true,
		"transfer-encoding":        true,
		"upgrade":                  true,
		"content-length":           true,
		"host":                     true,
		"x-dokploy-internal-token": true,
		"x-dokploy-client-ip":      true,
		"x-dokploy-scheme":         true,
		"x-dokploy-host":           true,
	}
	// Headers that forwardAuth authResponseHeadersRegex MUST NEVER strip or overwrite on incoming requests.
	protectedRequestHeaders = map[string]bool{
		"connection":          true,
		"keep-alive":          true,
		"proxy-authenticate":  true,
		"proxy-authorization": true,
		"te":                  true,
		"trailer":             true,
		"transfer-encoding":   true,
		"upgrade":             true,
		"content-length":      true,
		"host":                true,
		"cookie":              true,
		"x-forwarded-for":     true,
		"x-forwarded-proto":   true,
		"x-forwarded-host":    true,
		"x-forwarded-port":    true,
		"x-real-ip":           true,
		"forwarded":           true,
	}
	framingOnlyHeaders = map[string]bool{
		"connection":          true,
		"keep-alive":          true,
		"proxy-authenticate":  true,
		"proxy-authorization": true,
		"te":                  true,
		"trailer":             true,
		"transfer-encoding":   true,
		"upgrade":             true,
		"content-length":      true,
		"host":                true,
	}
	blockedMetadataNets = func() []*net.IPNet {
		cidrs := []string{
			"0.0.0.0/8",          // "This" network (often reaches localhost on Linux)
			"240.0.0.0/4",        // Reserved/Class E & broadcast
			"fd00:ec2::254/128",  // AWS IPv6 IMDS
			"100.100.100.200/32", // Alibaba Cloud IMDS
			"64:ff9b::/96",       // NAT64 well-known prefix (RFC 6052)
			"64:ff9b:1::/48",     // NAT64 local-use prefix (RFC 8215)
			"::ffff:0:0:0/96",    // IPv4-translated prefix (RFC 2765)
			"fec0::/10",          // Deprecated IPv6 site-local
		}
		out := make([]*net.IPNet, 0, len(cidrs))
		for _, c := range cidrs {
			if _, n, err := net.ParseCIDR(c); err == nil {
				out = append(out, n)
			}
		}
		return out
	}()
	blockedPrivateExtraNets = func() []*net.IPNet {
		cidrs := []string{
			"100.64.0.0/10", // CGNAT (RFC 6598)
			"192.0.0.0/24",  // IETF protocol assignments (RFC 6890)
			"198.18.0.0/15", // Benchmarking (RFC 2544)
			"100::/64",      // Discard-only IPv6 (RFC 6666)
			"2002::/16",     // 6to4 relay prefix (RFC 3056)
		}
		out := make([]*net.IPNet, 0, len(cidrs))
		for _, c := range cidrs {
			if _, n, err := net.ParseCIDR(c); err == nil {
				out = append(out, n)
			}
		}
		return out
	}()
)

func isProtectedHeaderName(lh string) bool {
	return protectedRequestHeaders[lh] || strings.HasPrefix(lh, "x-dokploy-")
}

func isFramingHeaderName(lh string) bool {
	return framingOnlyHeaders[lh] || strings.HasPrefix(lh, "x-dokploy-")
}

type cachedUsersFile struct {
	size        int64
	modTimeNano int64
	lines       []string
}

type cachedUsersStamp struct {
	stamp     string
	expiresAt time.Time
}

type Server struct {
	mu                      sync.RWMutex
	acmeMu                  sync.RWMutex
	addr                    string
	internalToken           string
	AllowedUsersDir         string
	AllowLoopbackForTesting bool
	basicAuths              map[string]*config.BasicAuthMW
	basicAuthProviders      map[string]string
	basicAuthsDigest        string
	forwardAuths            map[string]*config.ForwardAuthMW
	forwardAuthProviders    map[string]string
	fwdRegexes              map[string]*regexp.Regexp
	fwdRegexErrs            map[string]error
	errorsMWs               map[string]*config.ErrorsMW
	acmeTokens              map[string]string
	// Short-lived cache of verified (mwName + authHeaderHash) -> username to avoid bcrypt CPU DoS.
	cache               map[string]cacheEntry
	usersFileCache      map[string]cachedUsersFile
	usersFileStampCache map[string]cachedUsersStamp
	bcryptSem                   chan struct{}
	httpClient                  *http.Client
	insecureHTTPClient          *http.Client
	untrustedHTTPClient         *http.Client
	untrustedInsecureHTTPClient *http.Client
	srv                         *http.Server
}

type cacheEntry struct {
	user      string
	expiresAt time.Time
}

func NewServer(addr string) *Server {
	return NewServerWithToken(addr, "")
}

func NewServerWithToken(addr, internalToken string) *Server {
	if addr == "" {
		addr = "127.0.0.1:9401"
	}
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	semSize := runtime.GOMAXPROCS(0) * 2
	if semSize < 4 {
		semSize = 4
	}
	if semSize > 16 {
		semSize = 16
	}
	s := &Server{
		addr:                 addr,
		internalToken:        internalToken,
		AllowedUsersDir:      "/etc/dokploy/traefik/dynamic",
		basicAuths:           make(map[string]*config.BasicAuthMW),
		basicAuthProviders:   make(map[string]string),
		forwardAuths:         make(map[string]*config.ForwardAuthMW),
		forwardAuthProviders: make(map[string]string),
		fwdRegexes:           make(map[string]*regexp.Regexp),
		fwdRegexErrs:         make(map[string]error),
		errorsMWs:            make(map[string]*config.ErrorsMW),
		acmeTokens:           make(map[string]string),
		cache:                make(map[string]cacheEntry),
		usersFileCache:       make(map[string]cachedUsersFile),
		usersFileStampCache:  make(map[string]cachedUsersStamp),
		bcryptSem:            make(chan struct{}, semSize),
	}

	// Isolate keep-alive connection pools strictly by provider trust tier so an untrusted
	// docker/swarm forwardAuth can never reuse a pooled connection opened by a trusted @file middleware.
	trustedDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return s.safeForwardAuthDialContextForProvider(ctx, network, addr, false)
	}
	untrustedDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return s.safeForwardAuthDialContextForProvider(ctx, network, addr, true)
	}
	s.httpClient = &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext:         trustedDial,
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: noRedirect,
	}
	s.insecureHTTPClient = &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext:         trustedDial,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: noRedirect,
	}
	s.untrustedHTTPClient = &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext:         untrustedDial,
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: noRedirect,
	}
	s.untrustedInsecureHTTPClient = &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext:         untrustedDial,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: noRedirect,
	}
	return s
}

func isBlockedForwardAuthHost(host string, untrustedProvider bool) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || h == "metadata.google.internal" || h == "metadata" {
		return true
	}
	if untrustedProvider {
		switch h {
		case "dokploy", "tasks.dokploy", "dokploy-haproxy", "dokploy-traefik", "dokploy-postgres", "tasks.dokploy-postgres":
			return true
		}
	}
	return false
}

func (s *Server) safeForwardAuthDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	untrustedProvider, _ := ctx.Value(forwardAuthCtxKey{}).(bool)
	return s.safeForwardAuthDialContextForProvider(ctx, network, addr, untrustedProvider)
}

func (s *Server) safeForwardAuthDialContextForProvider(ctx context.Context, network, addr string, untrustedProvider bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if isBlockedForwardAuthHost(host, untrustedProvider) {
		return nil, fmt.Errorf("forwardAuth target host %q is blocked", host)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var dialer net.Dialer
	dialer.Timeout = 5 * time.Second
	dialer.KeepAlive = 30 * time.Second

	var lastErr error
	for _, ipAddr := range ips {
		ip := ipAddr.IP
		if isBlockedForwardAuthIPForProvider(ip, s.AllowLoopbackForTesting, untrustedProvider) {
			lastErr = fmt.Errorf("forwardAuth target IP %s is blocked", ip.String())
			continue
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no allowed IPs resolved for %s", host)
}

func isBlockedForwardAuthIP(ip net.IP, allowLoopback bool) bool {
	return isBlockedForwardAuthIPForProvider(ip, allowLoopback, false)
}

func isBlockedForwardAuthIPForProvider(ip net.IP, allowLoopback, blockPrivate bool) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, mnet := range blockedMetadataNets {
		if mnet.Contains(ip) {
			return true
		}
	}
	if !allowLoopback && ip.IsLoopback() {
		return true
	}
	if blockPrivate && !allowLoopback {
		if ip.IsPrivate() {
			return true
		}
		for _, pnet := range blockedPrivateExtraNets {
			if pnet.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func (s *Server) UpdateMiddlewares(dyn *config.DynamicConfig) {
	basic := make(map[string]*config.BasicAuthMW)
	basicProv := make(map[string]string)
	fwd := make(map[string]*config.ForwardAuthMW)
	fwdProv := make(map[string]string)
	fwdRx := make(map[string]*regexp.Regexp)
	fwdRxErr := make(map[string]error)
	errs := make(map[string]*config.ErrorsMW)

	if dyn != nil && dyn.HTTP != nil {
		for name, mw := range dyn.HTTP.Middlewares {
			if mw == nil {
				continue
			}
			if mw.BasicAuth != nil {
				basic[name] = mw.BasicAuth
				basicProv[name] = mw.Provider
			}
			if mw.ForwardAuth != nil {
				fwd[name] = mw.ForwardAuth
				fwdProv[name] = mw.Provider
				if mw.ForwardAuth.AuthResponseHeadersRegex != "" {
					// Always compile case-insensitively because Go canonicalizes HTTP header names.
					rx, err := regexp.Compile("(?i)" + mw.ForwardAuth.AuthResponseHeadersRegex)
					if err != nil {
						fwdRxErr[name] = err
					} else {
						fwdRx[name] = rx
					}
				}
			}
			if mw.Errors != nil {
				errs[name] = mw.Errors
			}
		}
	}

	digest := digestBasicAuthMap(basic)
	// Resolve usersFile symlinks BEFORE acquiring s.mu.Lock() so disk I/O never stalls live auth requests.
	referenced := make(map[string]bool, len(basic))
	for _, bm := range basic {
		if bm.UsersFile != "" {
			if resolved, rErr := filepath.EvalSymlinks(bm.UsersFile); rErr == nil {
				referenced[resolved] = true
			}
		}
	}

	s.mu.Lock()
	s.basicAuths = basic
	s.basicAuthProviders = basicProv
	s.forwardAuths = fwd
	s.forwardAuthProviders = fwdProv
	s.fwdRegexes = fwdRx
	s.fwdRegexErrs = fwdRxErr
	s.errorsMWs = errs
	// Preserve BasicAuth cache across unrelated container/route reconciles; clear only when credentials actually change.
	if digest != s.basicAuthsDigest {
		s.cache = make(map[string]cacheEntry)
		s.usersFileStampCache = make(map[string]cachedUsersStamp)
		s.basicAuthsDigest = digest
	}
	// Prune cached usersFiles no longer referenced by any active middleware.
	if len(s.usersFileCache) > 0 {
		for p := range s.usersFileCache {
			if !referenced[p] {
				delete(s.usersFileCache, p)
			}
		}
	}
	s.mu.Unlock()
}

func (s *Server) SetAllowedUsersDir(dir string) {
	s.mu.Lock()
	s.AllowedUsersDir = dir
	s.mu.Unlock()
}

func digestBasicAuthMap(m map[string]*config.BasicAuthMW) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{0})
		b, _ := json.Marshal(m[k])
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ACME HTTP-01 challenge token store (implements lego challenge.Provider).
func (s *Server) Present(_, token, keyAuth string) error {
	s.acmeMu.Lock()
	s.acmeTokens[token] = keyAuth
	s.acmeMu.Unlock()
	return nil
}

func (s *Server) CleanUp(_, token, _ string) error {
	s.acmeMu.Lock()
	delete(s.acmeTokens, token)
	s.acmeMu.Unlock()
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/acme-challenge/", s.handleACMEChallenge)
	mux.HandleFunc("/internal/basic-auth", s.requireInternalToken(s.handleBasicAuth))
	mux.HandleFunc("/internal/forward-auth", s.requireInternalToken(s.handleForwardAuth))
	return mux
}

func (s *Server) requireInternalToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.internalToken != "" {
			got := r.Header.Get(InternalTokenHeader)
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.internalToken)) != 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("auth server listen %s: %w", s.addr, err)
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

func (s *Server) handleACMEChallenge(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if !validACMETokenRe.MatchString(token) {
		http.NotFound(w, r)
		return
	}
	s.acmeMu.RLock()
	keyAuth, ok := s.acmeTokens[token]
	s.acmeMu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, keyAuth)
}

func (s *Server) handleBasicAuth(w http.ResponseWriter, r *http.Request) {
	mwName := r.URL.Query().Get("mw")
	s.mu.RLock()
	mw := s.basicAuths[mwName]
	mwProv := s.basicAuthProviders[mwName]
	s.mu.RUnlock()

	if mw == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	maxCost := maxBcryptCostTrusted
	if mwProv == "docker" || mwProv == "swarm" {
		maxCost = maxBcryptCostUntrusted
	}

	realm := sanitizeRealm(mw.Realm)
	w.Header().Set("X-Auth-Realm", realm)

	username, password, ok := r.BasicAuth()
	if !ok || len(password) > maxBasicAuthPasswordLen {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	fileStamp := s.usersFileStamp(mw.UsersFile)
	cacheKey := hashKey(mwName+"\x00"+fileStamp, username+"\x00"+password)
	s.mu.RLock()
	ce, hit := s.cache[cacheKey]
	s.mu.RUnlock()
	if hit && time.Now().Before(ce.expiresAt) {
		s.writeBasicAuthOK(w, mw, ce.user)
		return
	}

	// Bound concurrent password-hash evaluations to protect control-plane CPU under brute force.
	select {
	case s.bcryptSem <- struct{}{}:
		defer func() { <-s.bcryptSem }()
	case <-r.Context().Done():
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	entries := s.collectBasicAuthUsers(mw)
	matched := false
	userFound := false
	hasBcrypt := false
	bcryptDummyCost := bcrypt.DefaultCost
	hasAPR1 := false
	const maxUserHashAttempts = 2
	userHashAttempts := 0
	for _, entry := range entries {
		idx := strings.IndexByte(entry, ':')
		if idx <= 0 {
			continue
		}
		u := entry[:idx]
		hash := strings.ReplaceAll(strings.TrimSpace(entry[idx+1:]), "$$", "$")
		if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
			hasBcrypt = true
			if c, cErr := bcrypt.Cost([]byte(hash)); cErr == nil && c >= bcrypt.MinCost && c <= maxCost {
				bcryptDummyCost = c
			}
		} else if strings.HasPrefix(hash, "$apr1$") {
			hasAPR1 = true
		}
		if subtle.ConstantTimeCompare([]byte(u), []byte(username)) != 1 {
			continue
		}
		userFound = true
		if userHashAttempts >= maxUserHashAttempts {
			break
		}
		if r.Context().Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		userHashAttempts++
		if verifyPasswordHashWithMaxCost(hash, password, maxCost) {
			matched = true
			break
		}
	}
	if !userFound {
		// Equalize response timing against username enumeration matching the configured hash family and bcrypt cost.
		switch {
		case hasBcrypt || (!hasAPR1 && len(entries) == 0):
			pwBytes := []byte(password)
			if len(pwBytes) > 72 {
				pwBytes = pwBytes[:72]
			}
			_ = bcrypt.CompareHashAndPassword(getDummyBcryptHash(bcryptDummyCost), pwBytes)
		case hasAPR1:
			_ = computeAPR1MD5(password, dummyAPR1Salt)
		default:
			_ = sha1.Sum([]byte(password))
		}
	}

	if !matched {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	s.mu.Lock()
	if len(s.cache) > 4096 {
		s.cache = make(map[string]cacheEntry)
	}
	s.cache[cacheKey] = cacheEntry{user: username, expiresAt: time.Now().Add(60 * time.Second)}
	s.mu.Unlock()

	s.writeBasicAuthOK(w, mw, username)
}

func (s *Server) writeBasicAuthOK(w http.ResponseWriter, mw *config.BasicAuthMW, username string) {
	if mw.RemoveHeader {
		w.Header().Set("X-Dokploy-Remove-Header", "true")
	}
	hf := strings.TrimSpace(mw.HeaderField)
	if hf != "" && validHeaderFieldRe.MatchString(hf) && !isFramingHeaderName(strings.ToLower(hf)) {
		w.Header().Set("X-Dokploy-Header-Field", hf)
		w.Header().Set("X-Dokploy-Auth-User", username)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) usersFileStamp(rawPath string) string {
	if rawPath == "" {
		return ""
	}
	now := time.Now()
	s.mu.RLock()
	baseDir := s.AllowedUsersDir
	if cached, ok := s.usersFileStampCache[rawPath]; ok && now.Before(cached.expiresAt) {
		s.mu.RUnlock()
		return cached.stamp
	}
	s.mu.RUnlock()
	if baseDir == "" {
		return ""
	}
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return ""
	}
	resolvedPath, err := filepath.EvalSymlinks(rawPath)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(resolvedBase, resolvedPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return ""
	}
	fi, err := os.Lstat(resolvedPath)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	stamp := fmt.Sprintf("%s:%d:%d", resolvedPath, fi.Size(), fi.ModTime().UnixNano())
	s.mu.Lock()
	if len(s.usersFileStampCache) >= 64 {
		s.usersFileStampCache = make(map[string]cachedUsersStamp)
	}
	s.usersFileStampCache[rawPath] = cachedUsersStamp{stamp: stamp, expiresAt: now.Add(usersFileStampCacheTTL)}
	s.mu.Unlock()
	return stamp
}

func sanitizeRealm(realm string) string {
	realm = strings.TrimSpace(realm)
	if realm == "" {
		return "Dokploy"
	}
	var sb strings.Builder
	for i := 0; i < len(realm) && sb.Len() < 128; i++ {
		c := realm[i]
		if c >= 0x20 && c < 0x7f && c != '"' && c != '\\' {
			sb.WriteByte(c)
		}
	}
	if sb.Len() == 0 {
		return "Dokploy"
	}
	return sb.String()
}

func (s *Server) collectBasicAuthUsers(mw *config.BasicAuthMW) []string {
	var out []string
	if mw.UsersFile != "" {
		if lines := s.readJailedUsersFile(mw.UsersFile); len(lines) > 0 {
			out = append(out, lines...)
		}
	}
	out = append(out, mw.Users...)
	return out
}

func (s *Server) readJailedUsersFile(rawPath string) []string {
	s.mu.RLock()
	baseDir := s.AllowedUsersDir
	s.mu.RUnlock()
	if baseDir == "" {
		return nil
	}
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return nil
	}
	resolvedPath, err := filepath.EvalSymlinks(rawPath)
	if err != nil {
		return nil
	}
	rel, err := filepath.Rel(resolvedBase, resolvedPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil
	}
	lfi, err := os.Lstat(resolvedPath)
	if err != nil || !lfi.Mode().IsRegular() || lfi.Size() > maxUsersFileBytes {
		return nil
	}

	s.mu.RLock()
	cached, hit := s.usersFileCache[resolvedPath]
	s.mu.RUnlock()
	if hit && cached.size == lfi.Size() && cached.modTimeNano == lfi.ModTime().UnixNano() {
		return cached.lines
	}

	f, err := os.Open(resolvedPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) || fi.Size() > maxUsersFileBytes {
		return nil
	}

	var lines []string
	sc := bufio.NewScanner(io.LimitReader(f, maxUsersFileBytes))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if sc.Err() != nil {
		return nil
	}

	s.mu.Lock()
	if _, exists := s.usersFileCache[resolvedPath]; !exists && len(s.usersFileCache) >= 16 {
		for k := range s.usersFileCache {
			delete(s.usersFileCache, k)
			break
		}
	}
	s.usersFileCache[resolvedPath] = cachedUsersFile{
		size:        fi.Size(),
		modTimeNano: fi.ModTime().UnixNano(),
		lines:       lines,
	}
	s.mu.Unlock()
	return lines
}

func getDummyBcryptHash(cost int) []byte {
	if cost < bcrypt.MinCost || cost > maxBcryptCostTrusted {
		cost = bcrypt.DefaultCost
	}
	dummyBcryptMu.RLock()
	h, ok := dummyBcryptByCost[cost]
	dummyBcryptMu.RUnlock()
	if ok {
		return h
	}
	generated, err := bcrypt.GenerateFromPassword([]byte("dokploy-dummy-timing-equalizer"), cost)
	if err != nil {
		return dummyBcryptHash
	}
	dummyBcryptMu.Lock()
	dummyBcryptByCost[cost] = generated
	dummyBcryptMu.Unlock()
	return generated
}

func verifyPasswordHash(hash, password string) bool {
	return verifyPasswordHashWithMaxCost(hash, password, maxBcryptCostTrusted)
}

func verifyPasswordHashWithMaxCost(hash, password string, maxCost int) bool {
	hash = strings.TrimSpace(hash)
	// Traefik YAML sometimes escapes $ as $$ in docker-compose labels
	hash = strings.ReplaceAll(hash, "$$", "$")
	switch {
	case strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"), strings.HasPrefix(hash, "$2y$"):
		cost, err := bcrypt.Cost([]byte(hash))
		if err != nil || cost < bcrypt.MinCost || cost > maxCost {
			return false
		}
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	case strings.HasPrefix(hash, "$apr1$"):
		return verifyAPR1MD5(hash, password)
	case strings.HasPrefix(hash, "{SHA}"):
		sum := sha1.Sum([]byte(password))
		enc := "{SHA}" + base64.StdEncoding.EncodeToString(sum[:])
		return subtle.ConstantTimeCompare([]byte(enc), []byte(hash)) == 1
	default:
		return false
	}
}

const apr1Alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func verifyAPR1MD5(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[1] != "apr1" || len(parts[2]) == 0 || len(parts[2]) > 8 || len(parts[3]) != 22 {
		return false
	}
	salt := parts[2]
	computed := computeAPR1MD5(password, salt)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(hash)) == 1
}

func computeAPR1MD5(password, salt string) string {
	pw := []byte(password)
	s := []byte(salt)

	hB := md5.New()
	hB.Write(pw)
	hB.Write(s)
	hB.Write(pw)
	b := hB.Sum(nil)

	hA := md5.New()
	hA.Write(pw)
	hA.Write([]byte("$apr1$"))
	hA.Write(s)
	for i := len(pw); i > 0; i -= 16 {
		if i > 16 {
			hA.Write(b)
		} else {
			hA.Write(b[:i])
		}
	}
	for i := len(pw); i > 0; i >>= 1 {
		if i&1 != 0 {
			hA.Write([]byte{0})
		} else if len(pw) > 0 {
			hA.Write(pw[:1])
		}
	}
	final := hA.Sum(nil)

	for i := 0; i < 1000; i++ {
		hC := md5.New()
		if i&1 != 0 {
			hC.Write(pw)
		} else {
			hC.Write(final)
		}
		if i%3 != 0 {
			hC.Write(s)
		}
		if i%7 != 0 {
			hC.Write(pw)
		}
		if i&1 != 0 {
			hC.Write(final)
		} else {
			hC.Write(pw)
		}
		final = hC.Sum(nil)
	}

	var encoded strings.Builder
	encoded.Grow(22)
	apr1To64(&encoded, (uint32(final[0])<<16)|(uint32(final[6])<<8)|uint32(final[12]), 4)
	apr1To64(&encoded, (uint32(final[1])<<16)|(uint32(final[7])<<8)|uint32(final[13]), 4)
	apr1To64(&encoded, (uint32(final[2])<<16)|(uint32(final[8])<<8)|uint32(final[14]), 4)
	apr1To64(&encoded, (uint32(final[3])<<16)|(uint32(final[9])<<8)|uint32(final[15]), 4)
	apr1To64(&encoded, (uint32(final[4])<<16)|(uint32(final[10])<<8)|uint32(final[5]), 4)
	apr1To64(&encoded, uint32(final[11]), 2)
	return "$apr1$" + salt + "$" + encoded.String()
}

func apr1To64(sb *strings.Builder, v uint32, n int) {
	for i := 0; i < n; i++ {
		sb.WriteByte(apr1Alphabet[v&0x3f])
		v >>= 6
	}
}

func (s *Server) handleForwardAuth(w http.ResponseWriter, r *http.Request) {
	mwName := r.URL.Query().Get("mw")
	errTarget := r.URL.Query().Get("errors")

	s.mu.RLock()
	mw := s.forwardAuths[mwName]
	mwProv := s.forwardAuthProviders[mwName]
	respRegex := s.fwdRegexes[mwName]
	respRegexErr := s.fwdRegexErrs[mwName]
	var errMW *config.ErrorsMW
	if errTarget != "" && errTarget != "none" {
		errMW = s.errorsMWs[errTarget]
		if errMW == nil && errTarget == "errors" {
			// Legacy Dokploy naming fallback: `<name>-errors`
			base := mwName
			prov := ""
			if idx := strings.IndexByte(mwName, '@'); idx >= 0 {
				base = mwName[:idx]
				prov = mwName[idx:]
			}
			errMW = s.errorsMWs[base+"-errors"+prov]
			if errMW == nil {
				errMW = s.errorsMWs[base+"-errors"]
			}
		}
	}
	s.mu.RUnlock()

	if mw == nil || mw.Address == "" || respRegexErr != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	targetURL, parseErr := url.Parse(mw.Address)
	if parseErr != nil || (targetURL.Scheme != "http" && targetURL.Scheme != "https") || targetURL.Host == "" {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	untrustedProvider := mwProv == "docker" || mwProv == "swarm"
	// Eagerly enforce SSRF host and IP-literal checks before touching any HTTP client pool.
	targetHost := targetURL.Hostname()
	if isBlockedForwardAuthHost(targetHost, untrustedProvider) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "ForwardAuth blocked target")
		return
	}
	if targetIP := net.ParseIP(targetHost); targetIP != nil && isBlockedForwardAuthIPForProvider(targetIP, s.AllowLoopbackForTesting, untrustedProvider) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "ForwardAuth blocked target")
		return
	}

	reqCtx := context.WithValue(r.Context(), forwardAuthCtxKey{}, untrustedProvider)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL.String(), nil)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	alwaysForward := map[string]bool{
		"x-forwarded-method": true,
		"x-forwarded-proto":  true,
		"x-forwarded-host":   true,
		"x-forwarded-uri":    true,
		"x-forwarded-for":    true,
	}
	allowReq := make(map[string]bool, len(mw.AuthRequestHeaders))
	for _, h := range mw.AuthRequestHeaders {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			allowReq[h] = true
		}
	}
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if hopByHopHeaders[lk] {
			continue
		}
		if len(allowReq) > 0 && !alwaysForward[lk] && !allowReq[lk] {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}

	// Honor trustForwardHeader: when false, strip client-spoofable forwarding headers
	// and overwrite X-Forwarded-* / X-Real-IP with authoritative peer/listener values.
	if !mw.TrustForwardHeader {
		req.Header.Del("Forwarded")
		req.Header.Del("X-Forwarded-Port")
		req.Header.Del("X-Forwarded-Prefix")
		if v := r.Header.Get("X-Dokploy-Client-IP"); v != "" {
			req.Header.Set("X-Forwarded-For", v)
			req.Header.Set("X-Real-IP", v)
		} else {
			req.Header.Del("X-Forwarded-For")
			req.Header.Del("X-Real-IP")
		}
		if v := r.Header.Get("X-Dokploy-Scheme"); v != "" {
			req.Header.Set("X-Forwarded-Proto", v)
		}
		if v := r.Header.Get("X-Dokploy-Host"); v != "" {
			req.Header.Set("X-Forwarded-Host", v)
		}
	}

	var client *http.Client
	if untrustedProvider {
		client = s.untrustedHTTPClient
		if mw.TLS != nil && mw.TLS.InsecureSkipVerify {
			client = s.untrustedInsecureHTTPClient
		}
	} else {
		client = s.httpClient
		if mw.TLS != nil && mw.TLS.InsecureSkipVerify {
			client = s.insecureHTTPClient
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "ForwardAuth error")
		return
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// Prevent client header spoofing: strip every configured authResponseHeader
		// (and any non-protected incoming header matching authResponseHeadersRegex) BEFORE copying verified headers.
		delSet := make(map[string]bool)
		var delList []string
		addDel := func(h string, fromRegex bool) {
			lh := strings.ToLower(strings.TrimSpace(h))
			if lh == "" || delSet[lh] {
				return
			}
			if fromRegex && isProtectedHeaderName(lh) {
				return
			}
			if !fromRegex && isFramingHeaderName(lh) {
				return
			}
			delSet[lh] = true
			delList = append(delList, lh)
		}
		for _, hdr := range mw.AuthResponseHeaders {
			addDel(hdr, false)
		}
		if respRegex != nil {
			for k := range r.Header {
				if respRegex.MatchString(k) {
					addDel(k, true)
				}
			}
		}
		if len(delList) > 0 {
			w.Header().Set("X-Dokploy-Del-Headers", strings.Join(delList, ","))
		}

		// Copy ALL verified authResponseHeaders values back to HAProxy Lua with X-Copy-Back- prefix.
		copied := make(map[string]bool)
		for _, rawHdr := range mw.AuthResponseHeaders {
			hdr := strings.TrimSpace(rawHdr)
			lh := strings.ToLower(hdr)
			if hdr == "" || copied[lh] || isFramingHeaderName(lh) || !validHeaderFieldRe.MatchString(hdr) {
				continue
			}
			if vals := resp.Header.Values(hdr); len(vals) > 0 {
				copied[lh] = true
				for _, v := range vals {
					w.Header().Add("X-Copy-Back-"+hdr, v)
				}
			}
		}
		if respRegex != nil {
			for k, vals := range resp.Header {
				lk := strings.ToLower(k)
				if !copied[lk] && !isProtectedHeaderName(lk) && validHeaderFieldRe.MatchString(k) && respRegex.MatchString(k) && len(vals) > 0 {
					copied[lk] = true
					for _, v := range vals {
						w.Header().Add("X-Copy-Back-"+k, v)
					}
				}
			}
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	// Handle paired Traefik errors middleware (e.g. Dokploy SSO 401 -> 302 /oauth2/sign_in?rd={url})
	if errMW != nil && statusMatchesRanges(resp.StatusCode, errMW.Status) {
		rewriteCode := http.StatusFound
		shouldRedirect := true
		if len(errMW.StatusRewrites) > 0 {
			if c, ok := errMW.StatusRewrites[strconv.Itoa(resp.StatusCode)]; ok && c >= 100 && c <= 599 {
				rewriteCode = c
			} else {
				// Preserve unmapped denial statuses (e.g. 403 Forbidden when only 401 is rewritten to 302).
				shouldRedirect = false
			}
		}
		if shouldRedirect {
			rawProto := strings.ToLower(strings.TrimSpace(strings.Split(req.Header.Get("X-Forwarded-Proto"), ",")[0]))
			origProto := "https"
			if rawProto == "http" || rawProto == "https" {
				origProto = rawProto
			}
			origHost := strings.TrimSpace(strings.Split(req.Header.Get("X-Forwarded-Host"), ",")[0])
			if origHost == "" || strings.ContainsAny(origHost, " \t\r\n/@\\?#") {
				origHost = strings.TrimSpace(r.Header.Get("X-Dokploy-Host"))
				if strings.ContainsAny(origHost, " \t\r\n/@\\?#") {
					origHost = ""
				}
			}
			origURI := req.Header.Get("X-Forwarded-Uri")
			origURL := fmt.Sprintf("%s://%s%s", origProto, origHost, origURI)

			targetQuery := strings.ReplaceAll(errMW.Query, "{url}", url.QueryEscape(origURL))
			targetQuery = strings.ReplaceAll(targetQuery, "{status}", strconv.Itoa(resp.StatusCode))

			if rewriteCode >= 300 && rewriteCode <= 308 {
				var loc string
				if strings.HasPrefix(targetQuery, "http://") || strings.HasPrefix(targetQuery, "https://") {
					loc = targetQuery
				} else if strings.HasPrefix(targetQuery, "/") && !strings.HasPrefix(targetQuery, "//") {
					// When forwardAuth points to an external public auth host (e.g. Dokploy SSO
					// https://auth.acme.com/oauth2/auth), redirect relative /oauth2/sign_in queries
					// to that auth host rather than the app host (which has no /oauth2/ router).
					// Fall back to origHost when forwardAuth points to an internal Docker/loopback host.
					authHost := ""
					if targetURL != nil {
						h := strings.TrimSpace(targetURL.Hostname())
						if h != "" && net.ParseIP(h) == nil && strings.Contains(h, ".") && !strings.EqualFold(h, "localhost") && !strings.HasSuffix(strings.ToLower(h), ".internal") && !strings.HasSuffix(strings.ToLower(h), ".local") {
							authHost = targetURL.Host
						}
					}
					if authHost != "" {
						scheme := targetURL.Scheme
						if scheme == "" {
							scheme = origProto
						}
						loc = fmt.Sprintf("%s://%s%s", scheme, authHost, targetQuery)
					} else if origHost != "" {
						loc = fmt.Sprintf("%s://%s%s", origProto, origHost, targetQuery)
					} else if targetURL != nil && targetURL.Host != "" {
						loc = fmt.Sprintf("%s://%s%s", targetURL.Scheme, targetURL.Host, targetQuery)
					}
				} else if targetURL != nil && targetURL.Host != "" {
					loc = fmt.Sprintf("%s://%s%s", targetURL.Scheme, targetURL.Host, targetQuery)
				}
				if loc != "" {
					w.Header().Set("Location", loc)
				}
			}
			w.WriteHeader(rewriteCode)
			return
		}
	}

	// Pass through auth service denial response with strict header count and byte caps
	// so large Set-Cookie/Location responses stay safely inside HAProxy's reply buffer.
	hdrCount := 0
	hdrBytes := 0
	for _, h := range []string{"Content-Type", "Location", "Set-Cookie", "WWW-Authenticate"} {
		for _, v := range resp.Header.Values(h) {
			entryLen := len(h) + len(v) + 4
			if hdrCount >= maxForwardAuthDenyHeaders || hdrBytes+entryLen > maxForwardAuthDenyHdrSize {
				break
			}
			w.Header().Add(h, v)
			hdrCount++
			hdrBytes += entryLen
		}
	}
	w.WriteHeader(resp.StatusCode)
	// Cap denial body to fit safely inside HAProxy's 16 KiB tune.bufsize - tune.maxrewrite reply buffer.
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxForwardAuthDenyBody))
}

func statusMatchesRanges(code int, ranges []string) bool {
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if parts := strings.SplitN(r, "-", 2); len(parts) == 2 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && code >= lo && code <= hi {
				return true
			}
		} else if n, err := strconv.Atoi(r); err == nil && code == n {
			return true
		}
	}
	return false
}

func hashKey(mwName, authHdr string) string {
	sum := sha256.Sum256([]byte(mwName + "\x00" + authHdr))
	return hex.EncodeToString(sum[:])
}
