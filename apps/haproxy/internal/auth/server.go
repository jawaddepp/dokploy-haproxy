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
	InternalTokenHeader     = "X-Dokploy-Internal-Token"
	maxUsersFileBytes       = 1024 * 1024
	maxBasicAuthPasswordLen = 256
	maxForwardAuthDenyBody  = 8192
)

type forwardAuthCtxKey struct{}

var (
	validACMETokenRe   = regexp.MustCompile(`^[A-Za-z0-9_\-]{1,256}$`)
	validHeaderFieldRe = regexp.MustCompile(`^[A-Za-z0-9\-_]{1,128}$`)
	// Dummy hashes matching each supported htpasswd family to equalize timing against username enumeration.
	dummyBcryptHash = []byte("$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5E2I7sH9A8vQ5nZ9lF1K3jX6e9G2S")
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
			"fd00:ec2::254/128",  // AWS IPv6 IMDS
			"100.100.100.200/32", // Alibaba Cloud IMDS
		}
		out := make([]*net.IPNet, 0, len(cidrs))
		for _, c := range cidrs {
			if _, n, err := net.ParseCIDR(c); err == nil {
				out = append(out, n)
			}
		}
		return out
	}()
	cgnatNet = func() *net.IPNet {
		_, n, _ := net.ParseCIDR("100.64.0.0/10")
		return n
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

type Server struct {
	mu                      sync.RWMutex
	acmeMu                  sync.RWMutex
	addr                    string
	internalToken           string
	AllowedUsersDir         string
	AllowLoopbackForTesting bool
	basicAuths              map[string]*config.BasicAuthMW
	basicAuthsDigest        string
	forwardAuths            map[string]*config.ForwardAuthMW
	forwardAuthProviders    map[string]string
	fwdRegexes              map[string]*regexp.Regexp
	fwdRegexErrs            map[string]error
	errorsMWs               map[string]*config.ErrorsMW
	acmeTokens              map[string]string
	// Short-lived cache of verified (mwName + authHeaderHash) -> username to avoid bcrypt CPU DoS.
	cache              map[string]cacheEntry
	usersFileCache     map[string]cachedUsersFile
	bcryptSem          chan struct{}
	httpClient         *http.Client
	insecureHTTPClient *http.Client
	srv                *http.Server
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
		forwardAuths:         make(map[string]*config.ForwardAuthMW),
		forwardAuthProviders: make(map[string]string),
		fwdRegexes:           make(map[string]*regexp.Regexp),
		fwdRegexErrs:    make(map[string]error),
		errorsMWs:       make(map[string]*config.ErrorsMW),
		acmeTokens:      make(map[string]string),
		cache:           make(map[string]cacheEntry),
		usersFileCache:  make(map[string]cachedUsersFile),
		bcryptSem:       make(chan struct{}, semSize),
	}

	safeDial := s.safeForwardAuthDialContext
	s.httpClient = &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext:         safeDial,
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: noRedirect,
	}
	s.insecureHTTPClient = &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext:         safeDial,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 64,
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
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	untrustedProvider, _ := ctx.Value(forwardAuthCtxKey{}).(bool)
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
		if ip.IsPrivate() || (cgnatNet != nil && cgnatNet.Contains(ip)) {
			return true
		}
	}
	return false
}

func (s *Server) UpdateMiddlewares(dyn *config.DynamicConfig) {
	basic := make(map[string]*config.BasicAuthMW)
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

	s.mu.Lock()
	s.basicAuths = basic
	s.forwardAuths = fwd
	s.forwardAuthProviders = fwdProv
	s.fwdRegexes = fwdRx
	s.fwdRegexErrs = fwdRxErr
	s.errorsMWs = errs
	// Preserve BasicAuth cache across unrelated container/route reconciles; clear only when credentials actually change.
	if digest != s.basicAuthsDigest {
		s.cache = make(map[string]cacheEntry)
		s.basicAuthsDigest = digest
	}
	// Prune cached usersFiles no longer referenced by any active middleware.
	if len(s.usersFileCache) > 0 {
		referenced := make(map[string]bool, len(basic))
		for _, bm := range basic {
			if bm.UsersFile != "" {
				if resolved, rErr := filepath.EvalSymlinks(bm.UsersFile); rErr == nil {
					referenced[resolved] = true
				}
			}
		}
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
	s.mu.RUnlock()

	if mw == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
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
	hasAPR1 := false
	for _, entry := range entries {
		idx := strings.IndexByte(entry, ':')
		if idx <= 0 {
			continue
		}
		u := entry[:idx]
		hash := strings.ReplaceAll(strings.TrimSpace(entry[idx+1:]), "$$", "$")
		if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
			hasBcrypt = true
		} else if strings.HasPrefix(hash, "$apr1$") {
			hasAPR1 = true
		}
		if subtle.ConstantTimeCompare([]byte(u), []byte(username)) != 1 {
			continue
		}
		userFound = true
		if verifyPasswordHash(hash, password) {
			matched = true
			break
		}
	}
	if !userFound {
		// Equalize response timing against username enumeration matching the configured hash family.
		switch {
		case hasBcrypt || (!hasAPR1 && len(entries) == 0):
			pwBytes := []byte(password)
			if len(pwBytes) > 72 {
				pwBytes = pwBytes[:72]
			}
			_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, pwBytes)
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
	s.mu.RLock()
	baseDir := s.AllowedUsersDir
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
	fi, err := os.Stat(resolvedPath)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	return fmt.Sprintf("%s:%d:%d", resolvedPath, fi.Size(), fi.ModTime().UnixNano())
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
	fi, err := os.Stat(resolvedPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxUsersFileBytes {
		return nil
	}

	s.mu.RLock()
	cached, hit := s.usersFileCache[resolvedPath]
	s.mu.RUnlock()
	if hit && cached.size == fi.Size() && cached.modTimeNano == fi.ModTime().UnixNano() {
		return cached.lines
	}

	f, err := os.Open(resolvedPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(io.LimitReader(f, maxUsersFileBytes))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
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

func verifyPasswordHash(hash, password string) bool {
	hash = strings.TrimSpace(hash)
	// Traefik YAML sometimes escapes $ as $$ in docker-compose labels
	hash = strings.ReplaceAll(hash, "$$", "$")
	switch {
	case strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"), strings.HasPrefix(hash, "$2y$"):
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

	// Honor trustForwardHeader: when false, overwrite X-Forwarded-* with authoritative peer/listener values.
	if !mw.TrustForwardHeader {
		if v := r.Header.Get("X-Dokploy-Client-IP"); v != "" {
			req.Header.Set("X-Forwarded-For", v)
		}
		if v := r.Header.Get("X-Dokploy-Scheme"); v != "" {
			req.Header.Set("X-Forwarded-Proto", v)
		}
		if v := r.Header.Get("X-Dokploy-Host"); v != "" {
			req.Header.Set("X-Forwarded-Host", v)
		}
	}

	client := s.httpClient
	if mw.TLS != nil && mw.TLS.InsecureSkipVerify {
		client = s.insecureHTTPClient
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
		for _, hdr := range mw.AuthResponseHeaders {
			lh := strings.ToLower(strings.TrimSpace(hdr))
			if lh == "" || copied[lh] || isFramingHeaderName(lh) {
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
				if !copied[lk] && !isProtectedHeaderName(lk) && respRegex.MatchString(k) && len(vals) > 0 {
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
			if c, ok := errMW.StatusRewrites[strconv.Itoa(resp.StatusCode)]; ok && c > 0 {
				rewriteCode = c
			} else {
				// Preserve unmapped denial statuses (e.g. 403 Forbidden when only 401 is rewritten to 302).
				shouldRedirect = false
			}
		}
		if shouldRedirect {
			origProto := req.Header.Get("X-Forwarded-Proto")
			if origProto == "" {
				origProto = "https"
			}
			origHost := req.Header.Get("X-Forwarded-Host")
			origURI := req.Header.Get("X-Forwarded-Uri")
			origURL := fmt.Sprintf("%s://%s%s", origProto, origHost, origURI)

			targetQuery := strings.ReplaceAll(errMW.Query, "{url}", url.QueryEscape(origURL))
			targetQuery = strings.ReplaceAll(targetQuery, "{status}", strconv.Itoa(resp.StatusCode))

			loc := fmt.Sprintf("%s://%s%s", targetURL.Scheme, targetURL.Host, targetQuery)
			w.Header().Set("Location", loc)
			w.WriteHeader(rewriteCode)
			return
		}
	}

	// Pass through auth service denial response
	for _, h := range []string{"Content-Type", "Location", "Set-Cookie", "WWW-Authenticate"} {
		for _, v := range resp.Header.Values(h) {
			w.Header().Add(h, v)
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
