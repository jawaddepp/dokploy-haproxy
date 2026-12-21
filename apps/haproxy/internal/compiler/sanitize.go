package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

var (
	validDurationRe    = regexp.MustCompile(`^[0-9]+(us|ms|s|m|h|d)?$`)
	validHeaderRe      = regexp.MustCompile(`^[A-Za-z0-9\-_]+$`)
	validCookieRe      = regexp.MustCompile(`^[A-Za-z0-9\-_]+$`)
	validCIDRHostRe    = regexp.MustCompile(`^[0-9a-fA-F.:/]+$`)
	validHostnameRe    = regexp.MustCompile(`^[A-Za-z0-9._:\-\[\]]+$`)
	validSNINameRe     = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	validPortRe        = regexp.MustCompile(`^[0-9]{1,5}$`)
	validPositiveIntRe = regexp.MustCompile(`^[0-9]+$`)
	validHTTPMethods   = map[string]bool{
		"GET":     true,
		"HEAD":    true,
		"POST":    true,
		"PUT":     true,
		"DELETE":  true,
		"OPTIONS": true,
		"PATCH":   true,
	}
	validBalanceSet = map[string]bool{
		"roundrobin": true,
		"leastconn":  true,
		"source":     true,
		"uri":        true,
		"first":      true,
		"random":     true,
		"static-rr":  true,
	}
	allowedGlobalNumericDirectives = map[string][2]uint64{
		"maxcompcpuusage": {0, 100},
		"maxcomprate":     {0, 1<<31 - 1},
		"maxpipes":        {0, 1<<31 - 1},
		"spread-checks":   {0, 50},
		"ulimit-n":        {1024, 1<<31 - 1},
	}
	allowedDefaultsNumericDirectives = map[string][2]uint64{
		"retries": {0, 20},
	}
	allowedHTTPReuseModes = map[string]bool{
		"never":      true,
		"safe":       true,
		"aggressive": true,
		"always":     true,
	}
	allowedRetryOnTokens = map[string]bool{
		"none":                 true,
		"conn-failure":         true,
		"empty-response":       true,
		"junk-response":        true,
		"response-timeout":     true,
		"0rtt-rejected":        true,
		"all-retryable-errors": true,
		"401":                  true,
		"403":                  true,
		"404":                  true,
		"408":                  true,
		"425":                  true,
		"429":                  true,
		"500":                  true,
		"501":                  true,
		"502":                  true,
		"503":                  true,
		"504":                  true,
	}
	allowedTimeoutSubtypes = map[string]bool{
		"connect":         true,
		"client":          true,
		"server":          true,
		"tunnel":          true,
		"http-request":    true,
		"http-keep-alive": true,
		"queue":           true,
		"check":           true,
		"client-fin":      true,
		"server-fin":      true,
		"tarpit":          true,
	}
	// Only options that are safe in a shared defaults section inherited by both HTTP and TCP sections.
	// HTTP-only options (httplog, forwardfor) or tcplog emit HAProxy warnings on mismatched sections.
	allowedOptionSubtypes = map[string]bool{
		"dontlognull":         true,
		"dontlog-normal":      true,
		"http-keep-alive":     true,
		"http-server-close":   true,
		"httpclose":           true,
		"redispatch":          true,
		"abortonclose":        true,
		"splice-auto":         true,
		"splice-request":      true,
		"splice-response":     true,
		"tcp-smart-accept":    true,
		"tcp-smart-connect":   true,
		"tcpka":               true,
		"clitcpka":            true,
		"srvtcpka":            true,
		"contstats":           true,
		"log-health-checks":   true,
		"prefer-last-server":  true,
		"allbackups":          true,
		"http-buffer-request": true,
		"socket-stats":        true,
	}
	boundedTuneIntDirectives = map[string][2]uint64{
		"tune.bufsize":                        {4096, 1048576},
		"tune.maxrewrite":                     {512, 65536},
		"tune.maxaccept":                      {1, 1<<31 - 1},
		"tune.maxpollevents":                  {1, 1<<31 - 1},
		"tune.rcvbuf.client":                  {1024, 1<<31 - 1},
		"tune.rcvbuf.server":                  {1024, 1<<31 - 1},
		"tune.sndbuf.client":                  {1024, 1<<31 - 1},
		"tune.sndbuf.server":                  {1024, 1<<31 - 1},
		"tune.pipesize":                       {4096, 1<<31 - 1},
		"tune.http.maxhdr":                    {16, 32767},
		"tune.http.cookielen":                 {16, 65536},
		"tune.http.logurilen":                 {64, 65536},
		"tune.h2.initial-window-size":         {16384, 1<<31 - 1},
		"tune.h2.fe.initial-window-size":      {16384, 1<<31 - 1},
		"tune.h2.be.initial-window-size":      {16384, 1<<31 - 1},
		"tune.h2.max-concurrent-streams":      {1, 1<<31 - 1},
		"tune.h2.fe.max-concurrent-streams":   {1, 1<<31 - 1},
		"tune.h2.be.max-concurrent-streams":   {1, 1<<31 - 1},
		"tune.h2.header-table-size":           {4096, 65536},
		"tune.h2.fe.glitches-threshold":       {1, 1<<31 - 1},
		"tune.h2.be.glitches-threshold":       {1, 1<<31 - 1},
		"tune.h2.fe.max-rst-at-once":          {1, 1<<31 - 1},
		"tune.h2.fe.max-frames-at-once":       {1, 1<<31 - 1},
		"tune.h2.be.max-frames-at-once":       {1, 1<<31 - 1},
		"tune.h2.fe.max-total-streams":        {1, 1<<31 - 1},
		"tune.quic.fe.cc.max-frame-loss":      {1, 1<<31 - 1},
		"tune.quic.fe.stream.max-concurrent":  {1, 1<<31 - 1},
		"tune.quic.fe.sec.glitches-threshold": {1, 1<<31 - 1},
		"tune.quic.fe.sec.retry-threshold":    {1, 1<<31 - 1},
		"tune.quic.sec.stateless-reset-rate":  {1, 1<<31 - 1},
		"tune.ssl.cachesize":                  {0, 1<<31 - 1},
		"tune.ssl.lifetime":                   {1, 86400 * 30},
		"tune.ssl.maxrecord":                  {512, 16384},
		"tune.ssl.default-dh-param":           {1024, 4096},
		"tune.comp.maxlevel":                  {1, 9},
		"tune.memory.hot-size":                {0, 1<<31 - 1},
		"tune.vars.global-max-size":           {1024, 1<<31 - 1},
		"tune.vars.proc-max-size":             {1024, 1<<31 - 1},
		"tune.vars.reqres-max-size":           {1024, 1<<31 - 1},
		"tune.vars.sess-max-size":             {1024, 1<<31 - 1},
		"tune.vars.txn-max-size":              {1024, 1<<31 - 1},
		"tune.stick-counters":                 {2, 100},
	}
	allowedListenerShards = map[string]bool{
		"by-process": true,
		"by-thread":  true,
		"by-group":   true,
	}
	allowedListenerMultiQueue = map[string]bool{
		"fair": true,
		"on":   true,
		"off":  true,
	}
	safeDirectiveArgRe = regexp.MustCompile(`^[A-Za-z0-9._:/+\-]+$`)
)

// SafeID creates a deterministic, injection-proof HAProxy identifier.
func SafeID(prefix, name string) string {
	var clean strings.Builder
	for i := 0; i < len(name) && clean.Len() < 32; i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			clean.WriteByte(c)
		} else {
			clean.WriteByte('_')
		}
	}
	sum := sha256.Sum256([]byte(name))
	hash := hex.EncodeToString(sum[:4])
	base := clean.String()
	if base == "" {
		base = "item"
	}
	return fmt.Sprintf("%s_%s_%s", prefix, base, hash)
}

func HasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// EscapeToken escapes a single HAProxy configuration word (non-quoted) and rejects control characters.
func EscapeToken(s string) (string, error) {
	if HasControlChars(s) {
		return "", fmt.Errorf("value contains forbidden control characters")
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '#', '\\', '"', '\'':
			sb.WriteByte('\\')
			sb.WriteByte(s[i])
		default:
			sb.WriteByte(s[i])
		}
	}
	return sb.String(), nil
}

// EscapeLogFormatValue escapes a literal string inside a HAProxy log-format / fmt-string context (double-quoted).
func EscapeLogFormatValue(s string) (string, error) {
	if HasControlChars(s) {
		return "", fmt.Errorf("value contains forbidden control characters")
	}
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"', '$':
			sb.WriteByte('\\')
			sb.WriteByte(s[i])
		case '%':
			sb.WriteString("%%")
		default:
			sb.WriteByte(s[i])
		}
	}
	sb.WriteByte('"')
	return sb.String(), nil
}

// EscapeLogFormatToken escapes an unquoted HAProxy log-format token so literal strings cannot inject %[...].
// Note: HAProxy only expands $ENV inside double-quoted strings; in unquoted words `\$` would stay literal.
func EscapeLogFormatToken(s string) (string, error) {
	if HasControlChars(s) {
		return "", fmt.Errorf("value contains forbidden control characters")
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '#', '\\', '"', '\'':
			sb.WriteByte('\\')
			sb.WriteByte(s[i])
		case '%':
			sb.WriteString("%%")
		default:
			sb.WriteByte(s[i])
		}
	}
	return sb.String(), nil
}

// EscapeQuoted escapes a double-quoted HAProxy literal string (non-log-format).
func EscapeQuoted(s string) (string, error) {
	if HasControlChars(s) {
		return "", fmt.Errorf("value contains forbidden control characters")
	}
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"', '$':
			sb.WriteByte('\\')
			sb.WriteByte(s[i])
		default:
			sb.WriteByte(s[i])
		}
	}
	sb.WriteByte('"')
	return sb.String(), nil
}

// SanitizeFetchArg validates an argument embedded inside a HAProxy sample fetch/converter such as str(...) or urlp(...).
func SanitizeFetchArg(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("fetch argument is empty")
	}
	if HasControlChars(s) {
		return "", fmt.Errorf("fetch argument contains control characters")
	}
	if strings.ContainsAny(s, "(),[] \t\"'\\$%#;") {
		return "", fmt.Errorf("fetch argument contains forbidden syntax characters")
	}
	return s, nil
}

// EscapeRegsubArg wraps a regex/replacement argument in single quotes for HAProxy's regsub('regex','repl') converter.
func EscapeRegsubArg(s string) (string, error) {
	if HasControlChars(s) {
		return "", fmt.Errorf("regex contains forbidden control characters")
	}
	if strings.Contains(s, "'") {
		return "", fmt.Errorf("regex/replacement contains single quote")
	}
	return "'" + s + "'", nil
}

func SanitizeDuration(d, fallback string) string {
	d = strings.TrimSpace(d)
	if d == "" {
		return fallback
	}
	if validDurationRe.MatchString(d) {
		// Bare numbers in Traefik represent seconds, whereas HAProxy treats unitless numbers as milliseconds.
		normalized := d
		last := d[len(d)-1]
		if last >= '0' && last <= '9' {
			normalized = d + "s"
		}
		if validCustomTimer(normalized) {
			return normalized
		}
	}
	return fallback
}

// SanitizePositiveDuration enforces a strictly positive (>= 1ms) HAProxy interval,
// required for directives such as `check inter` and `http_req_rate(...)` where 0s is invalid or degenerate.
func SanitizePositiveDuration(d, fallback string) string {
	normalized := SanitizeDuration(d, "")
	if normalized == "" {
		return fallback
	}
	match := validDurationRe.FindStringSubmatch(normalized)
	if match == nil {
		return fallback
	}
	unit := match[1]
	value, err := strconv.ParseUint(strings.TrimSuffix(normalized, unit), 10, 64)
	if err != nil || value == 0 {
		return fallback
	}
	if unit == "us" && value < 1000 {
		return fallback
	}
	return normalized
}

func ParseDurationSeconds(d string) int {
	d = strings.TrimSpace(d)
	if !validDurationRe.MatchString(d) {
		return 0
	}
	switch {
	case strings.HasSuffix(d, "us"):
		n, err := strconv.Atoi(strings.TrimSuffix(d, "us"))
		if err != nil || n <= 0 {
			return 0
		}
		return 1
	case strings.HasSuffix(d, "ms"):
		n, err := strconv.Atoi(strings.TrimSuffix(d, "ms"))
		if err != nil || n <= 0 {
			return 0
		}
		if n < 1000 {
			return 1
		}
		return (n + 999) / 1000
	case strings.HasSuffix(d, "s"):
		n, _ := strconv.Atoi(strings.TrimSuffix(d, "s"))
		return n
	case strings.HasSuffix(d, "m"):
		n, _ := strconv.Atoi(strings.TrimSuffix(d, "m"))
		return n * 60
	case strings.HasSuffix(d, "h"):
		n, _ := strconv.Atoi(strings.TrimSuffix(d, "h"))
		return n * 3600
	case strings.HasSuffix(d, "d"):
		n, _ := strconv.Atoi(strings.TrimSuffix(d, "d"))
		return n * 86400
	default:
		n, _ := strconv.Atoi(d)
		return n
	}
}

// ParseDurationMillis returns the duration in milliseconds with exact sub-second resolution.
func ParseDurationMillis(d string) int {
	d = strings.TrimSpace(d)
	if !validDurationRe.MatchString(d) {
		return 0
	}
	switch {
	case strings.HasSuffix(d, "us"):
		n, err := strconv.Atoi(strings.TrimSuffix(d, "us"))
		if err != nil || n <= 0 {
			return 0
		}
		if n < 1000 {
			return 1
		}
		return (n + 999) / 1000
	case strings.HasSuffix(d, "ms"):
		n, err := strconv.Atoi(strings.TrimSuffix(d, "ms"))
		if err != nil || n <= 0 {
			return 0
		}
		return n
	case strings.HasSuffix(d, "s"):
		n, _ := strconv.Atoi(strings.TrimSuffix(d, "s"))
		return n * 1000
	case strings.HasSuffix(d, "m"):
		n, _ := strconv.Atoi(strings.TrimSuffix(d, "m"))
		return n * 60 * 1000
	case strings.HasSuffix(d, "h"):
		n, _ := strconv.Atoi(strings.TrimSuffix(d, "h"))
		return n * 3600 * 1000
	case strings.HasSuffix(d, "d"):
		n, _ := strconv.Atoi(strings.TrimSuffix(d, "d"))
		return n * 86400 * 1000
	default:
		n, _ := strconv.Atoi(d)
		return n * 1000
	}
}

func ValidateSNIName(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	return validSNINameRe.MatchString(s)
}

// NormalizeHostASCII lowercases a hostname, strips trailing FQDN dots, and converts IDNs to ASCII Punycode.
func NormalizeHostASCII(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimRight(h, ".")
	if h == "" || IsIPLiteral(h) {
		return h
	}
	asciiOnly := true
	for i := 0; i < len(h); i++ {
		if h[i] >= 0x80 {
			asciiOnly = false
			break
		}
	}
	if asciiOnly {
		return h
	}
	prefix := ""
	target := h
	if strings.HasPrefix(target, "*.") {
		prefix = "*."
		target = target[2:]
	}
	converted, err := idna.Lookup.ToASCII(target)
	if err != nil || converted == "" {
		return h
	}
	return prefix + strings.ToLower(converted)
}

func SanitizeBalance(b, fallback string) string {
	b = strings.ToLower(strings.TrimSpace(b))
	if validBalanceSet[b] {
		return b
	}
	return fallback
}

func SanitizeTLSMinVersion(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "TLSV1.3", "TLS13", "1.3":
		return "TLSv1.3"
	default:
		return "TLSv1.2"
	}
}

func ValidateHeaderName(name string) bool {
	return len(name) > 0 && len(name) <= 128 && validHeaderRe.MatchString(name)
}

func ValidateCookieName(name string) bool {
	return len(name) > 0 && len(name) <= 64 && validCookieRe.MatchString(name)
}

func ValidateIPOrCIDR(s string) bool {
	s = strings.TrimSpace(s)
	if !validCIDRHostRe.MatchString(s) {
		return false
	}
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err == nil
	}
	return net.ParseIP(s) != nil
}

func ValidateHostname(host string) bool {
	host = strings.TrimSpace(host)
	if len(host) == 0 || len(host) > 253 || !validHostnameRe.MatchString(host) {
		return false
	}
	if strings.ContainsAny(host, "[]") {
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return false
		}
		return net.ParseIP(host[1:len(host)-1]) != nil
	}
	if strings.Contains(host, ":") {
		return net.ParseIP(host) != nil
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || strings.Contains(trimmed, "..") {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

// FormatSSLHost validates and formats a Headers.SSLHost authority value (host, host:port, [ipv6], [ipv6]:port, or bare IPv6).
func FormatSSLHost(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || HasControlChars(s) || strings.ContainsAny(s, " \t/?#") {
		return "", false
	}
	if ip := net.ParseIP(s); ip != nil && strings.Contains(s, ":") {
		return "[" + s + "]", true
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		if !ValidatePortString(p) || !ValidateHostname(h) {
			return "", false
		}
		if ip := net.ParseIP(h); ip != nil && strings.Contains(h, ":") {
			return "[" + h + "]:" + p, true
		}
		return h + ":" + p, true
	}
	if !ValidateHostname(s) {
		return "", false
	}
	return s, true
}

func ValidatePortString(p string) bool {
	p = strings.TrimSpace(p)
	if !validPortRe.MatchString(p) {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		n = n*10 + int(p[i]-'0')
	}
	return n >= 1 && n <= 65535
}

func ValidateHTTPMethod(m string) bool {
	return validHTTPMethods[strings.ToUpper(strings.TrimSpace(m))]
}

// Native HAProxy timers are bounded by a signed 32-bit millisecond count.
// Bare *custom* values are milliseconds (unlike Traefik's seconds).
func validCustomTimer(raw string) bool {
	match := validDurationRe.FindStringSubmatch(raw)
	if match == nil {
		return false
	}
	unit := match[1]
	value, err := strconv.ParseUint(strings.TrimSuffix(raw, unit), 10, 64)
	if err != nil {
		return false
	}
	const maxMS = 1<<31 - 1
	switch unit {
	case "us":
		return value <= maxMS*1000
	case "s":
		return value <= maxMS/1000
	case "m":
		return value <= maxMS/60000
	case "h":
		return value <= maxMS/3600000
	case "d":
		return value <= maxMS/86400000
	default:
		return value <= maxMS
	}
}

func parseDirectiveFields(line string) ([]string, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, nil
	}
	if HasControlChars(line) {
		return nil, fmt.Errorf("custom directive contains control characters")
	}
	if strings.ContainsAny(line, "\"'\\$%;`{}") {
		return nil, fmt.Errorf("custom directive contains forbidden characters")
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil, nil
	}
	for _, f := range fields {
		if !safeDirectiveArgRe.MatchString(f) {
			return nil, fmt.Errorf("custom directive token %q contains disallowed characters", f)
		}
	}
	return fields, nil
}

// SanitizeCustomGlobalDirective validates directives allowed strictly inside HAProxy's `global` section.
func SanitizeCustomGlobalDirective(line string) (string, error) {
	fields, err := parseDirectiveFields(line)
	if err != nil || len(fields) == 0 {
		return "", err
	}
	if len(fields) > 48 {
		return "", fmt.Errorf("directive %q exceeds maximum 48 tokens", fields[0])
	}
	first := strings.ToLower(fields[0])
	// Accept legacy names saved by earlier releases, but only emit HAProxy 3.5 keywords.
	switch first {
	case "tune.quic.max-frame-loss":
		first = "tune.quic.fe.cc.max-frame-loss"
	case "tune.quic.frontend.max-idle-timeout":
		first = "tune.quic.fe.max-idle-timeout"
	}
	if bounds, ok := allowedGlobalNumericDirectives[first]; ok {
		if len(fields) != 2 || !validPositiveIntRe.MatchString(fields[1]) {
			return "", fmt.Errorf("directive %q requires an integer argument", first)
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || v < bounds[0] || v > bounds[1] {
			return "", fmt.Errorf("directive %q value must be between %d and %d", first, bounds[0], bounds[1])
		}
		return first + " " + fields[1], nil
	}
	if bounds, ok := boundedTuneIntDirectives[first]; ok {
		if len(fields) != 2 || !validPositiveIntRe.MatchString(fields[1]) {
			return "", fmt.Errorf("directive %q requires an integer argument", first)
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || v < bounds[0] || v > bounds[1] {
			return "", fmt.Errorf("directive %q value must be between %d and %d", first, bounds[0], bounds[1])
		}
		return first + " " + fields[1], nil
	}
	switch first {
	case "hard-stop-after", "tune.idletimer", "tune.quic.fe.max-idle-timeout":
		if len(fields) != 2 || !validCustomTimer(fields[1]) {
			return "", fmt.Errorf("directive %q requires a valid duration", first)
		}
		return first + " " + fields[1], nil
	case "tune.quic.fe.tx.udp-gso":
		if len(fields) != 2 {
			return "", fmt.Errorf("directive %q requires on or off", first)
		}
		arg := strings.ToLower(fields[1])
		if arg != "on" && arg != "off" {
			return "", fmt.Errorf("directive %q requires on or off", first)
		}
		return first + " " + arg, nil
	case "tune.listener.default-shards":
		if len(fields) != 2 {
			return "", fmt.Errorf("directive %q requires exactly one argument", first)
		}
		arg := strings.ToLower(fields[1])
		if allowedListenerShards[arg] {
			return first + " " + arg, nil
		}
		if validPositiveIntRe.MatchString(arg) {
			if v, pErr := strconv.ParseUint(arg, 10, 32); pErr == nil && v >= 1 && v <= 64 {
				return first + " " + arg, nil
			}
		}
		return "", fmt.Errorf("directive %q requires by-process|by-thread|by-group or 1..64", first)
	case "tune.listener.multi-queue":
		if len(fields) != 2 {
			return "", fmt.Errorf("directive %q requires exactly one argument", first)
		}
		arg := strings.ToLower(fields[1])
		if !allowedListenerMultiQueue[arg] {
			return "", fmt.Errorf("directive %q requires fair|on|off", first)
		}
		return first + " " + arg, nil
	default:
		return "", fmt.Errorf("directive %q is not permitted in global custom tuning", first)
	}
}

// SanitizeCustomDefaultsDirective validates directives allowed strictly inside HAProxy's shared `defaults` section.
func SanitizeCustomDefaultsDirective(line string) (string, error) {
	fields, err := parseDirectiveFields(line)
	if err != nil || len(fields) == 0 {
		return "", err
	}
	if len(fields) > 48 {
		return "", fmt.Errorf("directive %q exceeds maximum 48 tokens", fields[0])
	}
	first := strings.ToLower(fields[0])
	if bounds, ok := allowedDefaultsNumericDirectives[first]; ok {
		if len(fields) != 2 || !validPositiveIntRe.MatchString(fields[1]) {
			return "", fmt.Errorf("directive %q requires an integer argument", first)
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || v < bounds[0] || v > bounds[1] {
			return "", fmt.Errorf("directive %q value must be between %d and %d", first, bounds[0], bounds[1])
		}
		return first + " " + fields[1], nil
	}
	switch first {
	case "http-reuse":
		if len(fields) != 2 || !allowedHTTPReuseModes[strings.ToLower(fields[1])] {
			return "", fmt.Errorf("directive %q requires one of never|safe|aggressive|always", first)
		}
		return first + " " + strings.ToLower(fields[1]), nil
	case "retry-on":
		if len(fields) < 2 {
			return "", fmt.Errorf("directive %q requires at least one retry condition", first)
		}
		out := make([]string, 0, len(fields))
		out = append(out, "retry-on")
		for _, tok := range fields[1:] {
			low := strings.ToLower(tok)
			if !allowedRetryOnTokens[low] {
				return "", fmt.Errorf("directive %q has unsupported retry condition %q", first, tok)
			}
			out = append(out, low)
		}
		return strings.Join(out, " "), nil
	case "balance":
		if len(fields) != 2 || !validBalanceSet[strings.ToLower(fields[1])] {
			return "", fmt.Errorf("directive %q has unsupported balance algorithm", first)
		}
		return first + " " + strings.ToLower(fields[1]), nil
	case "timeout":
		if len(fields) != 3 || !allowedTimeoutSubtypes[strings.ToLower(fields[1])] || !validCustomTimer(fields[2]) {
			return "", fmt.Errorf("directive %q is not a valid safe timeout", line)
		}
		return first + " " + strings.ToLower(fields[1]) + " " + fields[2], nil
	case "option":
		if len(fields) != 2 || !allowedOptionSubtypes[strings.ToLower(fields[1])] {
			return "", fmt.Errorf("directive %q is not an allowed safe option", line)
		}
		return first + " " + strings.ToLower(fields[1]), nil
	case "no":
		if len(fields) != 3 || strings.ToLower(fields[1]) != "option" || !allowedOptionSubtypes[strings.ToLower(fields[2])] {
			return "", fmt.Errorf("directive %q is not an allowed safe option toggle", line)
		}
		return "no option " + strings.ToLower(fields[2]), nil
	case "compression":
		if len(fields) < 2 {
			return "", fmt.Errorf("directive %q is incomplete", line)
		}
		sub := strings.ToLower(fields[1])
		switch sub {
		case "algo":
			if len(fields) != 3 || strings.ToLower(fields[2]) != "gzip" {
				return "", fmt.Errorf("directive %q only permits gzip", line)
			}
			return "compression algo gzip", nil
		case "minsize-res":
			if len(fields) != 3 || !validPositiveIntRe.MatchString(fields[2]) {
				return "", fmt.Errorf("directive %q requires an integer byte threshold", line)
			}
			val, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil || val > 10_485_760 {
				return "", fmt.Errorf("directive %q exceeds maximum 10485760 bytes", line)
			}
			return "compression minsize-res " + fields[2], nil
		case "type":
			if len(fields) < 3 {
				return "", fmt.Errorf("directive %q requires at least one MIME type", line)
			}
			return "compression type " + strings.Join(fields[2:], " "), nil
		default:
			return "", fmt.Errorf("directive %q is not permitted in defaults custom tuning", line)
		}
	default:
		return "", fmt.Errorf("directive %q is not permitted in defaults custom tuning", first)
	}
}

// SanitizeCustomDirective validates a custom directive accepted in either global or defaults.
func SanitizeCustomDirective(line string) (string, error) {
	if clean, err := SanitizeCustomGlobalDirective(line); err == nil {
		return clean, nil
	}
	return SanitizeCustomDefaultsDirective(line)
}

func IsIPLiteral(host string) bool {
	return net.ParseIP(strings.Trim(host, "[]")) != nil
}

// ConvertGoReplacementToHAProxy translates Traefik/Go regex group references ($1, ${1}) to HAProxy (\1).
func ConvertGoReplacementToHAProxy(repl string) string {
	var sb strings.Builder
	n := len(repl)
	for i := 0; i < n; i++ {
		if repl[i] == '$' && i+1 < n {
			if repl[i+1] == '$' {
				sb.WriteByte('$')
				i++
				continue
			}
			if repl[i+1] >= '0' && repl[i+1] <= '9' {
				sb.WriteByte('\\')
				sb.WriteByte(repl[i+1])
				i++
				continue
			}
			if repl[i+1] == '{' {
				end := strings.IndexByte(repl[i+2:], '}')
				if end > 0 {
					inner := repl[i+2 : i+2+end]
					allDigits := true
					for j := 0; j < len(inner); j++ {
						if inner[j] < '0' || inner[j] > '9' {
							allDigits = false
							break
						}
					}
					if allDigits {
						sb.WriteByte('\\')
						sb.WriteString(inner)
						i += end + 2
						continue
					}
				}
			}
		}
		sb.WriteByte(repl[i])
	}
	return sb.String()
}

// ConvertAndEscapeRegexReplacement translates Go $1/${1} groups to HAProxy \1 while escaping %, literal \, and token chars.
// Note: Unquoted HAProxy tokens preserve literal `$` verbatim (escaping as `\$` would emit a literal backslash).
// Literal backslashes are doubled twice (`\\\\`) so HAProxy's config parser emits `\\` and the regex expander emits `\`.
func ConvertAndEscapeRegexReplacement(goRepl string) (string, error) {
	return ConvertAndShiftRegexReplacement(goRepl, 0, `\0`)
}

// ConvertAndShiftRegexReplacement converts Go replacement syntax ($1, ${1}, $$) into unquoted HAProxy
// replace-path/replace-header syntax, shifting positive capture group indices by groupShift and mapping $0/${0} to zeroRepl.
func ConvertAndShiftRegexReplacement(goRepl string, groupShift int, zeroRepl string) (string, error) {
	return ConvertAndShiftRegexReplacementBounded(goRepl, groupShift, -1, zeroRepl)
}

// ConvertAndShiftRegexReplacementBounded behaves like ConvertAndShiftRegexReplacement, and when maxGroup >= 0
// expands out-of-range capture group references (grp > maxGroup) to empty string (matching Go Regexp.Expand)
// so they never collide with synthetic outer capture groups added for substring replacement.
func ConvertAndShiftRegexReplacementBounded(goRepl string, groupShift, maxGroup int, zeroRepl string) (string, error) {
	if HasControlChars(goRepl) {
		return "", fmt.Errorf("replacement contains forbidden control characters")
	}
	var sb strings.Builder
	n := len(goRepl)
	for i := 0; i < n; i++ {
		c := goRepl[i]
		if c == '$' {
			if i+1 < n {
				if goRepl[i+1] == '$' {
					sb.WriteByte('$')
					i++
					continue
				}
				if goRepl[i+1] >= '0' && goRepl[i+1] <= '9' {
					j := i + 1
					for j < n && goRepl[j] >= '0' && goRepl[j] <= '9' {
						j++
					}
					grp, err := strconv.Atoi(goRepl[i+1 : j])
					if err != nil {
						return "", fmt.Errorf("invalid capture group reference %q", goRepl[i:j])
					}
					if grp == 0 {
						sb.WriteString(zeroRepl)
					} else if maxGroup >= 0 && grp > maxGroup {
						// Out-of-range capture group expands to "" (matches Go/Traefik).
					} else {
						shifted := grp + groupShift
						if shifted > 9 {
							return "", fmt.Errorf("capture group $%d (shifted \\%d) exceeds HAProxy limit of 9", grp, shifted)
						}
						sb.WriteByte('\\')
						sb.WriteString(strconv.Itoa(shifted))
					}
					i = j - 1
					continue
				}
				if goRepl[i+1] == '{' {
					end := strings.IndexByte(goRepl[i+2:], '}')
					if end > 0 {
						inner := goRepl[i+2 : i+2+end]
						allDigits := true
						for j := 0; j < len(inner); j++ {
							if inner[j] < '0' || inner[j] > '9' {
								allDigits = false
								break
							}
						}
						if allDigits {
							grp, err := strconv.Atoi(inner)
							if err != nil {
								return "", fmt.Errorf("invalid capture group reference ${%s}", inner)
							}
							if grp == 0 {
								sb.WriteString(zeroRepl)
							} else if maxGroup >= 0 && grp > maxGroup {
								// Out-of-range capture group expands to "" (matches Go/Traefik).
							} else {
								shifted := grp + groupShift
								if shifted > 9 {
									return "", fmt.Errorf("capture group ${%s} (shifted \\%d) exceeds HAProxy limit of 9", inner, shifted)
								}
								sb.WriteByte('\\')
								sb.WriteString(strconv.Itoa(shifted))
							}
							i += end + 2
							continue
						}
					}
				}
			}
			sb.WriteByte('$')
			continue
		}
		switch c {
		case '%':
			sb.WriteString("%%")
		case '\\':
			sb.WriteString(`\\\\`)
		case ' ', '\t', '#', '"', '\'':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String(), nil
}
