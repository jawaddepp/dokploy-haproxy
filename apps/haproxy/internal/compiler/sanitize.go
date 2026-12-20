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
	allowedNumericDirectives = map[string]bool{
		"maxconn":         true,
		"nbthread":        true,
		"maxcompcpuusage": true,
		"maxcomprate":     true,
		"maxpipes":        true,
		"retries":         true,
		"spread-checks":   true,
		"ulimit-n":        true,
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
	allowedOptionSubtypes = map[string]bool{
		"httplog":             true,
		"tcplog":              true,
		"dontlognull":         true,
		"dontlog-normal":      true,
		"forwardfor":          true,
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
	positiveTuneDirectives = map[string]bool{
		"tune.h2.fe.glitches-threshold":       true,
		"tune.h2.be.glitches-threshold":       true,
		"tune.h2.fe.max-rst-at-once":          true,
		"tune.h2.fe.max-frames-at-once":       true,
		"tune.h2.be.max-frames-at-once":       true,
		"tune.h2.fe.max-total-streams":        true,
		"tune.quic.fe.cc.max-frame-loss":      true,
		"tune.quic.fe.stream.max-concurrent":  true,
		"tune.quic.fe.sec.glitches-threshold": true,
		"tune.quic.fe.sec.retry-threshold":    true,
		"tune.quic.sec.stateless-reset-rate":  true,
	}
	allowedTuneDirectives = map[string]bool{
		"tune.bufsize":                      true,
		"tune.maxrewrite":                   true,
		"tune.maxaccept":                    true,
		"tune.maxpollevents":                true,
		"tune.idletimer":                    true,
		"tune.rcvbuf.client":                true,
		"tune.rcvbuf.server":                true,
		"tune.sndbuf.client":                true,
		"tune.sndbuf.server":                true,
		"tune.pipesize":                     true,
		"tune.http.maxhdr":                  true,
		"tune.http.cookielen":               true,
		"tune.http.logurilen":               true,
		"tune.h2.initial-window-size":       true,
		"tune.h2.fe.initial-window-size":    true,
		"tune.h2.be.initial-window-size":    true,
		"tune.h2.max-concurrent-streams":    true,
		"tune.h2.fe.max-concurrent-streams": true,
		"tune.h2.be.max-concurrent-streams": true,
		"tune.h2.header-table-size":         true,
		"tune.ssl.cachesize":                true,
		"tune.ssl.lifetime":                 true,
		"tune.ssl.maxrecord":                true,
		"tune.ssl.default-dh-param":         true,
		"tune.comp.maxlevel":                true,
		"tune.listener.default-shards":      true,
		"tune.listener.multi-queue":         true,

		"tune.memory.hot-size":      true,
		"tune.vars.global-max-size": true,
		"tune.vars.proc-max-size":   true,
		"tune.vars.reqres-max-size": true,
		"tune.vars.sess-max-size":   true,
		"tune.vars.txn-max-size":    true,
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

// EscapeLogFormatToken escapes an unquoted HAProxy log-format token so literal strings cannot inject %[...] or $ENV.
func EscapeLogFormatToken(s string) (string, error) {
	if HasControlChars(s) {
		return "", fmt.Errorf("value contains forbidden control characters")
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '#', '\\', '"', '\'', '$':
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
		last := d[len(d)-1]
		if last >= '0' && last <= '9' {
			return d + "s"
		}
		return d
	}
	return fallback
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

func ValidateSNIName(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	return validSNINameRe.MatchString(s)
}

// NormalizeHostASCII lowercases a hostname and converts internationalized domain names to ASCII Punycode.
func NormalizeHostASCII(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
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
	return len(host) > 0 && len(host) <= 253 && validHostnameRe.MatchString(host)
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

func SanitizeCustomDirective(line string) (string, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}
	if HasControlChars(line) {
		return "", fmt.Errorf("custom directive contains control characters")
	}
	if strings.ContainsAny(line, "\"'\\$%;`{}") {
		return "", fmt.Errorf("custom directive contains forbidden characters")
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", nil
	}
	for _, f := range fields {
		if !safeDirectiveArgRe.MatchString(f) {
			return "", fmt.Errorf("custom directive token %q contains disallowed characters", f)
		}
	}
	first := strings.ToLower(fields[0])
	// Accept names saved by the old UI, but only emit 3.5 keywords.
	switch first {
	case "tune.quic.max-frame-loss":
		first = "tune.quic.fe.cc.max-frame-loss"
	case "tune.quic.frontend.max-idle-timeout":
		first = "tune.quic.fe.max-idle-timeout"
	}
	switch {
	case positiveTuneDirectives[first] || first == "tune.stick-counters":
		if len(fields) != 2 || !validPositiveIntRe.MatchString(fields[1]) {
			return "", fmt.Errorf("directive %q requires a positive integer", first)
		}
		value, err := strconv.ParseUint(fields[1], 10, 31)
		if err != nil || value == 0 || (first == "tune.stick-counters" && (value < 2 || value > 100)) {
			return "", fmt.Errorf("directive %q is outside the supported range", first)
		}
		return first + " " + fields[1], nil
	case first == "tune.quic.fe.tx.udp-gso":
		if len(fields) != 2 || (fields[1] != "on" && fields[1] != "off") {
			return "", fmt.Errorf("directive %q requires on or off", first)
		}
		return first + " " + fields[1], nil
	case allowedNumericDirectives[first]:
		if len(fields) != 2 || !validPositiveIntRe.MatchString(fields[1]) {
			return "", fmt.Errorf("directive %q requires a single non-negative integer argument", first)
		}
		return first + " " + fields[1], nil
	case first == "hard-stop-after" || first == "tune.quic.fe.max-idle-timeout":
		if len(fields) != 2 || !validCustomTimer(fields[1]) {
			return "", fmt.Errorf("directive %q requires a valid duration", first)
		}
		return first + " " + fields[1], nil
	case first == "http-reuse":
		if len(fields) != 2 || !allowedHTTPReuseModes[strings.ToLower(fields[1])] {
			return "", fmt.Errorf("directive %q requires one of never|safe|aggressive|always", first)
		}
		return first + " " + strings.ToLower(fields[1]), nil
	case first == "retry-on":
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
	case first == "balance":
		if len(fields) != 2 || !validBalanceSet[strings.ToLower(fields[1])] {
			return "", fmt.Errorf("directive %q has unsupported balance algorithm", first)
		}
		return first + " " + strings.ToLower(fields[1]), nil
	case first == "timeout":
		if len(fields) != 3 || !allowedTimeoutSubtypes[strings.ToLower(fields[1])] || !validCustomTimer(fields[2]) {
			return "", fmt.Errorf("directive %q is not a valid safe timeout", line)
		}
		return first + " " + strings.ToLower(fields[1]) + " " + fields[2], nil
	case first == "option":
		if len(fields) != 2 || !allowedOptionSubtypes[strings.ToLower(fields[1])] {
			return "", fmt.Errorf("directive %q is not an allowed safe option", line)
		}
		return first + " " + strings.ToLower(fields[1]), nil
	case first == "no":
		if len(fields) != 3 || strings.ToLower(fields[1]) != "option" || !allowedOptionSubtypes[strings.ToLower(fields[2])] {
			return "", fmt.Errorf("directive %q is not an allowed safe option toggle", line)
		}
		return "no option " + strings.ToLower(fields[2]), nil
	case first == "compression":
		if len(fields) < 2 {
			return "", fmt.Errorf("directive %q is incomplete", line)
		}
		sub := strings.ToLower(fields[1])
		switch sub {
		case "offload":
			if len(fields) != 2 {
				return "", fmt.Errorf("directive %q takes no arguments", line)
			}
			return "compression offload", nil
		case "algo":
			if len(fields) != 3 || strings.ToLower(fields[2]) != "gzip" {
				return "", fmt.Errorf("directive %q only permits gzip", line)
			}
			return "compression algo gzip", nil
		case "minsize-res":
			if len(fields) != 3 || !validPositiveIntRe.MatchString(fields[2]) {
				return "", fmt.Errorf("directive %q requires an integer byte threshold", line)
			}
			return "compression minsize-res " + fields[2], nil
		case "type":
			if len(fields) < 3 {
				return "", fmt.Errorf("directive %q requires at least one MIME type", line)
			}
			return strings.Join(fields, " "), nil
		default:
			return "", fmt.Errorf("directive %q is not permitted in custom tuning", line)
		}
	case allowedTuneDirectives[first]:
		if len(fields) != 2 {
			return "", fmt.Errorf("directive %q requires exactly one argument", first)
		}
		return first + " " + fields[1], nil
	default:
		return "", fmt.Errorf("directive %q is not permitted in custom tuning", first)
	}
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

// ConvertAndEscapeRegexReplacement translates Go $1/${1} groups to HAProxy \1 while escaping %, $, literal \, and token chars.
func ConvertAndEscapeRegexReplacement(goRepl string) (string, error) {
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
					sb.WriteString(`\$`)
					i++
					continue
				}
				if goRepl[i+1] >= '0' && goRepl[i+1] <= '9' {
					sb.WriteByte('\\')
					sb.WriteByte(goRepl[i+1])
					i++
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
							sb.WriteByte('\\')
							sb.WriteString(inner)
							i += end + 2
							continue
						}
					}
				}
			}
			sb.WriteString(`\$`)
			continue
		}
		switch c {
		case '%':
			sb.WriteString("%%")
		case ' ', '\t', '#', '\\', '"', '\'':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String(), nil
}
