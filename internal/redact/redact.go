// Package redact scrubs credentials, PII tokens, and unsafe terminal control sequences
// from Valkey and Redis URLs, CONFIG/ACL payloads, slowlog arguments, and key patterns.
package redact

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// RedactedPlaceholder is substituted for sensitive tokens.
const RedactedPlaceholder = "[REDACTED]"

var (
	reURLInText    = regexp.MustCompile(`(?i)\b(?:valkeys?|rediss?|https?|postgresql|postgres|mysql|mongodb\+srv|mongodb|amqps?|ftps?|sftp|ldaps?|wss?)://[^\s"'<>]+`)
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	rePEMBlock     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMTruncated = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$`)
	reAPIKey       = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,})\b`)
	reSigV4Sig     = regexp.MustCompile(`(?i)\b(X-Amz-Signature=)[0-9a-fA-F]+`)
	reSigV4Cred    = regexp.MustCompile(`(?i)\b(X-Amz-(?:Security-Token|Credential)=)[^&\s"'<>]+`)
	reAuthHdr      = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|ApiKey|AWS4-HMAC-SHA256)\s+)([^\s,"']+)`)
	reWebhook      = regexp.MustCompile(`(?i)(https?://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/)[^\s"'<>]+`)

	reUUID    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reISODate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)?$`)
	reYMD     = regexp.MustCompile(`^20\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$`)
	reULID    = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
)

var sensitiveQueryKeys = map[string]bool{
	"password":             true,
	"pass":                 true,
	"auth":                 true,
	"token":                true,
	"access_token":         true,
	"api_key":              true,
	"apikey":               true,
	"secret":               true,
	"x-amz-security-token": true,
	"x-amz-signature":      true,
	"x-amz-credential":     true,
}

// SanitizeTerminal strips ANSI escape sequences (CSI, OSC, DCS, APC, PM, SOS),
// C0/C1 control characters (preserving \n and \t), DEL, and Unicode BiDi overrides.
func SanitizeTerminal(s string) string {
	if s == "" {
		return ""
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\ufffd")
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i = skipANSISequence(s, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if isUnsafeRune(r, true) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeInline strips terminal escape sequences and collapses newlines and tabs to single spaces.
func SanitizeInline(s string) string {
	clean := SanitizeTerminal(s)
	if clean == "" {
		return ""
	}
	return strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(clean)
}

// EscapeJSONControls replaces DEL, C1 controls, and Unicode BiDi override runes with \uXXXX escapes in JSON output.
func EscapeJSONControls(data []byte) []byte {
	var out []byte
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == 0x7f || (r >= 0x80 && r <= 0x9f) || isBiDiRune(r) {
			if out == nil {
				out = make([]byte, 0, len(data)+16)
				out = append(out, data[:i]...)
			}
			out = append(out, fmt.Sprintf(`\u%04x`, r)...)
			i += size
			continue
		}
		if out != nil {
			out = append(out, data[i:i+size]...)
		}
		i += size
	}
	if out != nil {
		return out
	}
	return data
}

func skipANSISequence(s string, start int) int {
	n := len(s)
	if start+1 >= n {
		return n
	}
	next := s[start+1]
	switch next {
	case '[': // CSI
		j := start + 2
		for j < n && (s[j] < 0x40 || s[j] > 0x7e) {
			j++
		}
		if j < n {
			j++
		}
		return j
	case ']', 'P', 'X', '^', '_': // OSC, DCS, SOS, PM, APC
		j := start + 2
		for j < n {
			if s[j] == 0x07 {
				return j + 1
			}
			if s[j] == 0x1b && j+1 < n && s[j+1] == '\\' {
				return j + 2
			}
			j++
		}
		return n
	default:
		return min(n, start+2)
	}
}

func isUnsafeRune(r rune, allowNewlineTab bool) bool {
	if allowNewlineTab && (r == '\n' || r == '\t') {
		return false
	}
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	return isBiDiRune(r)
}

func isBiDiRune(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0x200e || r == 0x200f || r == 0x061c
}

// RedactURL scrubs userinfo passwords and sensitive query parameters from a URL string.
func RedactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" {
		return sanitizeFallbackURL(trimmed)
	}

	var userPart string
	if u.User != nil {
		uname := u.User.Username()
		if _, hasPass := u.User.Password(); hasPass {
			if uname != "" {
				userPart = uname + ":" + RedactedPlaceholder + "@"
			} else {
				userPart = ":" + RedactedPlaceholder + "@"
			}
		} else if uname != "" {
			userPart = RedactedPlaceholder + "@"
		}
	}

	var queryPart string
	if u.RawQuery != "" {
		vals, qErr := url.ParseQuery(u.RawQuery)
		if qErr != nil {
			queryPart = "?" + RedactedPlaceholder
		} else {
			keys := make([]string, 0, len(vals))
			for k := range vals {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			pairs := make([]string, 0, len(vals))
			for _, k := range keys {
				vs := vals[k]
				if sensitiveQueryKeys[strings.ToLower(k)] {
					pairs = append(pairs, url.QueryEscape(k)+"="+RedactedPlaceholder)
				} else {
					for _, v := range vs {
						pairs = append(pairs, url.QueryEscape(k)+"="+url.QueryEscape(v))
					}
				}
			}
			queryPart = "?" + strings.Join(pairs, "&")
		}
	}

	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteString("://")
	b.WriteString(userPart)
	b.WriteString(u.Host)
	b.WriteString(u.EscapedPath())
	b.WriteString(queryPart)
	if u.Fragment != "" {
		b.WriteByte('#')
		b.WriteString(RedactedPlaceholder)
	}
	return SanitizeInline(b.String())
}

func sanitizeFallbackURL(s string) string {
	out := s
	if idx := strings.Index(out, "://"); idx > 0 {
		prefix := out[:idx+3]
		rest := out[idx+3:]
		authEnd := strings.IndexAny(rest, "/?#")
		authority := rest
		suffix := ""
		if authEnd >= 0 {
			authority = rest[:authEnd]
			suffix = rest[authEnd:]
		}
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			authority = RedactedPlaceholder + authority[at:]
		}
		out = prefix + authority + suffix
	}
	out = scrubFallbackQuery(out)
	return SanitizeInline(out)
}

func scrubFallbackQuery(s string) string {
	qIdx := strings.IndexByte(s, '?')
	if qIdx < 0 {
		return s
	}
	base := s[:qIdx+1]
	rest := s[qIdx+1:]
	frag := ""
	if hIdx := strings.IndexByte(rest, '#'); hIdx >= 0 {
		if hIdx+1 < len(rest) {
			frag = "#" + RedactedPlaceholder
		}
		rest = rest[:hIdx]
	}
	parts := strings.Split(rest, "&")
	for i, part := range parts {
		k, _, hasEq := strings.Cut(part, "=")
		if !hasEq {
			continue
		}
		decodedKey := k
		if u, err := url.QueryUnescape(k); err == nil {
			decodedKey = u
		}
		if sensitiveQueryKeys[strings.ToLower(strings.TrimSpace(decodedKey))] {
			parts[i] = k + "=" + RedactedPlaceholder
		}
	}
	return base + strings.Join(parts, "&") + frag
}

// RedactString scrubs URLs with credentials, JWTs, PEM private keys, API tokens, SigV4 params, and webhook paths.
func RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := rePEMBlock.ReplaceAllString(s, RedactedPlaceholder)
	out = rePEMTruncated.ReplaceAllString(out, RedactedPlaceholder)
	out = reWebhook.ReplaceAllString(out, "${1}"+RedactedPlaceholder)
	out = reURLInText.ReplaceAllStringFunc(out, RedactURL)
	out = reSigV4Sig.ReplaceAllString(out, "${1}"+RedactedPlaceholder)
	out = reSigV4Cred.ReplaceAllString(out, "${1}"+RedactedPlaceholder)
	out = reAuthHdr.ReplaceAllString(out, "${1}"+RedactedPlaceholder)
	out = reJWT.ReplaceAllString(out, RedactedPlaceholder)
	out = reAPIKey.ReplaceAllString(out, RedactedPlaceholder)
	return SanitizeTerminal(out)
}

// IsSensitiveConfigKey reports whether a Valkey/Redis CONFIG parameter holds secret material.
func IsSensitiveConfigKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	switch lower {
	case "requirepass", "masterauth", "tls-key-file-pass", "tls-client-key-file-pass":
		return true
	}
	return strings.Contains(lower, "pass") || strings.Contains(lower, "secret") || strings.Contains(lower, "token")
}

// RedactConfigValue masks non-empty secret values returned by CONFIG GET.
func RedactConfigValue(key, val string) string {
	if val != "" && IsSensitiveConfigKey(key) {
		return RedactedPlaceholder
	}
	return SanitizeInline(val)
}

// RedactACLRule masks password tokens (>plaintext, <plaintext, #<sha256>, and !<sha256>) inside an ACL LIST rule line.
func RedactACLRule(rule string) string {
	fields := strings.Fields(SanitizeInline(rule))
	if len(fields) == 0 {
		return ""
	}
	for i, f := range fields {
		if masked, ok := redactACLToken(f); ok {
			fields[i] = masked
		}
	}
	return strings.Join(fields, " ")
}

func redactACLToken(tok string) (string, bool) {
	switch {
	case strings.HasPrefix(tok, ">") && len(tok) > 1:
		return ">" + RedactedPlaceholder, true
	case strings.HasPrefix(tok, "<") && len(tok) > 1:
		return "<" + RedactedPlaceholder, true
	case strings.HasPrefix(tok, "#") && len(tok) > 1:
		return "#" + RedactedPlaceholder, true
	case isACLHashedPassRemove(tok):
		return "!" + RedactedPlaceholder, true
	default:
		return tok, false
	}
}

func isACLHashedPassRemove(tok string) bool {
	if len(tok) != 65 || tok[0] != '!' {
		return false
	}
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		isDigit := c >= '0' && c <= '9'
		isHexLower := c >= 'a' && c <= 'f'
		isHexUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isHexLower && !isHexUpper {
			return false
		}
	}
	return true
}

// RedactCommandArgs masks passwords and tokens in RESP command argument vectors (e.g. SLOWLOG, history).
func RedactCommandArgs(args []string) []string {
	if len(args) == 0 {
		return []string{}
	}
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = RedactString(a)
	}
	cmd := strings.ToUpper(strings.TrimSpace(args[0]))
	switch cmd {
	case "AUTH":
		redactAuthArgs(out)
	case "HELLO":
		redactHelloArgs(args, out)
	case "CONFIG":
		redactConfigSetArgs(args, out)
	case "SENTINEL":
		redactSentinelSetArgs(args, out)
	case "ACL":
		redactACLSetUserArgs(args, out)
	case "MIGRATE":
		redactMigrateArgs(args, out)
	case "RESTORE", "RESTORE-ASKING":
		if len(out) >= 4 {
			out[3] = RedactedPlaceholder
		}
	}
	return out
}

func redactAuthArgs(out []string) {
	for i := 1; i < len(out); i++ {
		if i == 1 && len(out) >= 3 {
			continue // preserve ACL username in `AUTH <user> <pass>`
		}
		out[i] = RedactedPlaceholder
	}
}

func redactHelloArgs(args, out []string) {
	for i := 1; i < len(out); i++ {
		if strings.EqualFold(args[i], "AUTH") {
			if i+2 < len(out) {
				out[i+2] = RedactedPlaceholder
			} else if i+1 < len(out) {
				out[i+1] = RedactedPlaceholder
			}
		}
	}
}

func redactConfigSetArgs(args, out []string) {
	if len(out) < 4 || !strings.EqualFold(args[1], "SET") {
		return
	}
	for i := 2; i+1 < len(out); i += 2 {
		if IsSensitiveConfigKey(args[i]) {
			out[i+1] = RedactedPlaceholder
		}
	}
}

func redactSentinelSetArgs(args, out []string) {
	if len(out) < 5 || !strings.EqualFold(args[1], "SET") {
		return
	}
	for i := 3; i+1 < len(out); i += 2 {
		if IsSensitiveConfigKey(args[i]) {
			out[i+1] = RedactedPlaceholder
		}
	}
}

func redactACLSetUserArgs(args, out []string) {
	if len(out) < 3 || !strings.EqualFold(args[1], "SETUSER") {
		return
	}
	for i := 3; i < len(out); i++ {
		if masked, ok := redactACLToken(out[i]); ok {
			out[i] = masked
		}
	}
}

func redactMigrateArgs(args, out []string) {
	for i := 1; i < len(out); i++ {
		upper := strings.ToUpper(args[i])
		if upper == "AUTH" && i+1 < len(out) {
			out[i+1] = RedactedPlaceholder
		} else if upper == "AUTH2" && i+2 < len(out) {
			out[i+2] = RedactedPlaceholder
		}
	}
}

// CollapseKeyPattern normalizes dynamic identifier segments in a Valkey/Redis key
// (UUIDs, integers, dates, IPs, emails, JWTs, ULIDs, hex digests, and high-entropy tokens)
// into placeholders (`<uuid>`, `<int>`, `<token>`, etc.) for prefix schema inference and PII safety.
func CollapseKeyPattern(key string) (pattern string, collapsed bool) {
	clean := SanitizeInline(key)
	if clean == "" {
		return "", false
	}
	if strings.Contains(clean, "@") && looksLikeEmail(clean) {
		return "<email>", true
	}

	var b strings.Builder
	b.Grow(len(clean))
	segStart := 0
	for i := 0; i <= len(clean); i++ {
		isDelim := i == len(clean) || isKeyDelimiter(clean[i])
		if !isDelim {
			continue
		}
		seg := clean[segStart:i]
		if tok, ok := classifySegment(seg); ok {
			b.WriteString(tok)
			collapsed = true
		} else {
			b.WriteString(seg)
		}
		if i < len(clean) {
			b.WriteByte(clean[i])
		}
		segStart = i + 1
	}
	return b.String(), collapsed
}

// TopPrefix extracts the leading N delimiter-separated segments of a collapsed key pattern (e.g. `sess:v2:*`).
func TopPrefix(pattern string, depth int) string {
	if depth <= 0 || pattern == "" {
		return pattern
	}
	count := 0
	for i := 0; i < len(pattern); i++ {
		if isKeyDelimiter(pattern[i]) {
			count++
			if count == depth {
				if i+1 < len(pattern) {
					return pattern[:i+1] + "*"
				}
				return pattern
			}
		}
	}
	return pattern
}

func isKeyDelimiter(c byte) bool {
	return c == ':' || c == '/' || c == '|'
}

func classifySegment(seg string) (string, bool) {
	n := len(seg)
	if n == 0 {
		return "", false
	}
	// Strip cluster hash-tag braces `{...}` while preserving braces around the placeholder.
	if n > 2 && seg[0] == '{' && seg[n-1] == '}' {
		if inner, ok := classifySegment(seg[1 : n-1]); ok {
			return "{" + inner + "}", true
		}
		return "", false
	}
	if reJWT.MatchString(seg) || strings.HasPrefix(seg, "eyJhbG") {
		return "<jwt>", true
	}
	if reAPIKey.MatchString(seg) {
		return "<token>", true
	}
	if looksLikeEmail(seg) {
		return "<email>", true
	}
	if n == 36 && reUUID.MatchString(seg) {
		return "<uuid>", true
	}
	if reISODate.MatchString(seg) || reYMD.MatchString(seg) {
		return "<date>", true
	}
	if isAllDigits(seg) {
		return "<int>", true
	}
	if net.ParseIP(seg) != nil && strings.Count(seg, ".") == 3 {
		return "<ip>", true
	}
	if n == 26 && reULID.MatchString(seg) {
		return "<ulid>", true
	}
	if n >= 16 && isAllHex(seg) {
		if n == 32 {
			return "<uuid>", true
		}
		return "<hex>", true
	}
	if n >= 20 && isHighEntropyToken(seg) {
		return "<token>", true
	}
	return "", false
}

func looksLikeEmail(s string) bool {
	at := strings.IndexByte(s, '@')
	if at <= 0 || at >= len(s)-3 {
		return false
	}
	domain := s[at+1:]
	dot := strings.LastIndexByte(domain, '.')
	return dot > 0 && dot < len(domain)-1 && !strings.ContainsAny(s, " /:")
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAllHex(s string) bool {
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
		default:
			return false
		}
	}
	return hasDigit
}

func isHighEntropyToken(s string) bool {
	var hasUpper, hasLower, hasDigit bool
	var freq [256]int
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 128 {
			return false
		}
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '-' || c == '_' || c == '+' || c == '=':
		default:
			return false
		}
		freq[c]++
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if classes < 2 {
		return false
	}
	// Do not collapse snake_case or kebab-case readable identifiers like `user_profile_settings_cache`.
	if !hasDigit && (strings.Count(s, "_") >= 2 || strings.Count(s, "-") >= 2) {
		return false
	}
	var entropy float64
	inv := 1.0 / float64(len(s))
	for _, cnt := range freq {
		if cnt > 0 {
			p := float64(cnt) * inv
			entropy -= p * math.Log2(p)
		}
	}
	return entropy >= 3.6
}
