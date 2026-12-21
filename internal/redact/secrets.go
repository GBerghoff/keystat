package redact

import (
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// RedactedPlaceholder is substituted for sensitive tokens.
const RedactedPlaceholder = "[REDACTED]"

var (
	reURLInText    = regexp.MustCompile(`(?i)\b(?:valkeys?(?:-sentinel)?|rediss?(?:-sentinel)?|https?|postgresql|postgres|mysql|mongodb\+srv|mongodb|amqps?|ftps?|sftp|ldaps?|wss?)://[^\s"'<>]+`)
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	rePEMBlock     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMTruncated = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$`)
	reAPIKey       = regexp.MustCompile(`\b(?:(?:sk_live_|sk_test_|rk_live_|rk_test_|pk_live_|whsec_|sec_live_|tok_live_)[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	reSigV4Sig     = regexp.MustCompile(`(?i)\b(X-Amz-Signature=)[0-9a-fA-F]+`)
	reSigV4Cred    = regexp.MustCompile(`(?i)\b(X-Amz-(?:Security-Token|Credential)=)[^&\s"'<>]+`)
	reAuthHdr      = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|ApiKey|AWS4-HMAC-SHA256)\s+)([^\s,"'}\];]+)`)
	reBearerTok    = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s,"'}\];]+)`)
	reBasicTok     = regexp.MustCompile(`\b(Basic\s+)([A-Za-z0-9._~+/=-]{6,})`)
	reJSONField    = regexp.MustCompile(`"([^"\\]{1,64})"(\s*:\s*)"((?:[^"\\]|\\.)*)"`)
	reKVField      = regexp.MustCompile(`(^|[\s,&;?({\[])([A-Za-z_][A-Za-z0-9_.-]{1,63})=([^\s,&"'` + "`" + `})\];]+)`)
	reWebhook      = regexp.MustCompile(`(?i)(https?://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/)[^\s"'<>]+`)
)

func stringSet(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

var (
	sensitiveQueryKeys = stringSet(
		"password", "pass", "auth", "token", "access_token", "api_key", "apikey", "secret",
		"x-amz-security-token", "x-amz-signature", "x-amz-credential",
	)
	sensitiveFieldNames = stringSet(
		"password", "passwd", "pass", "pwd", "passphrase", "secret", "client_secret", "api_secret",
		"app_secret", "webhook_secret", "signing_secret", "jwt_secret", "api_key", "apikey",
		"stripe_key", "private_key", "secret_key", "access_key", "token", "access_token",
		"refresh_token", "auth_token", "id_token", "session_token", "bearer_token",
		"jwt", "jwt_assertion", "authorization", "cookie", "set_cookie", "x_api_key",
	)
	sensitiveFieldTailWords = stringSet(
		"password", "passwd", "pass", "pwd", "passphrase", "secret", "apikey", "jwt", "cookie", "authorization",
	)
	sensitiveKeyPrefixes = stringSet(
		"api", "stripe", "private", "secret", "access", "signing", "encryption",
		"master", "auth", "client", "webhook", "session",
	)
	nonSensitiveTokenPrefixes = stringSet("page", "continuation", "cursor")
)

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
			userPart = uname + ":" + RedactedPlaceholder + "@"
		} else if uname != "" {
			userPart = RedactedPlaceholder + "@"
		}
	}

	var queryPart string
	if u.RawQuery != "" {
		queryPart = scrubParsedQuery(u.RawQuery)
	}

	out := u.Scheme + "://" + userPart + u.Host + u.EscapedPath() + queryPart
	if u.Fragment != "" {
		out += "#" + RedactedPlaceholder
	}
	return SanitizeInline(out)
}

func scrubParsedQuery(rawQuery string) string {
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "?" + RedactedPlaceholder
	}
	pairs := make([]string, 0, len(vals))
	for _, k := range slices.Sorted(maps.Keys(vals)) {
		if sensitiveQueryKeys[strings.ToLower(k)] {
			pairs = append(pairs, url.QueryEscape(k)+"="+RedactedPlaceholder)
			continue
		}
		for _, v := range vals[k] {
			pairs = append(pairs, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return "?" + strings.Join(pairs, "&")
}

func sanitizeFallbackURL(s string) string {
	if idx := strings.Index(s, "://"); idx > 0 {
		prefix, rest := s[:idx+3], s[idx+3:]
		authority, suffix := rest, ""
		if authEnd := strings.IndexAny(rest, "/?#"); authEnd >= 0 {
			authority, suffix = rest[:authEnd], rest[authEnd:]
		}
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			s = prefix + RedactedPlaceholder + authority[at:] + suffix
		}
	}
	return SanitizeInline(scrubFallbackQuery(s))
}

func scrubFallbackQuery(s string) string {
	base, rest, ok := strings.Cut(s, "?")
	if !ok {
		return s
	}
	frag := ""
	if before, after, hasHash := strings.Cut(rest, "#"); hasHash {
		rest = before
		if after != "" {
			frag = "#" + RedactedPlaceholder
		}
	}
	parts := strings.Split(rest, "&")
	for i, part := range parts {
		k, _, hasEq := strings.Cut(part, "=")
		if !hasEq {
			continue
		}
		if u, err := url.QueryUnescape(k); err == nil {
			k = u
		}
		if sensitiveQueryKeys[strings.ToLower(strings.TrimSpace(k))] {
			rawKey, _, _ := strings.Cut(part, "=")
			parts[i] = rawKey + "=" + RedactedPlaceholder
		}
	}
	return base + "?" + strings.Join(parts, "&") + frag
}

// RedactString scrubs URLs with credentials, JWTs, PEM private keys, API tokens, SigV4 params,
// webhook paths, Authorization/Bearer/Basic tokens, and sensitive JSON or key=value fields.
func RedactString(s string) string {
	if s == "" {
		return ""
	}
	if !mightContainSecret(s) {
		return SanitizeTerminal(s)
	}
	out := rePEMBlock.ReplaceAllString(s, RedactedPlaceholder)
	out = rePEMTruncated.ReplaceAllString(out, RedactedPlaceholder)
	out = reWebhook.ReplaceAllString(out, "${1}"+RedactedPlaceholder)
	out = reURLInText.ReplaceAllStringFunc(out, RedactURL)
	out = reSigV4Sig.ReplaceAllString(out, "${1}"+RedactedPlaceholder)
	out = reSigV4Cred.ReplaceAllString(out, "${1}"+RedactedPlaceholder)
	out = scrubJSONSensitiveFields(out)
	out = scrubKeyValueSensitiveFields(out)
	out = scrubPrefixedToken(reAuthHdr, out, nil)
	out = scrubPrefixedToken(reBearerTok, out, nil)
	out = scrubPrefixedToken(reBasicTok, out, looksLikeEncodedCred)
	out = reJWT.ReplaceAllString(out, RedactedPlaceholder)
	return SanitizeTerminal(reAPIKey.ReplaceAllString(out, RedactedPlaceholder))
}

// mightContainSecret performs a zero-allocation O(n) pre-screen that returns false only when
// none of the secret/URL/header/JSON/KV rules in RedactString can match s.
func mightContainSecret(s string) bool {
	if len(s) < 5 {
		return false
	}
	var hasQuote, hasColon bool
	for i := 0; i < len(s); i++ {
		if checkStructuralSecretTrigger(s, i, &hasQuote, &hasColon) {
			return true
		}
	}
	return containsAPIKey(s) || containsJWT(s)
}

func checkStructuralSecretTrigger(s string, i int, hasQuote, hasColon *bool) bool {
	switch s[i] {
	case '=':
		return true
	case '"':
		*hasQuote = true
		return *hasColon
	case ':':
		*hasColon = true
		return *hasQuote || hasPrefixAt(s, i, "://") || hasAuthHeaderBefore(s, i)
	case ' ', '\t', '\n', '\r', '\f', '\v':
		return (i >= 6 && strings.EqualFold(s[i-6:i], "Bearer")) ||
			(i >= 5 && s[i-5:i] == "Basic") ||
			(i >= 6 && strings.EqualFold(s[i-6:i], "ApiKey"))
	case '-':
		return i+9 < len(s) && hasPrefixAt(s, i, "-----")
	}
	return false
}

func hasAuthHeaderBefore(s string, colonIdx int) bool {
	j := colonIdx
	for j > 0 && isASCIIWhitespace(s[j-1]) {
		j--
	}
	return j >= 13 && strings.EqualFold(s[j-13:j], "Authorization")
}

func isASCIIWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

// IsSensitiveFieldName reports whether a hash, stream, JSON, or key=value field name
// likely holds secret credential material while avoiding false positives on token/key counters.
func IsSensitiveFieldName(name string) bool {
	norm := normalizeFieldName(name)
	if norm == "" {
		return false
	}
	if sensitiveFieldNames[norm] {
		return true
	}
	parts := strings.Split(norm, "_")
	last := parts[len(parts)-1]
	if sensitiveFieldTailWords[last] {
		return true
	}
	if last == "token" && len(parts) >= 2 {
		return !nonSensitiveTokenPrefixes[parts[len(parts)-2]]
	}
	if last == "key" && len(parts) >= 2 {
		return sensitiveKeyPrefixes[parts[len(parts)-2]]
	}
	return false
}

func normalizeFieldName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ""
	}
	runes := []rune(trimmed)
	var b strings.Builder
	b.Grow(len(trimmed) + 4)
	prevSep := true
	for i, r := range runes {
		if r == '-' || r == '_' || r == '.' || unicode.IsSpace(r) {
			if !prevSep {
				b.WriteByte('_')
				prevSep = true
			}
			continue
		}
		if unicode.IsUpper(r) && !prevSep {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
		prevSep = false
	}
	return strings.Trim(b.String(), "_")
}

func replaceAllSubmatchFunc(re *regexp.Regexp, s string, fn func(idx []int) (string, bool)) string {
	matches := re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	changed := false
	for _, idx := range matches {
		repl, ok := fn(idx)
		if !ok {
			continue
		}
		if !changed {
			b.Grow(len(s))
			changed = true
		}
		b.WriteString(s[last:idx[0]])
		b.WriteString(repl)
		last = idx[1]
	}
	if !changed {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func scrubSensitiveTriple(re *regexp.Regexp, s string, format func(a, b, c string) (string, bool)) string {
	return replaceAllSubmatchFunc(re, s, func(idx []int) (string, bool) {
		if len(idx) != 8 || idx[2] < 0 || idx[4] < 0 || idx[6] < 0 {
			return "", false
		}
		return format(s[idx[2]:idx[3]], s[idx[4]:idx[5]], s[idx[6]:idx[7]])
	})
}

func scrubJSONSensitiveFields(s string) string {
	if !strings.Contains(s, `"`) || !strings.Contains(s, ":") {
		return s
	}
	return scrubSensitiveTriple(reJSONField, s, func(key, sep, val string) (string, bool) {
		if val == "" || val == RedactedPlaceholder || !IsSensitiveFieldName(key) {
			return "", false
		}
		return `"` + key + `"` + sep + `"` + RedactedPlaceholder + `"`, true
	})
}

func scrubKeyValueSensitiveFields(s string) string {
	if !strings.Contains(s, "=") {
		return s
	}
	return scrubSensitiveTriple(reKVField, s, func(prefix, key, val string) (string, bool) {
		if val == "" || strings.HasPrefix(val, "[REDACTED") || !IsSensitiveFieldName(key) {
			return "", false
		}
		return prefix + key + "=" + RedactedPlaceholder, true
	})
}

func scrubPrefixedToken(re *regexp.Regexp, s string, shouldScrub func(tok string) bool) string {
	return replaceAllSubmatchFunc(re, s, func(idx []int) (string, bool) {
		if len(idx) != 6 || idx[2] < 0 || idx[4] < 0 {
			return "", false
		}
		prefix, tok := s[idx[2]:idx[3]], s[idx[4]:idx[5]]
		if strings.HasPrefix(tok, "[REDACTED") || (shouldScrub != nil && !shouldScrub(tok)) {
			return "", false
		}
		return prefix + RedactedPlaceholder, true
	})
}

func looksLikeEncodedCred(tok string) bool {
	var hasUpper, hasLower, hasDigit, hasSym bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		hasUpper = hasUpper || (c >= 'A' && c <= 'Z')
		hasLower = hasLower || (c >= 'a' && c <= 'z')
		hasDigit = hasDigit || isDigitByte(c)
		hasSym = hasSym || c == '=' || c == '+' || c == '/'
	}
	return hasDigit || hasSym || (hasUpper && hasLower)
}

// IsSensitiveConfigKey reports whether a Valkey/Redis CONFIG parameter holds secret material.
func IsSensitiveConfigKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	return strings.Contains(lower, "pass") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || lower == "masterauth"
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
	for i, f := range fields {
		if masked, ok := redactACLToken(f); ok {
			fields[i] = masked
		}
	}
	return strings.Join(fields, " ")
}

func redactACLToken(tok string) (string, bool) {
	if len(tok) > 1 && (tok[0] == '>' || tok[0] == '<' || tok[0] == '#') {
		return tok[:1] + RedactedPlaceholder, true
	}
	if len(tok) == 65 && tok[0] == '!' {
		for i := 1; i < len(tok); i++ {
			if !isHexByte(tok[i]) {
				return tok, false
			}
		}
		return "!" + RedactedPlaceholder, true
	}
	return tok, false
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
	switch strings.ToUpper(strings.TrimSpace(args[0])) {
	case "AUTH":
		redactAuthArgs(out)
	case "HELLO":
		redactHelloArgs(args, out)
	case "CONFIG":
		redactKeyValueConfigArgs(args, out, 2)
	case "SENTINEL":
		redactKeyValueConfigArgs(args, out, 3)
	case "ACL":
		redactACLSetUserArgs(args, out)
	case "MIGRATE":
		redactMigrateArgs(args, out)
	case "RESTORE", "RESTORE-ASKING":
		if len(out) >= 4 {
			out[3] = RedactedPlaceholder
		}
	case "EVAL", "EVALSHA", "EVAL_RO", "EVALSHA_RO", "FCALL", "FCALL_RO":
		redactScriptArgs(args, out)
	case "HSET", "HMSET", "HSETNX":
		redactCommandPair(args, out, 2, IsSensitiveFieldName, true)
	}
	return out
}

func redactScriptArgs(args, out []string) {
	if len(args) < 3 {
		return
	}
	numKeys, err := strconv.Atoi(strings.TrimSpace(args[2]))
	if err != nil || numKeys < 0 || numKeys > len(out)-3 {
		return
	}
	for i := 3 + numKeys; i < len(out); i++ {
		out[i] = RedactedPlaceholder
	}
}

func redactAuthArgs(out []string) {
	start := 1
	if len(out) >= 3 {
		start = 2 // preserve ACL username in `AUTH <user> <pass>`
	}
	for i := start; i < len(out); i++ {
		out[i] = RedactedPlaceholder
	}
}

func redactHelloArgs(args, out []string) {
	for i := 1; i < len(out); i++ {
		if !strings.EqualFold(args[i], "AUTH") {
			continue
		}
		if idx := min(i+2, len(out)-1); idx > i {
			out[idx] = RedactedPlaceholder
		}
	}
}

func redactCommandPair(args, out []string, startIdx int, match func(string) bool, skipEmpty bool) {
	for i := startIdx; i+1 < len(out); i += 2 {
		if match(args[i]) && (!skipEmpty || out[i+1] != "") {
			out[i+1] = RedactedPlaceholder
		}
	}
}

func redactKeyValueConfigArgs(args, out []string, startIdx int) {
	if len(out) >= startIdx+2 && strings.EqualFold(args[1], "SET") {
		redactCommandPair(args, out, startIdx, IsSensitiveConfigKey, false)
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
