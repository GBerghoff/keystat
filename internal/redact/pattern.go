package redact

import (
	"bytes"
	"math"
	"strings"
)

type byteSeq interface {
	~string | ~[]byte
}

// CollapseKeyPattern normalizes dynamic identifier segments in a Valkey/Redis key
// (UUIDs, integers, dates, IPs, emails, JWTs, ULIDs, hex digests, and high-entropy tokens)
// into placeholders (`<uuid>`, `<int>`, `<token>`, etc.) for prefix schema inference and PII safety.
func CollapseKeyPattern(key string) (pattern string, collapsed bool) {
	clean := SanitizeInline(key)
	if clean == "" {
		return "", false
	}
	if strings.IndexByte(clean, '@') >= 0 && looksLikeEmail(clean) {
		return "<email>", true
	}

	var b strings.Builder
	segStart := 0
	for i := 0; i <= len(clean); i++ {
		if i < len(clean) && !isKeyDelimiter(clean[i]) {
			continue
		}
		seg := clean[segStart:i]
		if tok, braced, ok := classifySegmentParts(seg); ok {
			if !collapsed {
				b.Grow(len(clean))
				b.WriteString(clean[:segStart])
				collapsed = true
			}
			if braced {
				b.WriteByte('{')
				b.WriteString(tok)
				b.WriteByte('}')
			} else {
				b.WriteString(tok)
			}
		} else if collapsed {
			b.WriteString(seg)
		}
		if collapsed && i < len(clean) {
			b.WriteByte(clean[i])
		}
		segStart = i + 1
	}
	if !collapsed {
		return clean, false
	}
	return b.String(), true
}

// AppendCollapsedKeyPattern appends the collapsed key pattern for key onto dst
// without heap allocations when key is clean printable ASCII.
func AppendCollapsedKeyPattern(dst, key []byte) ([]byte, bool) {
	if len(key) == 0 {
		return dst, false
	}
	if !isCleanInlineASCIIBytes(key) {
		pat, collapsed := CollapseKeyPattern(string(key))
		return append(dst, pat...), collapsed
	}
	if bytes.IndexByte(key, '@') >= 0 && looksLikeEmail(key) {
		return append(dst, "<email>"...), true
	}

	var collapsed bool
	segStart := 0
	for i := 0; i <= len(key); i++ {
		if i < len(key) && !isKeyDelimiter(key[i]) {
			continue
		}
		seg := key[segStart:i]
		if tok, braced, ok := classifySegmentParts(seg); ok {
			if !collapsed {
				dst = append(dst, key[:segStart]...)
				collapsed = true
			}
			if braced {
				dst = append(dst, '{')
				dst = append(dst, tok...)
				dst = append(dst, '}')
			} else {
				dst = append(dst, tok...)
			}
		} else if collapsed {
			dst = append(dst, seg...)
		}
		if collapsed && i < len(key) {
			dst = append(dst, key[i])
		}
		segStart = i + 1
	}
	if !collapsed {
		return append(dst, key...), false
	}
	return dst, true
}

func isCleanInlineASCIIBytes(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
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

func classifySegmentParts[S byteSeq](seg S) (tok string, braced bool, ok bool) {
	n := len(seg)
	if n == 0 {
		return "", false, false
	}
	// Strip cluster hash-tag braces `{...}` while preserving braces around the placeholder.
	if n > 2 && seg[0] == '{' && seg[n-1] == '}' {
		inner := seg[1 : n-1]
		if innerTok, innerOk := classifyInnerSegment(inner); innerOk {
			return innerTok, true, true
		}
		return "", false, false
	}
	tok, ok = classifyInnerSegment(seg)
	return tok, false, ok
}

func classifyInnerSegment[S byteSeq](seg S) (string, bool) {
	n := len(seg)
	switch {
	case n == 8 && isCompactYMD(seg):
		return "<date>", true
	case isAllDigits(seg):
		return "<int>", true
	case n == 36 && isUUID(seg):
		return "<uuid>", true
	case n >= 10 && seg[4] == '-' && seg[7] == '-' && isISODate(seg):
		return "<date>", true
	case isIPv4(seg):
		return "<ip>", true
	case n == 26 && isULID(seg):
		return "<ulid>", true
	case n >= 16 && isAllHex(seg):
		if n == 32 {
			return "<uuid>", true
		}
		return "<hex>", true
	}
	if tok, ok := classifySensitiveSegment(seg); ok {
		return tok, true
	}
	if n >= 20 && isHighEntropyToken(seg) {
		return "<token>", true
	}
	return "", false
}

func classifySensitiveSegment[S byteSeq](seg S) (string, bool) {
	if hasPrefixAtSeq(seg, 0, "eyJhbG") || containsJWTSeq(seg) {
		return "<jwt>", true
	}
	if containsAPIKeySeq(seg) {
		return "<token>", true
	}
	if looksLikeEmail(seg) {
		return "<email>", true
	}
	return "", false
}

func hasPrefixAtSeq[S byteSeq](s S, i int, prefix string) bool {
	if len(s)-i < len(prefix) {
		return false
	}
	for k := 0; k < len(prefix); k++ {
		if s[i+k] != prefix[k] {
			return false
		}
	}
	return true
}

func indexJWTPrefix[S byteSeq](s S, start int) int {
	limit := len(s) - 2
	for i := start; i < limit; i++ {
		if s[i] == 'e' && s[i+1] == 'y' && s[i+2] == 'J' {
			return i
		}
	}
	return -1
}

func hasTrailingWordBoundary[S byteSeq](s S, minEnd, maxEnd int) bool {
	for end := maxEnd; end >= minEnd; end-- {
		prevWord := isWordChar(s[end-1])
		nextWord := end < len(s) && isWordChar(s[end])
		if prevWord != nextWord {
			return true
		}
	}
	return false
}

func containsJWT(s string) bool {
	return containsJWTSeq(s)
}

func containsJWTSeq[S byteSeq](s S) bool {
	if len(s) < 32 {
		return false
	}
	off := 0
	for off+32 <= len(s) {
		pos := indexJWTPrefix(s, off)
		if pos < 0 {
			return false
		}
		if matchJWTAt(s, pos) {
			return true
		}
		off = pos + 3
	}
	return false
}

func scanBase64URLRun[S byteSeq](s S, start int) int {
	i := start
	for i < len(s) && isBase64URLByte(s[i]) {
		i++
	}
	return i
}

func matchJWTAt[S byteSeq](s S, pos int) bool {
	if pos > 0 && isWordChar(s[pos-1]) {
		return false
	}
	i := scanBase64URLRun(s, pos+3)
	if i-(pos+3) < 8 || i >= len(s) || s[i] != '.' {
		return false
	}
	p2 := i + 1
	if !hasPrefixAtSeq(s, p2, "eyJ") {
		return false
	}
	j := scanBase64URLRun(s, p2+3)
	if j-(p2+3) < 8 || j >= len(s) || s[j] != '.' {
		return false
	}
	p3 := j + 1
	k := scanBase64URLRun(s, p3)
	if k-p3 < 8 {
		return false
	}
	return hasTrailingWordBoundary(s, p3+8, k)
}

func containsAPIKey(s string) bool {
	return containsAPIKeySeq(s)
}

func containsAPIKeySeq[S byteSeq](s S) bool {
	if len(s) < 15 {
		return false
	}
	for i := 0; i <= len(s)-15; i++ {
		if i > 0 && isWordChar(s[i-1]) {
			continue
		}
		if matchAPIKeyAt(s, i) {
			return true
		}
	}
	return false
}

func matchAPIKeyAt[S byteSeq](s S, i int) bool {
	switch s[i] {
	case 's':
		return matchSApiKeyAt(s, i)
	case 'r':
		if hasPrefixAtSeq(s, i, "rk_live_") || hasPrefixAtSeq(s, i, "rk_test_") {
			return matchTokenTail(s, i+8, 10, false, false)
		}
	case 'p':
		if hasPrefixAtSeq(s, i, "pk_live_") {
			return matchTokenTail(s, i+8, 10, false, false)
		}
	case 'w':
		if hasPrefixAtSeq(s, i, "whsec_") {
			return matchTokenTail(s, i+6, 10, false, false)
		}
	case 't':
		if hasPrefixAtSeq(s, i, "tok_live_") {
			return matchTokenTail(s, i+9, 10, false, false)
		}
	case 'g':
		return matchGitHubKeyAt(s, i)
	case 'A':
		if hasPrefixAtSeq(s, i, "AKIA") || hasPrefixAtSeq(s, i, "ASIA") {
			return matchExactAWSKey(s, i+4)
		}
	case 'x':
		return matchSlackKeyAt(s, i)
	}
	return false
}

func matchSlackKeyAt[S byteSeq](s S, i int) bool {
	if len(s)-i < 15 || s[i+1] != 'o' || s[i+2] != 'x' || s[i+4] != '-' {
		return false
	}
	switch s[i+3] {
	case 'b', 'a', 'p', 'r', 's':
		return matchTokenTail(s, i+5, 10, false, true)
	}
	return false
}

func matchSApiKeyAt[S byteSeq](s S, i int) bool {
	if hasPrefixAtSeq(s, i, "sk-") {
		return matchTokenTail(s, i+3, 16, true, true)
	}
	if hasPrefixAtSeq(s, i, "sk_live_") || hasPrefixAtSeq(s, i, "sk_test_") {
		return matchTokenTail(s, i+8, 10, false, false)
	}
	if hasPrefixAtSeq(s, i, "sec_live_") {
		return matchTokenTail(s, i+9, 10, false, false)
	}
	return false
}

func matchGitHubKeyAt[S byteSeq](s S, i int) bool {
	if hasPrefixAtSeq(s, i, "github_pat_") {
		return matchTokenTail(s, i+11, 20, true, false)
	}
	if len(s)-i >= 20 && s[i+1] == 'h' && s[i+3] == '_' {
		switch s[i+2] {
		case 'p', 'o', 'u', 's', 'r':
			return matchTokenTail(s, i+4, 16, false, false)
		}
	}
	return false
}

func matchTokenTail[S byteSeq](s S, start, minLen int, allowUnderscore, allowHyphen bool) bool {
	end := start
	for end < len(s) {
		c := s[end]
		if isASCIIAlphaNum(c) || (allowUnderscore && c == '_') || (allowHyphen && c == '-') {
			end++
			continue
		}
		break
	}
	if end-start < minLen {
		return false
	}
	if !allowHyphen {
		return end == len(s) || !isWordChar(s[end])
	}
	return hasTrailingWordBoundary(s, start+minLen, end)
}

func matchExactAWSKey[S byteSeq](s S, start int) bool {
	if start+16 > len(s) {
		return false
	}
	for k := 0; k < 16; k++ {
		c := s[start+k]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return start+16 == len(s) || !isWordChar(s[start+16])
}

func isUUID[S byteSeq](s S) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

func isCompactYMD[S byteSeq](s S) bool {
	if s[0] != '2' || s[1] != '0' || !isDigitByte(s[2]) || !isDigitByte(s[3]) {
		return false
	}
	validMonth := (s[4] == '0' && s[5] >= '1' && s[5] <= '9') ||
		(s[4] == '1' && s[5] >= '0' && s[5] <= '2')
	if !validMonth {
		return false
	}
	return (s[6] == '0' && s[7] >= '1' && s[7] <= '9') ||
		((s[6] == '1' || s[6] == '2') && isDigitByte(s[7])) ||
		(s[6] == '3' && (s[7] == '0' || s[7] == '1'))
}

func isDigitRange[S byteSeq](s S, start, end int) bool {
	for i := start; i < end; i++ {
		if !isDigitByte(s[i]) {
			return false
		}
	}
	return true
}

func isISODate[S byteSeq](s S) bool {
	if !isDigitRange(s, 0, 4) || !isDigitRange(s, 5, 7) || !isDigitRange(s, 8, 10) {
		return false
	}
	if len(s) == 10 {
		return true
	}
	if len(s) < 19 || s[10] != 'T' || s[13] != ':' || s[16] != ':' ||
		!isDigitRange(s, 11, 13) || !isDigitRange(s, 14, 16) || !isDigitRange(s, 17, 19) {
		return false
	}
	i := 19
	if i < len(s) && s[i] == '.' {
		i++
		fracStart := i
		for i < len(s) && isDigitByte(s[i]) {
			i++
		}
		if i == fracStart {
			return false
		}
	}
	if i < len(s) && s[i] == 'Z' {
		i++
	}
	return i == len(s)
}

func isIPv4[S byteSeq](s S) bool {
	if len(s) < 7 || len(s) > 15 || !isDigitByte(s[0]) {
		return false
	}
	parts, i := 0, 0
	for i < len(s) {
		if parts == 4 {
			return false
		}
		start, val := i, 0
		for i < len(s) && isDigitByte(s[i]) {
			val = val*10 + int(s[i]-'0')
			i++
			if i-start > 3 || val > 255 {
				return false
			}
		}
		digits := i - start
		if digits == 0 || (digits > 1 && s[start] == '0') {
			return false
		}
		parts++
		if i < len(s) {
			if s[i] != '.' || i+1 == len(s) {
				return false
			}
			i++
		}
	}
	return parts == 4
}

func isULID[S byteSeq](s S) bool {
	if len(s) != 26 || s[0] < '0' || s[0] > '7' {
		return false
	}
	for i := 1; i < 26; i++ {
		c := s[i]
		isUpper := c >= 'A' && c <= 'Z' && c != 'I' && c != 'L' && c != 'O' && c != 'U'
		if !isDigitByte(c) && !isUpper {
			return false
		}
	}
	return true
}

func looksLikeEmail[S byteSeq](s S) bool {
	at := -1
	lastDot := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '/', ':':
			return false
		case '@':
			if at < 0 {
				at = i
			}
		case '.':
			if at >= 0 {
				lastDot = i
			}
		}
	}
	if at <= 0 || at >= len(s)-3 {
		return false
	}
	return lastDot > at+1 && lastDot < len(s)-1
}

func isAllDigits[S byteSeq](s S) bool {
	return len(s) > 0 && isDigitRange(s, 0, len(s))
}

func isAllHex[S byteSeq](s S) bool {
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isDigitByte(c) {
			hasDigit = true
		} else if (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return hasDigit
}

func isHighEntropyToken[S byteSeq](s S) bool {
	var hasUpper, hasLower, hasDigit bool
	var underscores, hyphens int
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
		case c == '_':
			underscores++
		case c == '-':
			hyphens++
		case c == '+' || c == '=':
		default:
			return false
		}
		freq[c]++
	}
	classes := boolInt(hasUpper) + boolInt(hasLower) + boolInt(hasDigit)
	if classes < 2 {
		return false
	}
	// Do not collapse snake_case or kebab-case readable identifiers like `user_profile_settings_cache`.
	if !hasDigit && (underscores >= 2 || hyphens >= 2) {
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

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
