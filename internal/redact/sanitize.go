// Package redact scrubs credentials, PII tokens, and unsafe terminal control sequences
// from Valkey and Redis URLs, CONFIG/ACL payloads, slowlog arguments, and key patterns.
package redact

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

var inlineReplacer = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ")

// SanitizeTerminal strips ANSI escape sequences (CSI, OSC, DCS, APC, PM, SOS),
// C0/C1 control characters (preserving \n and \t), DEL, and Unicode BiDi overrides.
func SanitizeTerminal(s string) string {
	if s == "" || isCleanTerminalASCII(s) {
		return s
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
	if s == "" || isCleanInlineASCII(s) {
		return s
	}
	clean := SanitizeTerminal(s)
	if clean == "" {
		return ""
	}
	if !strings.ContainsAny(clean, "\r\n\t") {
		return clean
	}
	return inlineReplacer.Replace(clean)
}

func isCleanTerminalASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\n' && c != '\t') || c >= 0x7f {
			return false
		}
	}
	return true
}

func isCleanInlineASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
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

func isWordChar(c byte) bool {
	return isASCIIAlphaNum(c) || c == '_'
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isBase64URLByte(c byte) bool {
	return isASCIIAlphaNum(c) || c == '_' || c == '-'
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isDigitByte(c byte) bool {
	return c >= '0' && c <= '9'
}

func hasPrefixAt(s string, i int, prefix string) bool {
	return len(s)-i >= len(prefix) && s[i:i+len(prefix)] == prefix
}
