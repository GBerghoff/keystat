package render

import (
	"strings"

	"github.com/GBerghoff/keystat/internal/ui"
)

// ColorizeJSON applies ANSI syntax highlighting to JSON text when st.Color is enabled,
// and returns raw unchanged when color output is disabled.
func ColorizeJSON(raw string, st ui.Styles) string {
	if !st.Color || raw == "" {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw) + len(raw)/2)

	for i := 0; i < len(raw); {
		ch := raw[i]
		switch {
		case ch == '"':
			end := scanJSONString(raw, i)
			tok := raw[i:end]
			if isJSONKey(raw, end) {
				b.WriteString(st.Key.Render(tok))
			} else {
				b.WriteString(st.Pass.Render(tok))
			}
			i = end
		case ch == '-' || (ch >= '0' && ch <= '9'):
			end := scanJSONNumber(raw, i)
			b.WriteString(st.Accent.Render(raw[i:end]))
			i = end
		case strings.HasPrefix(raw[i:], "true"):
			b.WriteString(st.Bool.Render("true"))
			i += 4
		case strings.HasPrefix(raw[i:], "false"):
			b.WriteString(st.Bool.Render("false"))
			i += 5
		case strings.HasPrefix(raw[i:], "null"):
			b.WriteString(st.Dim.Render("null"))
			i += 4
		case ch == '{' || ch == '}' || ch == '[' || ch == ']' || ch == ':' || ch == ',':
			b.WriteString(st.Dim.Render(raw[i : i+1]))
			i++
		default:
			b.WriteByte(ch)
			i++
		}
	}
	return b.String()
}

func scanJSONString(s string, start int) int {
	i := start + 1
	for i < len(s) {
		if s[i] == '\\' {
			i += 2
			if i > len(s) {
				return len(s)
			}
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
		i++
	}
	return len(s)
}

func isJSONKey(s string, afterQuote int) bool {
	for i := afterQuote; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case ':':
			return true
		default:
			return false
		}
	}
	return false
}

func scanJSONNumber(s string, start int) int {
	i := start
	if i < len(s) && s[i] == '-' {
		i++
	}
	for i < len(s) && isJSONNumChar(s[i]) {
		i++
	}
	return i
}

func isJSONNumChar(c byte) bool {
	return (c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-'
}
