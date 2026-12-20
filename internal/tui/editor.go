package tui

import (
	"errors"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
	"github.com/GBerghoff/keystat/internal/ui"
)

// LineEditor is a single-line rune-accurate text input with cursor movement and horizontal scrolling.
type LineEditor struct {
	runes  []rune
	cursor int
}

// NewLineEditor constructs a LineEditor initialized with text and cursor at the end.
func NewLineEditor(text string) LineEditor {
	var e LineEditor
	e.SetText(text)
	return e
}

// SetText replaces the buffer contents and places the cursor at the end.
func (e *LineEditor) SetText(s string) {
	clean := redact.SanitizeInline(s)
	e.runes = []rune(clean)
	e.cursor = len(e.runes)
}

// Text returns the current string value.
func (e *LineEditor) Text() string {
	return string(e.runes)
}

// Clear empties the editor buffer.
func (e *LineEditor) Clear() {
	e.runes = nil
	e.cursor = 0
}

// InsertText inserts sanitized inline text at the current cursor position.
func (e *LineEditor) InsertText(s string) {
	clean := redact.SanitizeInline(s)
	if clean == "" {
		return
	}
	ins := []rune(clean)
	e.clamp()
	out := make([]rune, 0, len(e.runes)+len(ins))
	out = append(out, e.runes[:e.cursor]...)
	out = append(out, ins...)
	out = append(out, e.runes[e.cursor:]...)
	e.runes = out
	e.cursor += len(ins)
}

func (e *LineEditor) clamp() {
	if e.cursor < 0 {
		e.cursor = 0
	}
	if e.cursor > len(e.runes) {
		e.cursor = len(e.runes)
	}
}

// HandleKey processes editing and cursor-navigation keys, returning true if handled.
func (e *LineEditor) HandleKey(msg tea.KeyPressMsg) bool {
	e.clamp()
	k := msg.Key()
	ks := msg.String()

	switch {
	case k.Code == tea.KeyLeft && k.Mod&tea.ModCtrl != 0, ks == "alt+b":
		e.moveWordLeft()
		return true
	case k.Code == tea.KeyRight && k.Mod&tea.ModCtrl != 0, ks == "alt+f":
		e.moveWordRight()
		return true
	case k.Code == tea.KeyLeft:
		if e.cursor > 0 {
			e.cursor--
		}
		return true
	case k.Code == tea.KeyRight:
		if e.cursor < len(e.runes) {
			e.cursor++
		}
		return true
	case k.Code == tea.KeyHome, ks == "ctrl+a":
		e.cursor = 0
		return true
	case k.Code == tea.KeyEnd, ks == "ctrl+e":
		e.cursor = len(e.runes)
		return true
	case ks == "ctrl+u":
		e.Clear()
		return true
	case ks == "ctrl+k":
		e.runes = e.runes[:e.cursor]
		return true
	case ks == "ctrl+w", k.Code == tea.KeyBackspace && k.Mod&tea.ModAlt != 0:
		e.deleteWordBack()
		return true
	case k.Code == tea.KeyBackspace:
		if e.cursor > 0 {
			e.runes = append(e.runes[:e.cursor-1], e.runes[e.cursor:]...)
			e.cursor--
		}
		return true
	case k.Code == tea.KeyDelete, ks == "ctrl+d":
		if e.cursor < len(e.runes) {
			e.runes = append(e.runes[:e.cursor], e.runes[e.cursor+1:]...)
		}
		return true
	}

	if txt := printableText(msg); txt != "" {
		e.InsertText(txt)
		return true
	}
	return false
}

func (e *LineEditor) moveWordLeft() {
	for e.cursor > 0 && unicode.IsSpace(e.runes[e.cursor-1]) {
		e.cursor--
	}
	for e.cursor > 0 && !unicode.IsSpace(e.runes[e.cursor-1]) {
		e.cursor--
	}
}

func (e *LineEditor) moveWordRight() {
	n := len(e.runes)
	for e.cursor < n && !unicode.IsSpace(e.runes[e.cursor]) {
		e.cursor++
	}
	for e.cursor < n && unicode.IsSpace(e.runes[e.cursor]) {
		e.cursor++
	}
}

func (e *LineEditor) deleteWordBack() {
	orig := e.cursor
	e.moveWordLeft()
	if e.cursor < orig {
		e.runes = append(e.runes[:e.cursor], e.runes[orig:]...)
	}
}

// Render formats the line editor clipped to maxWidth display columns with a visible cursor when focused.
func (e *LineEditor) Render(maxWidth int, st ui.Styles, focused bool) string {
	if maxWidth <= 0 {
		return ""
	}
	e.clamp()
	if !focused {
		return render.Truncate(string(e.runes), maxWidth)
	}

	avail := max(1, maxWidth-1)
	start := 0
	if e.cursor > avail {
		start = e.cursor - avail
	}
	for start < e.cursor && lipgloss.Width(string(e.runes[start:e.cursor])) > avail {
		start++
	}

	before := string(e.runes[start:e.cursor])
	curGlyph := " "
	after := ""
	if e.cursor < len(e.runes) {
		curGlyph = string(e.runes[e.cursor])
		after = string(e.runes[e.cursor+1:])
	}

	var curRendered string
	if st.Color {
		curRendered = st.SelectedRow.Render(curGlyph)
	} else {
		if e.cursor < len(e.runes) {
			curRendered = "_" + curGlyph
		} else {
			curRendered = "_"
		}
	}

	rem := maxWidth - lipgloss.Width(before) - lipgloss.Width(curRendered)
	if rem > 0 && after != "" {
		return before + curRendered + render.Truncate(after, rem)
	}
	return render.Truncate(before+curRendered, maxWidth)
}

// parseCommandArgs splits a command line into RESP arguments while respecting single and double quotes.
func parseCommandArgs(line string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	hasToken := false

	runes := []rune(strings.TrimSpace(line))
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case inSingle:
			if r == '\'' {
				inSingle = false
			} else {
				cur.WriteRune(r)
			}
		case inDouble:
			if r == '\\' && i+1 < len(runes) {
				i++
				switch runes[i] {
				case 'n':
					cur.WriteByte('\n')
				case 'r':
					cur.WriteByte('\r')
				case 't':
					cur.WriteByte('\t')
				case '"', '\\':
					cur.WriteRune(runes[i])
				default:
					cur.WriteByte('\\')
					cur.WriteRune(runes[i])
				}
			} else if r == '"' {
				inDouble = false
			} else {
				cur.WriteRune(r)
			}
		default:
			switch {
			case unicode.IsSpace(r):
				if hasToken {
					args = append(args, cur.String())
					cur.Reset()
					hasToken = false
				}
			case r == '\'':
				inSingle = true
				hasToken = true
			case r == '"':
				inDouble = true
				hasToken = true
			case r == '\\' && i+1 < len(runes):
				i++
				cur.WriteRune(runes[i])
				hasToken = true
			default:
				cur.WriteRune(r)
				hasToken = true
			}
		}
	}

	if inSingle || inDouble {
		return nil, errors.New("unterminated quote in command")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}
