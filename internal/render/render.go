// Package render formats keystat reports, telemetry, RESP replies, and profiles
// for terminal and JSON output.
package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

// WriteJSON encodes v as 2-space indented JSON with HTML escaping disabled
// and terminal control/BiDi runes escaped before writing to w.
func WriteJSON(w io.Writer, v any) error {
	return writeJSON(w, v, true)
}

// WriteJSONCompact encodes v as single-line JSON with HTML escaping disabled
// and terminal control/BiDi runes escaped before writing to w.
func WriteJSONCompact(w io.Writer, v any) error {
	return writeJSON(w, v, false)
}

func writeJSON(w io.Writer, v any, indent bool) error {
	if w == nil {
		return errors.New("render: nil writer")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return err
	}
	safe := redact.EscapeJSONControls(buf.Bytes())
	_, err := w.Write(safe)
	return err
}

// Truncate trims s to at most maxW display columns, appending an ellipsis when shortened.
func Truncate(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= maxW {
		return s
	}
	return ansi.Truncate(s, maxW, "…")
}

// TruncateMiddle trims the center of s to fit within maxW display columns,
// preserving both the leading prefix and trailing suffix around an ellipsis.
func TruncateMiddle(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	w := lipgloss.Width(s)
	if w <= maxW {
		return s
	}
	if maxW <= 2 {
		return Truncate(s, maxW)
	}
	avail := maxW - 1
	leftW := (avail + 1) / 2
	rightW := avail - leftW
	left := ansi.Truncate(s, leftW, "")
	right := ansi.Cut(s, w-rightW, w)
	if lipgloss.Width(left)+1+lipgloss.Width(right) > maxW {
		right = ansi.Cut(s, w-rightW+1, w)
	}
	return left + "…" + right
}

// PadRight appends spaces to s until its display width is at least width.
func PadRight(s string, width int) string {
	w := lipgloss.Width(s)
	if w >= width {
		return s
	}
	return s + strings.Repeat(" ", width-w)
}

// PadLeft prepends spaces to s until its display width is at least width.
func PadLeft(s string, width int) string {
	w := lipgloss.Width(s)
	if w >= width {
		return s
	}
	return strings.Repeat(" ", width-w) + s
}

func absInt64(v int64) uint64 {
	if v >= 0 {
		return uint64(v)
	}
	if v == math.MinInt64 {
		return 1 << 63
	}
	pos := -v
	if pos < 0 {
		return 1 << 63
	}
	return uint64(pos)
}

// FormatBytes formats a byte count as a compact binary-unit string (e.g. "0 B", "1.4 KB", "3.8 GB").
func FormatBytes(b int64) string {
	sign := ""
	if b < 0 {
		sign = "-"
	}
	mag := absInt64(b)
	if mag < 1024 {
		return fmt.Sprintf("%s%d B", sign, mag)
	}
	units := [...]string{"KB", "MB", "GB", "TB", "PB", "EB"}
	val := float64(mag) / 1024.0
	unitIdx := 0
	for val >= 1024.0 && unitIdx < len(units)-1 {
		val /= 1024.0
		unitIdx++
	}
	return fmt.Sprintf("%s%.1f %s", sign, val, units[unitIdx])
}

// FormatCount formats an integer count with K/M/B suffixes (e.g. "312", "48.2K", "1.4M").
func FormatCount(n int64) string {
	sign := ""
	if n < 0 {
		sign = "-"
	}
	mag := absInt64(n)
	switch {
	case mag < 1_000:
		return sign + strconv.FormatUint(mag, 10)
	case mag < 1_000_000:
		return fmt.Sprintf("%s%.1fK", sign, float64(mag)/1e3)
	case mag < 1_000_000_000:
		return fmt.Sprintf("%s%.1fM", sign, float64(mag)/1e6)
	default:
		return fmt.Sprintf("%s%.1fB", sign, float64(mag)/1e9)
	}
}

// FormatDurationSec formats a duration in seconds as a compact string (e.g. "18s", "14m", "11.2d", "-").
func FormatDurationSec(sec int64) string {
	switch {
	case sec < 0:
		return "-"
	case sec < 60:
		return fmt.Sprintf("%ds", sec)
	case sec < 3600:
		return fmt.Sprintf("%dm", sec/60)
	case sec < 86400:
		return fmt.Sprintf("%.1fh", float64(sec)/3600.0)
	default:
		return fmt.Sprintf("%.1fd", float64(sec)/86400.0)
	}
}

// FormatTTLMs formats a PTTL millisecond value ("none" for -1, "missing" for -2, or a human duration).
func FormatTTLMs(pttlMs int64) string {
	switch {
	case pttlMs == -1:
		return "none"
	case pttlMs == -2:
		return "missing"
	case pttlMs < -2:
		return "-"
	case pttlMs < 1000:
		return fmt.Sprintf("%dms", pttlMs)
	default:
		return FormatDurationSec(pttlMs / 1000)
	}
}

func formatDurationMicros(us int64) string {
	switch {
	case us < 0:
		return "-"
	case us < 1000:
		return fmt.Sprintf("%dus", us)
	case us < 1_000_000:
		return fmt.Sprintf("%.1fms", float64(us)/1000.0)
	default:
		return fmt.Sprintf("%.2fs", float64(us)/1_000_000.0)
	}
}

type tableCol struct {
	header      string
	alignRight  bool
	maxWidth    int
	middleTrunc bool
}

func renderTable(
	cols []tableCol,
	rows [][]string,
	st ui.Styles,
	indent string,
	styleCell func(row, col int, raw, padded string) string,
) string {
	if len(cols) == 0 {
		return ""
	}
	cleanRows := make([][]string, len(rows))
	widths := make([]int, len(cols))
	for c, col := range cols {
		widths[c] = lipgloss.Width(col.header)
	}
	for r, row := range rows {
		clean := make([]string, len(cols))
		for c, col := range cols {
			var cell string
			if c < len(row) {
				cell = redact.SanitizeInline(row[c])
			}
			if col.maxWidth > 0 {
				if col.middleTrunc {
					cell = TruncateMiddle(cell, col.maxWidth)
				} else {
					cell = Truncate(cell, col.maxWidth)
				}
			}
			clean[c] = cell
			if w := lipgloss.Width(cell); w > widths[c] {
				widths[c] = w
			}
		}
		cleanRows[r] = clean
	}

	var b strings.Builder
	writeTableHeader(&b, cols, widths, indent, st)
	for r, row := range cleanRows {
		b.WriteString(indent)
		for c, col := range cols {
			if c > 0 {
				b.WriteString("  ")
			}
			cell := formatTableCell(row[c], widths[c], col.alignRight, c == len(cols)-1)
			if styleCell != nil {
				cell = styleCell(r, c, row[c], cell)
			}
			b.WriteString(cell)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func writeTableHeader(b *strings.Builder, cols []tableCol, widths []int, indent string, st ui.Styles) {
	b.WriteString(indent)
	for c, col := range cols {
		if c > 0 {
			b.WriteString("  ")
		}
		hdr := formatTableCell(col.header, widths[c], col.alignRight, c == len(cols)-1)
		b.WriteString(st.Section.Render(hdr))
	}
	b.WriteByte('\n')
}

func formatTableCell(val string, width int, alignRight, isLast bool) string {
	if alignRight {
		return PadLeft(val, width)
	}
	if isLast {
		return val
	}
	return PadRight(val, width)
}
