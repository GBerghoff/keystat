package tui

import (
	"strings"
	"unicode/utf8"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/GBerghoff/keystat/internal/render"
	"github.com/GBerghoff/keystat/internal/ui"
)

// CellTone specifies semantic styling for a table cell.
type CellTone int

const (
	ToneDefault CellTone = iota
	ToneBright
	ToneDim
	ToneAccent
	TonePass
	ToneWarn
	ToneFail
)

// Cell holds raw sanitized text plus display formatting hints.
type Cell struct {
	Text        string
	Tone        CellTone
	TruncMiddle bool
}

const narrowTableWidth = 76

// Column describes one adaptive table column.
type Column struct {
	Title       string
	MinWidth    int
	MaxWidth    int
	Weight      int
	RightAlign  bool
	TruncMiddle bool
	HideBelow   int
}

// TableRow pairs a stable entity key (for refresh-safe cursor locking) with styled cells.
type TableRow struct {
	Key   string
	Cells []Cell
}

// TableState tracks selection, entity key locking, scroll offset, and sort state for one view.
type TableState struct {
	Selected    int
	SelectedKey string
	Offset      int
	SortCol     int
	SortDesc    bool
}

// Clamp ensures selection and scroll offset stay valid for rowCount and visibleRows.
func (t *TableState) Clamp(rowCount, visibleRows int) {
	if rowCount <= 0 {
		t.Selected = 0
		t.Offset = 0
		return
	}
	if t.Selected < 0 {
		t.Selected = 0
	}
	if t.Selected >= rowCount {
		t.Selected = rowCount - 1
	}
	if visibleRows < 1 {
		visibleRows = 1
	}
	if t.Selected < t.Offset {
		t.Offset = t.Selected
	}
	if t.Selected >= t.Offset+visibleRows {
		t.Offset = t.Selected - visibleRows + 1
	}
	if t.Offset < 0 {
		t.Offset = 0
	}
}

// SyncVirtual locks selection onto SelectedKey if present without allocating full TableRow slices.
func (t *TableState) SyncVirtual(total, visibleRows int, keyAt func(int) string, findKey func(string) int) {
	if total <= 0 {
		t.Selected = 0
		t.Offset = 0
		return
	}
	if t.SelectedKey != "" {
		if t.Selected >= 0 && t.Selected < total && keyAt(t.Selected) == t.SelectedKey {
			t.Clamp(total, visibleRows)
			return
		}
		found := -1
		if findKey != nil {
			found = findKey(t.SelectedKey)
		} else {
			for i := range total {
				if keyAt(i) == t.SelectedKey {
					found = i
					break
				}
			}
		}
		if found >= 0 && found < total {
			t.Selected = found
			t.Clamp(total, visibleRows)
			return
		}
	}
	t.Clamp(total, visibleRows)
	t.SelectedKey = keyAt(t.Selected)
}

// MoveCount shifts selection by delta across total virtual rows.
func (t *TableState) MoveCount(delta, total, visibleRows int, keyAt func(int) string, findKey func(string) int) {
	t.SyncVirtual(total, visibleRows, keyAt, findKey)
	if total <= 0 {
		return
	}
	t.Selected += delta
	t.Clamp(total, visibleRows)
	t.SelectedKey = keyAt(t.Selected)
}

func renderVirtualStyledTable(
	cols []Column,
	totalRows int,
	keyAt func(int) string,
	findKey func(string) int,
	buildRow func(int) TableRow,
	state *TableState,
	width, height int,
	emptyHint string,
	st ui.Styles,
) []string {
	if width <= 0 || height <= 0 || len(cols) == 0 {
		return nil
	}

	bodyHeight := max(1, height-1)
	state.SyncVirtual(totalRows, bodyHeight, keyAt, findKey)

	marginW := 1
	if !st.Color {
		marginW = 2
	}
	visCols, visIdx, visSortCol := selectVisibleColumns(cols, width, state.SortCol)
	widths := computeStyledColWidths(visCols, width, marginW, visSortCol)

	out := make([]string, 0, height)

	var hdr strings.Builder
	hdr.WriteString(strings.Repeat(" ", marginW))
	for i, c := range visCols {
		if i > 0 {
			hdr.WriteByte(' ')
		}
		title := formatTableHeaderTitle(c.Title, widths[i], i == visSortCol, state.SortDesc)
		hdr.WriteString(padPlainCell(title, widths[i], c.RightAlign, false))
	}
	out = append(out, renderSurfaceLine(hdr.String(), width, st.BandHeader, st.Color))

	if height == 1 {
		return out
	}

	if totalRows <= 0 {
		msg := emptyHint
		if msg == "" {
			msg = "(no matching items)"
		}
		out = append(out, st.Dim.Render(render.Truncate(" "+msg, width)))
		for len(out) < height {
			out = append(out, "")
		}
		return out
	}

	end := min(totalRows, state.Offset+bodyHeight)
	for rIdx := state.Offset; rIdx < end; rIdx++ {
		row := buildRow(rIdx)
		if rIdx == state.Selected {
			out = append(out, renderSelectedTableRow(visCols, visIdx, row, widths, width, marginW, st))
		} else {
			out = append(out, renderRestingTableRow(visCols, visIdx, row, widths, width, marginW, st))
		}
	}

	for len(out) < height {
		out = append(out, "")
	}
	return out
}

func selectVisibleColumns(cols []Column, availWidth, sortCol int) ([]Column, []int, int) {
	visCols := make([]Column, 0, len(cols))
	visIdx := make([]int, 0, len(cols))
	visSortCol := -1
	for i, c := range cols {
		if c.HideBelow > 0 && availWidth < c.HideBelow {
			continue
		}
		if i == sortCol {
			visSortCol = len(visCols)
		}
		visCols = append(visCols, c)
		visIdx = append(visIdx, i)
	}
	if len(visCols) == 0 && len(cols) > 0 {
		visCols = append(visCols, cols[0])
		visIdx = append(visIdx, 0)
		if sortCol == 0 {
			visSortCol = 0
		}
	}
	return visCols, visIdx, visSortCol
}

func formatTableHeaderTitle(title string, colWidth int, isSorted, sortDesc bool) string {
	if !isSorted {
		return title
	}
	arrow := "▲"
	if sortDesc {
		arrow = "▼"
	}
	if colWidth >= 2 && lipgloss.Width(title)+1 > colWidth {
		return render.Truncate(title, colWidth-1) + arrow
	}
	return title + arrow
}

func renderSelectedTableRow(cols []Column, cellIdx []int, row TableRow, widths []int, totalWidth, marginW int, st ui.Styles) string {
	var plain strings.Builder
	if !st.Color {
		plain.WriteString("> ")
	} else {
		plain.WriteString(strings.Repeat(" ", marginW))
	}
	for cIdx, c := range cols {
		if cIdx > 0 {
			plain.WriteByte(' ')
		}
		var cell Cell
		origIdx := cellIdx[cIdx]
		if origIdx < len(row.Cells) {
			cell = row.Cells[origIdx]
		}
		useMid := c.TruncMiddle || cell.TruncMiddle
		plain.WriteString(padPlainCell(cell.Text, widths[cIdx], c.RightAlign, useMid))
	}
	return renderSurfaceLine(plain.String(), totalWidth, st.SelectedRow, st.Color)
}

func renderRestingTableRow(cols []Column, cellIdx []int, row TableRow, widths []int, totalWidth, marginW int, st ui.Styles) string {
	var line strings.Builder
	line.WriteString(strings.Repeat(" ", marginW))
	used := marginW
	for cIdx, c := range cols {
		if cIdx > 0 {
			line.WriteByte(' ')
			used++
		}
		var cell Cell
		origIdx := cellIdx[cIdx]
		if origIdx < len(row.Cells) {
			cell = row.Cells[origIdx]
		}
		useMid := c.TruncMiddle || cell.TruncMiddle
		padded := padPlainCell(cell.Text, widths[cIdx], c.RightAlign, useMid)
		used += widths[cIdx]
		line.WriteString(applyCellTone(padded, cell.Tone, st))
	}
	if used > totalWidth {
		return render.Truncate(line.String(), totalWidth)
	}
	return line.String()
}

func applyCellTone(padded string, tone CellTone, st ui.Styles) string {
	if !st.Color {
		return padded
	}
	switch tone {
	case ToneBright:
		return st.Title.Render(padded)
	case ToneDim:
		return st.Dim.Render(padded)
	case ToneAccent:
		return st.Accent.Render(padded)
	case TonePass:
		return st.Pass.Render(padded)
	case ToneWarn:
		return st.Warn.Render(padded)
	case ToneFail:
		return st.Fail.Render(padded)
	default:
		return st.Value.Render(padded)
	}
}

func renderSurfaceLine(plainOrStyled string, width int, barStyle lipgloss.Style, hasColor bool) string {
	if width <= 0 {
		return ""
	}
	clipped := render.Truncate(plainOrStyled, width)
	w := lipgloss.Width(clipped)
	if w < width {
		clipped += strings.Repeat(" ", width-w)
	}
	if !hasColor {
		return strings.TrimRight(clipped, " ")
	}
	sample := barStyle.Render("X")
	if idx := strings.IndexByte(sample, 'X'); idx > 0 {
		prefix := sample[:idx]
		reinjected := strings.ReplaceAll(clipped, "\x1b[0m", "\x1b[m")
		reinjected = strings.ReplaceAll(reinjected, "\x1b[m", "\x1b[m"+prefix)
		return prefix + reinjected + "\x1b[m"
	}
	return barStyle.Render(clipped)
}

func renderBandBetween(left, right string, width int, st ui.Styles) string {
	return composeBarBetween(" "+left, right+" ", width, st.BandHeader, st.Color)
}

func composeBarBetween(left, right string, width int, barStyle lipgloss.Style, hasColor bool) string {
	if width <= 0 {
		return ""
	}
	lw := lipgloss.Width(left)
	rw := lipgloss.Width(right)
	if lw+rw+1 > width {
		availRight := max(0, width-lw-1)
		if availRight < 4 {
			return renderSurfaceLine(left, width, barStyle, hasColor)
		}
		right = render.Truncate(right, availRight)
		rw = lipgloss.Width(right)
	}
	gap := max(1, width-lw-rw)
	return renderSurfaceLine(left+strings.Repeat(" ", gap)+right, width, barStyle, hasColor)
}

func composeBarRightPriority(left, right string, width int, barStyle lipgloss.Style, hasColor bool) string {
	if width <= 0 {
		return ""
	}
	if right == "" {
		return renderSurfaceLine(left, width, barStyle, hasColor)
	}
	rw := lipgloss.Width(right)
	if rw >= width-4 {
		return composeBarBetween(left, right, width, barStyle, hasColor)
	}
	lw := lipgloss.Width(left)
	if lw+rw+1 > width {
		left = render.Truncate(left, max(1, width-rw-1))
		lw = lipgloss.Width(left)
	}
	gap := max(1, width-lw-rw)
	return renderSurfaceLine(left+strings.Repeat(" ", gap)+right, width, barStyle, hasColor)
}

func padLinesToHeight(lines []string, height int) []string {
	if height <= 0 {
		return nil
	}
	if len(lines) >= height {
		return lines[:height]
	}
	out := make([]string, height)
	copy(out, lines)
	return out
}

func wrapLine(s string, width int) []string {
	if width <= 0 {
		return nil
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\ufffd")
	}
	if lipgloss.Width(s) <= width {
		return []string{s}
	}
	wordWrapped := ansi.Wordwrap(s, width, " ")
	rawLines := strings.Split(wordWrapped, "\n")
	out := make([]string, 0, len(rawLines))
	for _, wl := range rawLines {
		if lipgloss.Width(wl) > width {
			out = append(out, strings.Split(ansi.Hardwrap(wl, width, true), "\n")...)
		} else {
			out = append(out, wl)
		}
	}
	return out
}

func sliceAndClampLines(lines []string, offset, height, width int, wrap bool) []string {
	if height <= 0 {
		return nil
	}
	if len(lines) == 0 || width <= 0 {
		return make([]string, height)
	}
	if wrap {
		var wrapped []string
		for _, l := range lines {
			segs := wrapLine(l, width)
			if len(segs) == 0 {
				wrapped = append(wrapped, "")
			} else {
				for _, seg := range segs {
					wrapped = append(wrapped, render.Truncate(seg, width))
				}
			}
		}
		return sliceFixedLines(wrapped, offset, height)
	}

	maxOff := max(0, len(lines)-height)
	if offset > maxOff {
		offset = maxOff
	}
	if offset < 0 {
		offset = 0
	}
	end := min(len(lines), offset+height)
	out := make([]string, 0, height)
	for _, line := range lines[offset:end] {
		out = append(out, render.Truncate(line, width))
	}
	return padLinesToHeight(out, height)
}

func sliceFixedLines(lines []string, offset, height int) []string {
	if height <= 0 {
		return nil
	}
	if len(lines) == 0 {
		return make([]string, height)
	}
	maxOff := max(0, len(lines)-height)
	if offset > maxOff {
		offset = maxOff
	}
	if offset < 0 {
		offset = 0
	}
	end := min(len(lines), offset+height)
	out := make([]string, 0, height)
	out = append(out, lines[offset:end]...)
	return padLinesToHeight(out, height)
}

func renderedLineCount(lines []string, width int, wrap bool) int {
	if len(lines) == 0 {
		return 0
	}
	if !wrap || width <= 0 {
		return len(lines)
	}
	total := 0
	for _, l := range lines {
		segs := wrapLine(l, width)
		if len(segs) == 0 {
			total++
		} else {
			total += len(segs)
		}
	}
	return total
}

func computeStyledColWidths(cols []Column, totalWidth, marginW, sortCol int) []int {
	gaps := max(0, len(cols)-1)
	usable := max(len(cols), totalWidth-marginW-gaps)
	widths := make([]int, len(cols))

	totalWeight := 0
	sumMin := 0
	for i, c := range cols {
		w := max(1, c.MinWidth)
		if i == sortCol {
			w = max(w, lipgloss.Width(c.Title)+1)
		}
		widths[i] = w
		sumMin += w
		if c.Weight > 0 {
			totalWeight += c.Weight
		}
	}

	if sumMin > usable {
		allocated := 0
		for i := range widths {
			widths[i] = max(1, (widths[i]*usable)/max(1, sumMin))
			allocated += widths[i]
		}
		for i := 0; allocated < usable && i < len(widths); i++ {
			widths[i]++
			allocated++
		}
		return widths
	}

	extra := usable - sumMin
	if extra > 0 && totalWeight > 0 {
		distributeExtraWidths(cols, widths, extra)
	}
	return widths
}

func colCanExpand(c Column, curW int) bool {
	return c.Weight > 0 && (c.MaxWidth <= 0 || curW < c.MaxWidth)
}

func distributeExtraWidths(cols []Column, widths []int, extra int) {
	for extra > 0 {
		totalWeight := 0
		for i, c := range cols {
			if colCanExpand(c, widths[i]) {
				totalWeight += c.Weight
			}
		}
		if totalWeight == 0 {
			return
		}
		distributed := 0
		for i, c := range cols {
			if !colCanExpand(c, widths[i]) {
				continue
			}
			add := (extra * c.Weight) / totalWeight
			if c.MaxWidth > 0 && widths[i]+add > c.MaxWidth {
				add = c.MaxWidth - widths[i]
			}
			widths[i] += add
			distributed += add
		}
		if distributed == 0 {
			distributeWidthRemainder(cols, widths, extra)
			return
		}
		extra -= distributed
	}
}

func distributeWidthRemainder(cols []Column, widths []int, extra int) {
	for extra > 0 {
		step := false
		for i, c := range cols {
			if extra <= 0 {
				return
			}
			if colCanExpand(c, widths[i]) {
				widths[i]++
				extra--
				step = true
			}
		}
		if !step {
			return
		}
	}
}

func padPlainCell(val string, width int, rightAlign, truncMid bool) string {
	if width <= 0 {
		return ""
	}
	var clipped string
	if truncMid {
		clipped = render.TruncateMiddle(val, width)
	} else {
		clipped = render.Truncate(val, width)
	}
	pad := max(0, width-lipgloss.Width(clipped))
	if pad == 0 {
		return clipped
	}
	if rightAlign {
		return strings.Repeat(" ", pad) + clipped
	}
	return clipped + strings.Repeat(" ", pad)
}

type compiledFilter struct {
	empty bool
	pos   []string
	neg   []string
}

func compileFilter(query string) compiledFilter {
	q := strings.TrimSpace(query)
	if q == "" {
		return compiledFilter{empty: true}
	}
	tokens := strings.Fields(strings.ToLower(q))
	if len(tokens) == 0 {
		return compiledFilter{empty: true}
	}
	var cf compiledFilter
	for _, tok := range tokens {
		if tok[0] == '!' && len(tok) > 1 {
			cf.neg = append(cf.neg, tok[1:])
		} else {
			cf.pos = append(cf.pos, tok)
		}
	}
	return cf
}

func (cf compiledFilter) matches(fields ...string) bool {
	if cf.empty {
		return true
	}
	for _, tok := range cf.neg {
		if anyFieldContainsFold(fields, tok) {
			return false
		}
	}
	for _, tok := range cf.pos {
		if !anyFieldContainsFold(fields, tok) {
			return false
		}
	}
	return true
}

func anyFieldContainsFold(fields []string, lowerNeedle string) bool {
	for _, f := range fields {
		if containsFold(f, lowerNeedle) {
			return true
		}
	}
	return false
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func containsFold(haystack, lowerNeedle string) bool {
	if lowerNeedle == "" {
		return true
	}
	if len(haystack) < len(lowerNeedle) {
		return false
	}
	if hasNonASCII(lowerNeedle) || hasNonASCII(haystack) {
		return strings.Contains(strings.ToLower(haystack), lowerNeedle)
	}
	n0 := lowerNeedle[0]
	nLen := len(lowerNeedle)
	limit := len(haystack) - nLen
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != n0 {
			continue
		}
		if equalFoldASCIIPrefix(haystack[i+1:], lowerNeedle[1:]) {
			return true
		}
	}
	return false
}

func equalFoldASCIIPrefix(hay, lowerNeedle string) bool {
	for j := 0; j < len(lowerNeedle); j++ {
		hc := hay[j]
		if hc >= 'A' && hc <= 'Z' {
			hc += 'a' - 'A'
		}
		if hc != lowerNeedle[j] {
			return false
		}
	}
	return true
}
