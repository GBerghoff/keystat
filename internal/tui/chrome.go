package tui

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
)

func (m Model) targetLabel() string {
	s := redact.SanitizeInline
	if strings.TrimSpace(m.profileName) != "" {
		return s(m.profileName)
	}
	if m.client != nil {
		if dt := m.client.DisplayTarget(); dt != "" {
			return s(dt)
		}
	}
	return "local"
}

func (m Model) targetDB() int {
	if m.client != nil && m.client.Target() != nil {
		return m.client.Target().DB
	}
	return 0
}

func (m Model) engineVersionModeTag() string {
	s := redact.SanitizeInline
	var eng, ver, mode string
	if m.doctorRep != nil {
		eng = s(m.doctorRep.Summary.Engine)
		ver = s(m.doctorRep.Summary.Version)
		mode = s(m.doctorRep.Summary.Mode)
	}
	if m.topo != nil {
		if mode == "" {
			mode = s(m.topo.Mode)
		}
		if eng == "" || ver == "" {
			for _, n := range m.topo.Nodes {
				if n.Info.Engine != "" {
					eng = s(n.Info.Engine)
					ver = s(n.Info.Version)
					break
				}
			}
		}
	}
	if eng != "" {
		r, size := utf8.DecodeRuneInString(eng)
		eng = strings.ToUpper(string(r)) + strings.ToLower(eng[size:])
	}
	engVer := render.FormatEngineVersion(eng, ver)
	switch {
	case engVer != "" && mode != "":
		return engVer + " " + mode
	case engVer != "":
		return engVer
	default:
		return mode
	}
}

func (m Model) healthStatus() string {
	if m.doctorRep != nil && m.doctorRep.Summary.Status != "" {
		return m.doctorRep.Summary.Status
	}
	if m.topo != nil {
		if m.topo.ClusterState == "fail" {
			return "fail"
		}
		for _, n := range m.topo.Nodes {
			if n.Err != "" {
				return "warn"
			}
		}
		return "ok"
	}
	return "unknown"
}

func (m Model) clusterSummary() doctor.Summary {
	if m.doctorRep != nil && (m.doctorRep.Summary.Nodes > 0 || m.doctorRep.Summary.Status != "") {
		return m.doctorRep.Summary
	}
	if m.topo == nil {
		return doctor.Summary{}
	}
	s := doctor.Summary{Mode: m.topo.Mode, Nodes: len(m.topo.Nodes)}
	var (
		hasPrimaryMetrics bool
		hits              int64
		misses            int64
		fbKeys            int64
		fbUsedMem         int64
		fbMaxMem          int64
		fbOps             int64
		fbEvicted         int64
	)
	for _, n := range m.topo.Nodes {
		if n.Role == "replica" {
			s.Replicas++
		} else {
			s.Primaries++
		}
		if n.Err != "" {
			continue
		}
		s.ConnectedClients += n.Info.ConnectedClients
		s.BlockedClients += n.Info.BlockedClients
		hits += n.Info.KeyspaceHits
		misses += n.Info.KeyspaceMisses
		if n.Info.MemFragmentationRatio > s.MaxFragRatio {
			s.MaxFragRatio = n.Info.MemFragmentationRatio
		}
		if n.Role == "primary" {
			hasPrimaryMetrics = true
			s.TotalKeys += n.TotalKeys
			s.UsedMemory += n.Info.UsedMemory
			s.MaxMemory += n.Info.MaxMemory
			s.OpsPerSec += n.Info.InstantaneousOpsPerSec
			s.EvictedKeys += n.Info.EvictedKeys
		} else {
			fbKeys += n.TotalKeys
			fbUsedMem += n.Info.UsedMemory
			fbMaxMem += n.Info.MaxMemory
			fbOps += n.Info.InstantaneousOpsPerSec
			fbEvicted += n.Info.EvictedKeys
		}
	}
	if !hasPrimaryMetrics {
		s.TotalKeys = fbKeys
		s.UsedMemory = fbUsedMem
		s.MaxMemory = fbMaxMem
		s.OpsPerSec = fbOps
		s.EvictedKeys = fbEvicted
	}
	if s.MaxMemory > 0 {
		s.MaxMemPct = float64(s.UsedMemory) * 100.0 / float64(s.MaxMemory)
	}
	if hits+misses > 0 {
		s.HitRatePct = float64(hits) * 100.0 / float64(hits+misses)
	}
	return s
}

func (m Model) effectiveOpsAndHit(sum doctor.Summary) (ops int64, hitPct float64, isWinHit bool) {
	ops = sum.OpsPerSec
	hitPct = sum.HitRatePct
	if m.liveStats.valid {
		ops = m.liveStats.opsPerSec
		if m.liveStats.hitKnown {
			hitPct = m.liveStats.hitRatePct
			isWinHit = true
		}
	}
	return ops, hitPct, isWinHit
}

func (m Model) renderMasthead() (string, string) {
	w := max(1, m.width)
	st := m.styles

	// Row 1: keystat + [RO]/[RW] + profile/target + db<N> + engine/version/mode + HealthBadge + right poll/scan/pause status
	modeBadge := st.BadgeRO.Render("[RO]")
	row1Surface := st.Masthead1
	if !st.Color {
		modeBadge = "[RO]"
	}
	if !m.readOnly {
		row1Surface = st.Masthead1RW
		if !st.Color {
			modeBadge = "[!RW!]"
		} else {
			modeBadge = st.BadgeRW.Render("[RW]")
		}
	}

	left1 := []string{
		" " + st.Title.Render("keystat"),
		modeBadge,
		st.Title.Render(render.TruncateMiddle(m.targetLabel(), max(10, w/4))),
		st.Dim.Render(fmt.Sprintf("db%d", m.targetDB())),
	}
	if engTag := m.engineVersionModeTag(); engTag != "" && w >= 66 {
		left1 = append(left1, st.Dim.Render(render.Truncate(engTag, max(12, w/3))))
	}
	left1 = append(left1, st.HealthBadge(m.healthStatus()))
	left1Str := strings.Join(left1, " ")

	var right1 string
	switch {
	case m.pollingPaused:
		right1 = st.Warn.Render("[PAUSED]") + " "
	case m.scanning:
		right1 = st.Accent.Render("[SCANNING...]") + " "
	case m.loading && m.lastRefresh.IsZero():
		right1 = st.Dim.Render("[CONNECTING...]") + " "
	default:
		right1 = st.Dim.Render(formatPollDuration(m.pollMs)) + " "
	}
	row1 := composeBarRightPriority(left1Str, right1, w, row1Surface, st.Color)

	// Row 2: 7 workspace tabs (compact when width < 105) + compact telemetry/position
	compactTabs := w < 105
	tabsStr := " " + m.renderWorkspaceTabs(compactTabs)
	right2Str := m.renderMastheadRight2(max(10, w-lipgloss.Width(tabsStr)-2))
	row2 := composeBarRightPriority(tabsStr, right2Str, w, st.Masthead2, st.Color)

	return row1, row2
}

func (m Model) renderWorkspaceTabs(compact bool) string {
	st := m.styles
	tabs := make([]string, 0, len(orderedViews))
	for i, v := range orderedViews {
		name := v.String()
		if compact {
			name = v.ShortString()
		}
		label := fmt.Sprintf("%d:%s", i+1, name)
		if v == m.activeView {
			if !st.Color {
				tabs = append(tabs, "["+label+"]")
			} else {
				tabs = append(tabs, st.TabActive.Render(label))
			}
		} else {
			tabs = append(tabs, st.TabInactive.Render(label))
		}
	}
	sep := "  "
	if compact {
		sep = " "
	}
	return strings.Join(tabs, sep)
}

func (m Model) renderMastheadRight2(availW int) string {
	if availW < 8 {
		return ""
	}
	st := m.styles
	var parts []string

	if len(m.navStack) > 0 {
		last := m.navStack[len(m.navStack)-1]
		parts = append(parts, st.Key.Render("<-"+render.Truncate(redact.SanitizeInline(last.label), 12)))
	}

	sum := m.clusterSummary()
	ops, hitPct, isWinHit := m.effectiveOpsAndHit(sum)
	hitLabel := "hit"
	if isWinHit {
		hitLabel = "win-hit"
	}
	if availW >= 32 && sum.Nodes > 0 {
		telem := fmt.Sprintf("%s ops/s · %.1f%% %s · %s · %s keys",
			render.FormatCount(ops),
			hitPct,
			hitLabel,
			render.FormatBytes(sum.UsedMemory),
			render.FormatCount(sum.TotalKeys),
		)
		parts = append(parts, st.Dim.Render(telem))
	} else if availW >= 18 && sum.Nodes > 0 {
		telem := fmt.Sprintf("%s/s · %s", render.FormatCount(ops), render.FormatBytes(sum.UsedMemory))
		parts = append(parts, st.Dim.Render(telem))
	}

	if pos := m.currentPositionString(); pos != "" {
		parts = append(parts, st.Dim.Render(pos))
	}

	for len(parts) > 1 && lipgloss.Width(strings.Join(parts, " "))+1 > availW {
		parts = parts[1:]
	}
	joined := strings.Join(parts, " ")
	if lipgloss.Width(joined)+1 > availW {
		return render.Truncate(joined, max(1, availW-1)) + " "
	}
	return joined + " "
}

func (m Model) currentPositionString() string {
	if m.activeView == ViewWorkbench {
		return m.wbMode.String()
	}
	total := m.viewRowCount(m.activeView)
	if total <= 0 {
		return "0/0"
	}
	ts := m.tableStates[m.activeTableKey(m.activeView)]
	sel := min(max(0, ts.Selected), total-1) + 1
	return fmt.Sprintf("%d/%d", sel, total)
}

func (m Model) renderFooter() string {
	w := max(1, m.width)
	st := m.styles
	s := redact.SanitizeInline

	if bar, ok := m.renderOverlayFooter(w); ok {
		return bar
	}

	var left string
	filterStr := strings.TrimSpace(m.filters[m.activeView])
	switch {
	case m.errMsg != "":
		left = " " + st.Fail.Render("Error: "+render.Truncate(s(m.errMsg), max(12, w-20)))
	case m.activeStatusMsg() != "" && (m.activeView != ViewWorkbench || !m.wbEditing):
		left = " " + st.Pass.Render(render.Truncate(s(m.activeStatusMsg()), max(12, w/2)))
	case filterStr != "":
		left = " " + st.Warn.Render("filter: "+render.Truncate(s(filterStr), max(10, w/3))) + " " + st.Dim.Render("(X clear)")
	}
	if badge := m.breadcrumbBadge(); badge != "" {
		if left == "" {
			left = " " + badge
		} else {
			left = " " + badge + "  " + strings.TrimLeft(left, " ")
		}
	}

	hints := m.restingHints()
	if left == "" {
		return m.renderRestingFooterLine(hints, w)
	}
	availRight := max(0, w-lipgloss.Width(left)-1)
	right := m.formatHintsForWidth(hints, availRight)
	if right == "" {
		if pinned, _ := m.pinnedFooterHints(hints, max(0, w-12)); pinned != "" {
			return composeBarRightPriority(left, pinned+" ", w, st.FooterBar, st.Color)
		}
	}
	return composeBarBetween(left, right, w, st.FooterBar, st.Color)
}

func (m Model) renderOverlayFooter(w int) (string, bool) {
	st := m.styles
	s := redact.SanitizeInline
	switch m.overlay {
	case OverlayFilter:
		left := " " + st.Key.Render("/") + m.filterEditor.Render(max(8, w/2), st, true)
		right := st.Dim.Render("Enter apply · Esc cancel · !term negate ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color), true
	case OverlayCommand:
		left := " " + st.Key.Render(":") + m.cmdEditor.Render(max(10, w/2), st, true)
		right := st.Dim.Render("Tab complete · Enter run · Esc close ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color), true
	case OverlayConfirmWrite:
		left := " " + st.Warn.Render("CONFIRM WRITE") + " " + s(m.pendingWriteRedacted)
		right := st.Warn.Render("y execute") + "  " + st.Dim.Render("n/Esc cancel ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color), true
	case OverlayProfiles:
		left := " " + st.Title.Render("profiles")
		right := st.Dim.Render("Enter switch ([RO]) · j/k move · Esc close ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color), true
	case OverlayYank:
		left := " " + st.Title.Render("yank")
		keyRange := "1-3"
		if m.activeView == ViewWorkbench {
			keyRange = "1-4"
		}
		right := st.Dim.Render(keyRange + "/Enter copy · j/k move · Esc cancel ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color), true
	case OverlaySort:
		left := " " + st.Title.Render("sort")
		right := st.Dim.Render("1-9/Enter sort · S reverse · Esc cancel ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color), true
	case OverlayHelp:
		left := " " + st.Title.Render("help")
		right := st.Dim.Render("j/k scroll · g/G top/end · Esc/? close ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color), true
	default:
		return "", false
	}
}

func (m Model) breadcrumbBadge() string {
	if len(m.navStack) == 0 {
		return ""
	}
	last := m.navStack[len(m.navStack)-1]
	label := fmt.Sprintf("<- %d:%s (Esc)", int(last.view)+1, last.view.ShortString())
	if !m.styles.Color {
		return label
	}
	return m.styles.Key.Render(label)
}

func formatPollDuration(ms int64) string {
	if ms >= 1000 {
		return fmt.Sprintf("poll %.1fs", float64(ms)/1000.0)
	}
	return fmt.Sprintf("poll %dms", ms)
}

func (m Model) restingHints() [][2]string {
	if m.inspectorOpen && m.inspectorFocused {
		return [][2]string{
			{"j/k", "scroll"},
			{"Tab", "table"},
			{"z", "zoom"},
			{"w", "wrap"},
			{"y", "yank"},
			{"Esc", "close"},
		}
	}
	switch m.activeView {
	case ViewTriage:
		return [][2]string{
			{"1-7", "view"},
			{"Enter", "pivot"},
			{"Space", "inspect"},
			{"/", "filter"},
			{"s", "sort"},
			{"r", "refresh"},
			{"P", "profile"},
			{":", "cmd"},
			{"?", "help"},
			{"q", "quit"},
		}
	case ViewPrefixes:
		if m.hotKeysMode {
			return [][2]string{
				{"1-7", "view"},
				{"Enter", "inspect"},
				{"H", "prefixes"},
				{"R", "rescan"},
				{"Space", "detail"},
				{"/", "filter"},
				{"s", "sort"},
				{"y", "yank"},
				{"?", "help"},
				{"q", "quit"},
			}
		}
		return [][2]string{
			{"1-7", "view"},
			{"Enter", "inspect"},
			{"H", "hotkeys"},
			{"Space", "detail"},
			{"R", "rescan"},
			{"F", "10k"},
			{"/", "filter"},
			{"s", "sort"},
			{"y", "yank"},
			{"?", "help"},
			{"q", "quit"},
		}
	case ViewWorkbench:
		if m.wbEditing {
			return [][2]string{
				{"Enter/Ctrl+R", "run"},
				{"Up/Dn", "history"},
				{"Ctrl+U", "clear"},
				{"Esc", "nav"},
			}
		}
		return [][2]string{
			{"i/Enter", "edit"},
			{"m", "mode"},
			{"J", "json"},
			{"w", "wrap"},
			{"y", "yank"},
			{"P", "profile"},
			{":", "cmd"},
			{"?", "help"},
			{"q", "quit"},
		}
	default:
		return [][2]string{
			{"1-7", "view"},
			{"/", "filter"},
			{"Space", "inspect"},
			{"s", "sort"},
			{"r", "refresh"},
			{"P", "profile"},
			{":", "cmd"},
			{"?", "help"},
			{"q", "quit"},
		}
	}
}

func (m Model) renderHintPair(p [2]string) string {
	if !m.styles.Color {
		return p[0] + " " + p[1]
	}
	return m.styles.Key.Render(p[0]) + " " + m.styles.Dim.Render(p[1])
}

func (m Model) pinnedFooterHints(pairs [][2]string, maxW int) (string, map[string]bool) {
	if maxW <= 0 {
		return "", nil
	}
	var hasHelp, hasQuit bool
	var helpPair, quitPair [2]string
	for _, p := range pairs {
		if p[0] == "?" && p[1] == "help" {
			hasHelp, helpPair = true, p
		} else if p[0] == "q" && p[1] == "quit" {
			hasQuit, quitPair = true, p
		}
	}
	if hasHelp && hasQuit {
		both := m.renderHintPair(helpPair) + "  " + m.renderHintPair(quitPair)
		if lipgloss.Width(both) <= maxW {
			return both, map[string]bool{"?": true, "q": true}
		}
	}
	if hasHelp {
		h := m.renderHintPair(helpPair)
		if lipgloss.Width(h) <= maxW {
			return h, map[string]bool{"?": true}
		}
	}
	if hasQuit {
		q := m.renderHintPair(quitPair)
		if lipgloss.Width(q) <= maxW {
			return q, map[string]bool{"q": true}
		}
	}
	return "", nil
}

func (m Model) renderRestingFooterLine(pairs [][2]string, width int) string {
	st := m.styles
	allRendered := make([]string, len(pairs))
	for i, p := range pairs {
		allRendered[i] = m.renderHintPair(p)
	}
	full := " " + strings.Join(allRendered, "  ") + " "
	if lipgloss.Width(full) <= width {
		return renderSurfaceLine(full, width, st.FooterBar, st.Color)
	}
	if pinned, pinnedSet := m.pinnedFooterHints(pairs, max(0, width-2)); pinned != "" {
		right := pinned + " "
		availLeft := max(0, width-lipgloss.Width(right)-2)
		kept := make([]string, 0, len(pairs))
		used := 1
		for _, p := range pairs {
			if pinnedSet[p[0]] {
				continue
			}
			rendered := m.renderHintPair(p)
			pw := lipgloss.Width(rendered)
			sepW := 0
			if len(kept) > 0 {
				sepW = 2
			}
			if used+sepW+pw > availLeft {
				break
			}
			kept = append(kept, rendered)
			used += sepW + pw
		}
		left := ""
		if len(kept) > 0 {
			left = " " + strings.Join(kept, "  ")
		}
		return composeBarRightPriority(left, right, width, st.FooterBar, st.Color)
	}
	right := m.formatHintsForWidth(pairs, max(0, width-1))
	return renderSurfaceLine(" "+strings.TrimLeft(right, " "), width, st.FooterBar, st.Color)
}

func (m Model) formatHintsForWidth(pairs [][2]string, maxW int) string {
	if maxW <= 0 || len(pairs) == 0 {
		return ""
	}
	allRendered := make([]string, len(pairs))
	for i, p := range pairs {
		allRendered[i] = m.renderHintPair(p)
	}
	full := strings.Join(allRendered, "  ") + " "
	if lipgloss.Width(full) <= maxW {
		return full
	}

	pinned, pinnedSet := m.pinnedFooterHints(pairs, max(0, maxW-1))
	hasPinned := pinned != ""
	reserve := 0
	if hasPinned {
		reserve = lipgloss.Width(pinned)
	}

	kept := make([]string, 0, len(pairs))
	used := 1
	for _, p := range pairs {
		if hasPinned && pinnedSet[p[0]] {
			continue
		}
		rendered := m.renderHintPair(p)
		pw := lipgloss.Width(rendered)
		sepW := 0
		if len(kept) > 0 {
			sepW = 2
		}
		extraPinned := 0
		if hasPinned {
			extraPinned = 2 + reserve
		}
		if used+sepW+pw+extraPinned > maxW {
			break
		}
		kept = append(kept, rendered)
		used += sepW + pw
	}
	if hasPinned {
		kept = append(kept, pinned)
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "  ") + " "
}

func (m Model) renderHelpOverlay(width, bodyHeight int) []string {
	if width <= 0 || bodyHeight <= 0 {
		return nil
	}
	st := m.styles
	lines := m.helpLines()
	contentH := max(1, bodyHeight-1)
	total := len(lines)
	off := min(max(0, m.helpScroll), max(0, total-contentH))
	rangeLabel := "0/0 · j/k scroll"
	if total > 0 {
		end := min(total, off+contentH)
		rangeLabel = fmt.Sprintf("%d-%d/%d · j/k scroll", off+1, end, total)
	}
	hdr := composeBarRightPriority(" "+st.Title.Render("HELP · Keybindings & Reference"), st.Dim.Render(rangeLabel)+" ", width, st.BandHeader, st.Color)
	if bodyHeight == 1 {
		return []string{hdr}
	}
	out := make([]string, 0, bodyHeight)
	out = append(out, hdr)
	out = append(out, sliceAndClampLines(lines, off, contentH, width, false)...)
	return padLinesToHeight(out, bodyHeight)
}

func (m Model) helpLines() []string {
	st := m.styles
	w := max(40, m.width)
	keyW := 16
	descW := max(16, w-keyW-4)
	indent := strings.Repeat(" ", keyW+3)
	var out []string
	for _, sec := range helpSections {
		out = append(out, " "+st.Section.Render(sec.Title))
		for _, r := range sec.Rows {
			keyCol := st.Key.Render(render.PadRight(render.Truncate(r.Key, keyW), keyW))
			wrapped := wrapLine(r.Desc, descW)
			if len(wrapped) == 0 {
				out = append(out, "  "+keyCol)
				continue
			}
			out = append(out, "  "+keyCol+" "+st.Value.Render(wrapped[0]))
			for _, cont := range wrapped[1:] {
				out = append(out, indent+st.Value.Render(cont))
			}
		}
		out = append(out, "")
	}
	return out
}
