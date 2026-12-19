package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
)

// viewCache memoizes filtered/sorted prefix lists and O(1) key-index maps so
// navigating 50,000+ prefixes renders in <1ms per keypress.
type viewCache struct {
	mu             sync.Mutex
	prefixFirstPtr *model.PrefixStat
	prefixSrcLen   int
	prefixFilter   string
	prefixSortCol  int
	prefixSortDesc bool
	prefixes       []model.PrefixStat
	prefixIndex    map[string]int
}

func (m Model) getFilteredPrefixes() ([]model.PrefixStat, map[string]int) {
	if m.prefixRep == nil || len(m.prefixRep.Prefixes) == 0 {
		return nil, nil
	}
	src := m.prefixRep.Prefixes
	filter := m.filters[ViewPrefixes]
	ts := m.tableStates[ViewPrefixes]
	firstPtr := &src[0]

	if m.cache != nil {
		m.cache.mu.Lock()
		if m.cache.prefixFirstPtr == firstPtr &&
			m.cache.prefixSrcLen == len(src) &&
			m.cache.prefixFilter == filter &&
			m.cache.prefixSortCol == ts.SortCol &&
			m.cache.prefixSortDesc == ts.SortDesc {
			res := m.cache.prefixes
			idx := m.cache.prefixIndex
			m.cache.mu.Unlock()
			return res, idx
		}
		m.cache.mu.Unlock()
	}

	cf := compileFilter(filter)
	out := make([]model.PrefixStat, 0, len(src))
	if cf.empty {
		out = append(out, src...)
	} else {
		for _, p := range src {
			if cf.matches(p.Pattern, p.TopPrefix, p.DominantType, p.ExampleKey) {
				out = append(out, p)
			}
		}
	}

	sortPrefixes(out, ts.SortCol, ts.SortDesc)
	idxMap := make(map[string]int, len(out))
	for i := range out {
		idxMap[out[i].Pattern] = i
	}

	if m.cache != nil {
		m.cache.mu.Lock()
		m.cache.prefixFirstPtr = firstPtr
		m.cache.prefixSrcLen = len(src)
		m.cache.prefixFilter = filter
		m.cache.prefixSortCol = ts.SortCol
		m.cache.prefixSortDesc = ts.SortDesc
		m.cache.prefixes = out
		m.cache.prefixIndex = idxMap
		m.cache.mu.Unlock()
	}
	return out, idxMap
}

func sortPrefixes(rows []model.PrefixStat, sortCol int, desc bool) {
	if len(rows) <= 1 || sortCol < 0 {
		return
	}
	slices.SortFunc(rows, func(a, b model.PrefixStat) int {
		var c int
		switch sortCol {
		case 0:
			c = cmp.Compare(a.Pattern, b.Pattern)
		case 1:
			c = cmp.Compare(a.DominantType, b.DominantType)
		case 2:
			c = cmp.Compare(a.EstBytes, b.EstBytes)
		case 3:
			c = cmp.Compare(a.MemorySharePct, b.MemorySharePct)
		case 4:
			c = cmp.Compare(a.EstKeys, b.EstKeys)
		case 5:
			c = cmp.Compare(a.NoTTLPct, b.NoTTLPct)
		case 6:
			c = cmp.Compare(a.IdleP50Seconds, b.IdleP50Seconds)
		default:
			c = cmp.Compare(a.EstBytes, b.EstBytes)
		}
		if c == 0 {
			c = cmp.Compare(a.Pattern, b.Pattern)
		}
		if desc {
			return -c
		}
		return c
	})
}

func (m Model) activeFindings() []doctor.Finding {
	var base []doctor.Finding
	if m.doctorRep != nil {
		base = m.doctorRep.Findings
	}
	merged := mergeMissingTTLFinding(base, m.prefixRep)
	cf := compileFilter(m.filters[ViewTriage])
	var out []doctor.Finding
	for _, f := range merged {
		target := formatFindingTarget(f)
		if cf.matches(string(f.Severity), f.Code, f.Title, f.Explanation, target) {
			out = append(out, f)
		}
	}
	ts := m.tableStates[ViewTriage]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b doctor.Finding) int {
			var c int
			switch ts.SortCol {
			case 0:
				c = cmp.Compare(severityOrder(a.Severity), severityOrder(b.Severity))
			case 1:
				c = cmp.Compare(a.Code, b.Code)
			case 2:
				c = cmp.Compare(a.Title, b.Title)
			default:
				c = cmp.Compare(severityOrder(a.Severity), severityOrder(b.Severity))
			}
			if c == 0 {
				c = cmp.Compare(a.Code, b.Code)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) filteredNodes() []client.NodeSnapshot {
	if m.topo == nil || len(m.topo.Nodes) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewNodes])
	out := make([]client.NodeSnapshot, 0, len(m.topo.Nodes))
	for _, n := range m.topo.Nodes {
		state := nodeStateLabel(n)
		if cf.matches(n.Role, n.Addr, fmt.Sprintf("shard%d", n.ShardIndex), fmt.Sprintf("s%d", n.ShardIndex), state, n.Info.Engine, n.Info.Version) {
			out = append(out, n)
		}
	}
	ts := m.tableStates[ViewNodes]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b client.NodeSnapshot) int {
			var c int
			switch ts.SortCol {
			case 0:
				c = cmp.Compare(a.Role, b.Role)
			case 1:
				c = cmp.Compare(a.ShardIndex, b.ShardIndex)
			case 2:
				c = cmp.Compare(a.Addr, b.Addr)
			case 3:
				c = cmp.Compare(a.SlotCount, b.SlotCount)
			case 4:
				c = cmp.Compare(a.TotalKeys, b.TotalKeys)
			case 5:
				c = cmp.Compare(a.Info.UsedMemory, b.Info.UsedMemory)
			case 7:
				c = cmp.Compare(a.Info.InstantaneousOpsPerSec, b.Info.InstantaneousOpsPerSec)
			case 9:
				c = cmp.Compare(a.PingRTTMillis, b.PingRTTMillis)
			default:
				c = cmp.Compare(a.ShardIndex, b.ShardIndex)
			}
			if c == 0 {
				c = cmp.Compare(a.Addr, b.Addr)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) filteredStreams() []client.StreamInfo {
	if len(m.streams) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewStreams])
	out := make([]client.StreamInfo, 0, len(m.streams))
	for _, s := range m.streams {
		if cf.matches(s.Key, s.Node, s.LastGeneratedID) {
			out = append(out, s)
		}
	}
	ts := m.tableStates[ViewStreams]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b client.StreamInfo) int {
			var c int
			switch ts.SortCol {
			case 0:
				c = cmp.Compare(a.Key, b.Key)
			case 2:
				c = cmp.Compare(a.Length, b.Length)
			case 3:
				c = cmp.Compare(a.GroupsCount, b.GroupsCount)
			case 4:
				c = cmp.Compare(a.TotalPending, b.TotalPending)
			case 5:
				c = cmp.Compare(a.MaxLag, b.MaxLag)
			default:
				c = cmp.Compare(a.TotalPending, b.TotalPending)
			}
			if c == 0 {
				c = cmp.Compare(a.Key, b.Key)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) filteredSlowlog() []client.SlowlogEntry {
	if len(m.slowlog) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewSlowlog])
	out := make([]client.SlowlogEntry, 0, len(m.slowlog))
	for _, e := range m.slowlog {
		cmdStr := formatRedactedCommand(e.Args)
		if cf.matches(strconv.FormatInt(e.ID, 10), e.Node, e.ClientAddr, e.ClientName, cmdStr) {
			out = append(out, e)
		}
	}
	ts := m.tableStates[ViewSlowlog]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b client.SlowlogEntry) int {
			var c int
			switch ts.SortCol {
			case 0:
				c = cmp.Compare(a.ID, b.ID)
			case 1:
				c = cmp.Compare(a.Timestamp.UnixNano(), b.Timestamp.UnixNano())
			case 2:
				c = cmp.Compare(a.DurationUs, b.DurationUs)
			case 3:
				c = cmp.Compare(a.Node, b.Node)
			case 5:
				c = cmp.Compare(formatRedactedCommand(a.Args), formatRedactedCommand(b.Args))
			default:
				c = cmp.Compare(a.Timestamp.UnixNano(), b.Timestamp.UnixNano())
			}
			if c == 0 {
				c = cmp.Compare(a.ID, b.ID)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) filteredClients() []client.ClientConn {
	if len(m.clients) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewClients])
	out := make([]client.ClientConn, 0, len(m.clients))
	for _, c := range m.clients {
		if cf.matches(c.ID, c.Addr, c.Name, c.User, c.Cmd, c.Flags, c.Node) {
			out = append(out, c)
		}
	}
	ts := m.tableStates[ViewClients]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b client.ClientConn) int {
			var c int
			switch ts.SortCol {
			case 1:
				c = cmp.Compare(a.Addr, b.Addr)
			case 6:
				c = cmp.Compare(a.IdleSec, b.IdleSec)
			case 7:
				c = cmp.Compare(a.AgeSec, b.AgeSec)
			case 8:
				c = cmp.Compare(a.QBufBytes, b.QBufBytes)
			case 9:
				c = cmp.Compare(a.OMemBytes, b.OMemBytes)
			default:
				c = cmp.Compare(a.OMemBytes, b.OMemBytes)
			}
			if c == 0 {
				c = cmp.Compare(a.Addr, b.Addr)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) targetLabel() string {
	s := redact.SanitizeInline
	if strings.TrimSpace(m.profileName) != "" {
		return s(m.profileName)
	}
	if m.client != nil && m.client.Target() != nil {
		if m.client.Target().DisplayURL != "" {
			return s(m.client.Target().DisplayURL)
		}
		if m.client.Target().Addr != "" {
			return s(m.client.Target().Addr)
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

func (m Model) engineName() string {
	if m.doctorRep != nil && m.doctorRep.Summary.Engine != "" {
		return m.doctorRep.Summary.Engine
	}
	if m.topo != nil {
		for _, n := range m.topo.Nodes {
			if n.Info.Engine != "" {
				return n.Info.Engine
			}
		}
	}
	return ""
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
	parts := make([]string, 0, 3)
	if eng != "" {
		parts = append(parts, eng)
	}
	if ver != "" {
		parts = append(parts, ver)
	}
	if mode != "" {
		parts = append(parts, mode)
	}
	return strings.Join(parts, " ")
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
	var hits, misses int64
	for _, n := range m.topo.Nodes {
		if n.Role == "replica" {
			s.Replicas++
		} else {
			s.Primaries++
		}
		if n.Err != "" {
			continue
		}
		s.OpsPerSec += n.Info.InstantaneousOpsPerSec
		s.EvictedKeys += n.Info.EvictedKeys
		s.ConnectedClients += n.Info.ConnectedClients
		s.BlockedClients += n.Info.BlockedClients
		if n.Info.MemFragmentationRatio > s.MaxFragRatio {
			s.MaxFragRatio = n.Info.MemFragmentationRatio
		}
		if n.Role != "replica" || s.Primaries == 0 {
			s.TotalKeys += n.TotalKeys
			s.UsedMemory += n.Info.UsedMemory
			s.MaxMemory += n.Info.MaxMemory
			hits += n.Info.KeyspaceHits
			misses += n.Info.KeyspaceMisses
		}
	}
	if s.MaxMemory > 0 {
		s.MaxMemPct = float64(s.UsedMemory) * 100.0 / float64(s.MaxMemory)
	}
	if hits+misses > 0 {
		s.HitRatePct = float64(hits) * 100.0 / float64(hits+misses)
	}
	return s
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
		right1 = st.Dim.Render(fmt.Sprintf("%dms", m.pollMs)) + " "
	}
	row1 := composeBarBetween(left1Str, right1, w, row1Surface, st.Color)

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
	if availW >= 32 && sum.Nodes > 0 {
		telem := fmt.Sprintf("%s ops/s · %.1f%% hit · %s · %s keys",
			render.FormatCount(sum.OpsPerSec),
			sum.HitRatePct,
			render.FormatBytes(sum.UsedMemory),
			render.FormatCount(sum.TotalKeys),
		)
		parts = append(parts, st.Dim.Render(telem))
	} else if availW >= 18 && sum.Nodes > 0 {
		telem := fmt.Sprintf("%s/s · %s", render.FormatCount(sum.OpsPerSec), render.FormatBytes(sum.UsedMemory))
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
	ts := m.tableStates[m.activeView]
	sel := min(max(0, ts.Selected), total-1) + 1
	return fmt.Sprintf("%d/%d", sel, total)
}

func (m Model) renderFooter() string {
	w := max(1, m.width)
	st := m.styles
	s := redact.SanitizeInline

	switch m.overlay {
	case OverlayFilter:
		left := " " + st.Key.Render("/") + m.filterEditor.Render(max(8, w/2), st, true)
		right := st.Dim.Render("Enter apply · Esc cancel · !term negate ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color)
	case OverlayCommand:
		left := " " + st.Key.Render(":") + m.cmdEditor.Render(max(10, w/2), st, true)
		right := st.Dim.Render("Tab complete · Enter run · Esc close ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color)
	case OverlayConfirmWrite:
		left := " " + st.Warn.Render("CONFIRM WRITE") + " " + s(m.pendingWriteRedacted)
		right := st.Warn.Render("y execute") + "  " + st.Dim.Render("n/Esc cancel ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color)
	case OverlayProfiles:
		left := " " + st.Title.Render("profiles")
		right := st.Dim.Render("Enter switch ([RO]) · j/k move · Esc close ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color)
	case OverlayYank:
		left := " " + st.Title.Render("yank")
		keyRange := "1-3"
		if m.activeView == ViewWorkbench {
			keyRange = "1-4"
		}
		right := st.Dim.Render(keyRange + "/Enter copy · j/k move · Esc cancel ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color)
	case OverlaySort:
		left := " " + st.Title.Render("sort")
		right := st.Dim.Render("1-9/Enter sort · S reverse · Esc cancel ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color)
	case OverlayHelp:
		left := " " + st.Title.Render("help")
		right := st.Dim.Render("j/k scroll · g/G top/end · Esc/? close ")
		return composeBarBetween(left, right, w, st.FooterBar, st.Color)
	}

	var left string
	filterStr := strings.TrimSpace(m.filters[m.activeView])
	switch {
	case m.errMsg != "":
		left = " " + st.Fail.Render("Error: "+render.Truncate(s(m.errMsg), max(12, w-20)))
	case m.activeStatusMsg() != "":
		left = " " + st.Pass.Render(render.Truncate(s(m.activeStatusMsg()), max(12, w/2)))
	case filterStr != "":
		left = " " + st.Warn.Render("filter: "+render.Truncate(s(filterStr), max(10, w/3))) + " " + st.Dim.Render("(X clear)")
	}

	availRight := max(0, w-lipgloss.Width(left)-1)
	right := m.formatHintsForWidth(m.restingHints(), availRight)
	if left == "" {
		return renderSurfaceLine(" "+strings.TrimLeft(right, " "), w, st.FooterBar, st.Color)
	}
	return composeBarBetween(left, right, w, st.FooterBar, st.Color)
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
		return [][2]string{
			{"1-7", "view"},
			{"Enter", "workbench"},
			{"Space", "inspect"},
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

func (m Model) formatHintsForWidth(pairs [][2]string, maxW int) string {
	if maxW <= 0 || len(pairs) == 0 {
		return ""
	}
	st := m.styles
	kept := make([]string, 0, len(pairs))
	used := 1
	for _, p := range pairs {
		var rendered string
		if !st.Color {
			rendered = p[0] + " " + p[1]
		} else {
			rendered = st.Key.Render(p[0]) + " " + st.Dim.Render(p[1])
		}
		pw := lipgloss.Width(rendered)
		sepW := 0
		if len(kept) > 0 {
			sepW = 2
		}
		if used+sepW+pw > maxW {
			break
		}
		kept = append(kept, rendered)
		used += sepW + pw
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "  ") + " "
}

func (m Model) renderBodyLines(bodyHeight int) []string {
	if bodyHeight <= 0 {
		return nil
	}
	w := max(1, m.width)

	if m.overlay == OverlayHelp {
		return sliceAndClampLines(m.helpLines(), m.helpScroll, bodyHeight, w, false)
	}

	var base []string
	if m.activeView == ViewWorkbench {
		base = m.renderWorkbenchView(w, bodyHeight)
	} else {
		base = m.composeAdaptiveSplit(w, bodyHeight, func(pw, ph int) []string {
			return m.renderPrimaryWorkspace(pw, ph)
		})
	}

	switch m.overlay {
	case OverlayYank:
		opts := m.buildYankOptions()
		rows := make([]string, 0, len(opts))
		for _, o := range opts {
			rows = append(rows, fmt.Sprintf(" %s  %s ", m.styles.Key.Render(string(o.Key)), m.styles.Value.Render(o.Label)))
		}
		if len(rows) == 0 {
			rows = []string{" " + m.styles.Dim.Render("(nothing selected to yank) ")}
		}
		base = m.overlayBottomRightCard(base, "y: Yank", rows)

	case OverlaySort:
		opts := m.buildSortOptions()
		rows := make([]string, 0, len(opts)+1)
		for _, o := range opts {
			rows = append(rows, fmt.Sprintf(" %s  %s ", m.styles.Key.Render(string(o.Key)), m.styles.Value.Render(o.Label)))
		}
		rows = append(rows, fmt.Sprintf(" %s  %s ", m.styles.Key.Render("S"), m.styles.Value.Render("Reverse direction")))
		base = m.overlayBottomRightCard(base, "s: Sort Column", rows)

	case OverlayCommand:
		base = m.overlayBottomDrawer(base, m.renderCommandDrawerLines(min(9, bodyHeight)))

	case OverlayConfirmWrite:
		base = m.overlayBottomDrawer(base, m.renderConfirmDrawerLines())

	case OverlayProfiles:
		drawerH := min(min(9, max(3, len(m.profileList)+2)), bodyHeight)
		base = m.overlayBottomDrawer(base, m.renderProfilesDrawerLines(drawerH))
	}

	return padLinesToHeight(base, bodyHeight)
}

func (m Model) renderPrimaryWorkspace(width, height int) []string {
	switch m.activeView {
	case ViewTriage:
		return m.renderTriageView(width, height)
	case ViewPrefixes:
		return m.renderPrefixesView(width, height)
	case ViewNodes:
		return m.renderNodesTable(width, height)
	case ViewStreams:
		return m.renderStreamsTable(width, height)
	case ViewSlowlog:
		return m.renderSlowlogView(width, height)
	case ViewClients:
		return m.renderClientsTable(width, height)
	default:
		return make([]string, height)
	}
}

func (m Model) renderTriageView(width, height int) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	st := m.styles
	sum := m.clusterSummary()
	maxMemLabel := "unbounded"
	if sum.MaxMemory > 0 {
		maxMemLabel = fmt.Sprintf("%s (%.0f%%)", render.FormatBytes(sum.MaxMemory), sum.MaxMemPct)
	}
	kpi1 := fmt.Sprintf(" %s %s   %s %.1f%%   %s %s/%s   %s %.2fx",
		st.Section.Render("OPS/S:"), st.Title.Render(render.FormatCount(sum.OpsPerSec)),
		st.Section.Render("HIT:"), sum.HitRatePct,
		st.Section.Render("MEM:"), st.Value.Render(render.FormatBytes(sum.UsedMemory)), maxMemLabel,
		st.Section.Render("FRAG:"), sum.MaxFragRatio,
	)
	kpi2 := fmt.Sprintf(" %s %s   %s %d/%d   %s %dp/%dr   %s %s",
		st.Section.Render("EVICT:"), st.Value.Render(render.FormatCount(sum.EvictedKeys)),
		st.Section.Render("CLIENTS(conn/blk):"), sum.ConnectedClients, sum.BlockedClients,
		st.Section.Render("NODES(pri/rep):"), sum.Primaries, sum.Replicas,
		st.Section.Render("KEYS:"), st.Value.Render(render.FormatCount(sum.TotalKeys)),
	)

	var out []string
	if height >= 5 {
		out = append(out, render.Truncate(kpi1, width), render.Truncate(kpi2, width))
	} else if height >= 3 {
		out = append(out, render.Truncate(kpi1, width))
	}

	tableH := max(1, height-len(out))
	findings := m.activeFindings()
	cols := []Column{
		{Title: "SEV", MinWidth: 6, Weight: 0},
		{Title: "CODE", MinWidth: 18, Weight: 2, TruncMiddle: true},
		{Title: "TITLE", MinWidth: 20, Weight: 4},
		{Title: "TARGET", MinWidth: 12, Weight: 2, TruncMiddle: true},
	}
	ts := m.tableStates[ViewTriage]
	s := redact.SanitizeInline
	emptyHint := "No active diagnostic findings (cluster healthy)"
	if m.filters[ViewTriage] != "" {
		emptyHint = "No findings match filter (press X to clear)"
	} else if m.prefixRep == nil {
		emptyHint = "No active findings (press 2 to run prefix/TTL scan)"
	}

	tableLines := renderVirtualStyledTable(
		cols,
		len(findings),
		func(i int) string { return findingEntityKey(findings[i]) },
		nil,
		func(i int) TableRow {
			f := findings[i]
			sevTxt, sevTone := findingSeverityCell(f.Severity)
			return TableRow{
				Key: findingEntityKey(f),
				Cells: []Cell{
					{Text: sevTxt, Tone: sevTone},
					{Text: s(f.Code), Tone: ToneAccent, TruncMiddle: true},
					{Text: s(f.Title), Tone: ToneBright},
					{Text: formatFindingTarget(f), Tone: ToneDim, TruncMiddle: true},
				},
			}
		},
		&ts,
		width,
		tableH,
		emptyHint,
		st,
	)
	out = append(out, tableLines...)
	return padLinesToHeight(out, height)
}

func (m Model) renderPrefixesView(width, height int) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	st := m.styles
	var out []string
	if height >= 4 {
		left := " PREFIX PROFILER"
		right := "R rescan(2k) · F deep(10k) "
		if m.scanning {
			left = fmt.Sprintf(" PREFIX PROFILER [SCANNING %d keys...]", m.scanSampleSize)
		} else if m.prefixRep != nil {
			srcTag := "[primary]"
			if m.prefixRep.UsedReplica {
				srcTag = "[replica]"
			}
			conf := ""
			if m.prefixRep.ConfidencePct > 0 {
				conf = fmt.Sprintf(" ±%.1f%%", m.prefixRep.ConfidencePct)
			}
			if width < 95 {
				left = fmt.Sprintf(" %s %s/%s%s · %s · no-TTL %.0f%%",
					srcTag,
					render.FormatCount(m.prefixRep.SampledKeys),
					render.FormatCount(m.prefixRep.TotalDBKeys),
					conf,
					render.FormatBytes(m.prefixRep.EstTotalBytes),
					m.prefixRep.NoTTLPct,
				)
			} else {
				left = fmt.Sprintf(" %s sampled %s/%s keys%s · est %s · no-TTL %.1f%%",
					srcTag,
					render.FormatCount(m.prefixRep.SampledKeys),
					render.FormatCount(m.prefixRep.TotalDBKeys),
					conf,
					render.FormatBytes(m.prefixRep.EstTotalBytes),
					m.prefixRep.NoTTLPct,
				)
			}
		}
		out = append(out, composeBarRightPriority(left, st.Dim.Render(right), width, st.Masthead2, st.Color))
	}

	rows, idxMap := m.getFilteredPrefixes()
	cols := []Column{
		{Title: "PATTERN", MinWidth: 16, Weight: 4, TruncMiddle: true},
		{Title: "TYPE", MinWidth: 6, Weight: 0},
		{Title: "EST_MEM", MinWidth: 8, Weight: 1, RightAlign: true},
		{Title: "SHARE", MinWidth: 6, Weight: 0, RightAlign: true},
		{Title: "EST_KEYS", MinWidth: 8, Weight: 1, RightAlign: true},
		{Title: "NO_TTL%", MinWidth: 7, Weight: 0, RightAlign: true},
		{Title: "IDLE_P50", MinWidth: 8, Weight: 0, RightAlign: true, HideBelow: narrowTableWidth},
	}
	ts := m.tableStates[ViewPrefixes]
	s := redact.SanitizeInline
	emptyHint := "Press R to run a 2,000-key replica-preferred prefix scan"
	if m.scanning {
		emptyHint = "Scanning keyspace prefixes..."
	} else if m.filters[ViewPrefixes] != "" {
		emptyHint = "No prefixes match filter (press X to clear)"
	} else if m.prefixRep != nil && len(m.prefixRep.Prefixes) == 0 {
		emptyHint = "No keys found (press R to rescan)"
	}

	tableH := max(1, height-len(out))
	tableLines := renderVirtualStyledTable(
		cols,
		len(rows),
		func(i int) string { return rows[i].Pattern },
		func(k string) int {
			if idx, ok := idxMap[k]; ok {
				return idx
			}
			return -1
		},
		func(i int) TableRow {
			p := rows[i]
			noTTLTone := ToneDim
			if p.NoTTLPct >= 95 {
				noTTLTone = ToneWarn
			} else if p.NoTTLPct > 0 {
				noTTLTone = ToneDefault
			}
			return TableRow{
				Key: p.Pattern,
				Cells: []Cell{
					{Text: s(p.Pattern), Tone: ToneBright, TruncMiddle: true},
					{Text: dashEmpty(s(p.DominantType)), Tone: ToneAccent},
					{Text: render.FormatBytes(p.EstBytes), Tone: ToneDefault},
					{Text: fmt.Sprintf("%.1f%%", p.MemorySharePct), Tone: ToneDefault},
					{Text: render.FormatCount(p.EstKeys), Tone: ToneDefault},
					{Text: fmt.Sprintf("%.1f%%", p.NoTTLPct), Tone: noTTLTone},
					{Text: render.FormatDurationSec(p.IdleP50Seconds), Tone: ToneDim},
				},
			}
		},
		&ts,
		width,
		tableH,
		emptyHint,
		st,
	)
	out = append(out, tableLines...)
	return padLinesToHeight(out, height)
}

func (m Model) isClusterTopology() bool {
	if m.topo == nil {
		return false
	}
	return strings.EqualFold(m.topo.Mode, "cluster") ||
		m.topo.SlotsAssigned > 0 ||
		m.topo.UnassignedSlots > 0 ||
		m.topo.MigratingSlots > 0 ||
		m.topo.ImportingSlots > 0
}

func (m Model) renderNodesTable(width, height int) []string {
	s := redact.SanitizeInline
	rows := m.filteredNodes()
	isCluster := m.isClusterTopology()
	cols := []Column{
		{Title: "ROLE", MinWidth: 4, Weight: 0},
		{Title: "SHARD", MinWidth: 5, Weight: 0, RightAlign: true, HideBelow: narrowTableWidth},
		{Title: "ADDR", MinWidth: 11, Weight: 3, TruncMiddle: true},
		{Title: "SLOTS", MinWidth: 5, Weight: 0, RightAlign: true},
		{Title: "KEYS", MinWidth: 6, Weight: 1, RightAlign: true},
		{Title: "MEM", MinWidth: 7, Weight: 1, RightAlign: true},
		{Title: "MAXMEM%", MinWidth: 7, Weight: 0, RightAlign: true},
		{Title: "OPS/S", MinWidth: 6, Weight: 1, RightAlign: true},
		{Title: "HIT%", MinWidth: 5, Weight: 0, RightAlign: true, HideBelow: narrowTableWidth},
		{Title: "RTT", MinWidth: 6, Weight: 0, RightAlign: true},
		{Title: "STATE", MinWidth: 6, Weight: 1},
	}
	ts := m.tableStates[ViewNodes]
	emptyHint := "No nodes discovered"
	if m.filters[ViewNodes] != "" {
		emptyHint = "No nodes match filter (press X to clear)"
	}
	return renderVirtualStyledTable(
		cols,
		len(rows),
		func(i int) string { return nodeEntityKey(rows[i]) },
		nil,
		func(i int) TableRow {
			n := rows[i]
			role := "pri"
			roleTone := ToneAccent
			if n.Role == "replica" {
				role = "rep"
				roleTone = ToneDim
			}
			shardTxt := "-"
			if isCluster || n.ShardIndex > 0 || len(n.Slots) > 0 || n.SlotCount > 0 {
				shardTxt = fmt.Sprintf("s%d", n.ShardIndex)
			}
			maxMemPct := "-"
			maxMemTone := ToneDim
			if n.Info.MaxMemory > 0 {
				pct := float64(n.Info.UsedMemory) * 100.0 / float64(n.Info.MaxMemory)
				maxMemPct = fmt.Sprintf("%.0f%%", pct)
				if pct >= 90 {
					maxMemTone = ToneFail
				} else if pct >= 80 {
					maxMemTone = ToneWarn
				} else {
					maxMemTone = ToneDefault
				}
			}
			stateTxt := nodeStateLabel(n)
			stateTone := TonePass
			if n.Err != "" || stateTxt == "fail" || stateTxt == "disconnected" {
				stateTone = ToneFail
			} else if stateTxt != "ok" && stateTxt != "connected" && stateTxt != "online" {
				stateTone = ToneWarn
			}
			return TableRow{
				Key: nodeEntityKey(n),
				Cells: []Cell{
					{Text: role, Tone: roleTone},
					{Text: shardTxt, Tone: ToneDim},
					{Text: s(n.Addr), Tone: ToneBright, TruncMiddle: true},
					{Text: strconv.Itoa(n.SlotCount), Tone: ToneDim},
					{Text: render.FormatCount(n.TotalKeys), Tone: ToneDefault},
					{Text: render.FormatBytes(n.Info.UsedMemory), Tone: ToneDefault},
					{Text: maxMemPct, Tone: maxMemTone},
					{Text: render.FormatCount(n.Info.InstantaneousOpsPerSec), Tone: ToneDefault},
					{Text: fmt.Sprintf("%.0f%%", n.Info.HitRatePct), Tone: ToneDefault},
					{Text: fmt.Sprintf("%.1fms", n.PingRTTMillis), Tone: ToneDim},
					{Text: stateTxt, Tone: stateTone},
				},
			}
		},
		&ts,
		width,
		height,
		emptyHint,
		m.styles,
	)
}

func (m Model) renderStreamsTable(width, height int) []string {
	s := redact.SanitizeInline
	rows := m.filteredStreams()
	cols := []Column{
		{Title: "STREAM", MinWidth: 16, Weight: 4, TruncMiddle: true},
		{Title: "NODE", MinWidth: 12, Weight: 2, TruncMiddle: true},
		{Title: "LEN", MinWidth: 7, Weight: 1, RightAlign: true},
		{Title: "GROUPS", MinWidth: 6, Weight: 0, RightAlign: true},
		{Title: "PENDING", MinWidth: 7, Weight: 1, RightAlign: true},
		{Title: "MAX_LAG", MinWidth: 7, Weight: 1, RightAlign: true},
		{Title: "LAST_ID", MinWidth: 14, Weight: 2, TruncMiddle: true, HideBelow: narrowTableWidth},
	}
	ts := m.tableStates[ViewStreams]
	emptyHint := "No streams discovered"
	if m.filters[ViewStreams] != "" {
		emptyHint = "No streams match filter (press X to clear)"
	}
	return renderVirtualStyledTable(
		cols,
		len(rows),
		func(i int) string { return streamEntityKey(rows[i]) },
		nil,
		func(i int) TableRow {
			st := rows[i]
			pendTone := ToneDefault
			if st.TotalPending > 0 {
				pendTone = ToneWarn
			}
			lagTone := ToneDim
			if st.MaxLag > 0 {
				lagTone = ToneWarn
			}
			return TableRow{
				Key: streamEntityKey(st),
				Cells: []Cell{
					{Text: s(st.Key), Tone: ToneBright, TruncMiddle: true},
					{Text: dashEmpty(s(st.Node)), Tone: ToneDim, TruncMiddle: true},
					{Text: render.FormatCount(st.Length), Tone: ToneDefault},
					{Text: strconv.FormatInt(st.GroupsCount, 10), Tone: ToneDefault},
					{Text: render.FormatCount(st.TotalPending), Tone: pendTone},
					{Text: render.FormatCount(st.MaxLag), Tone: lagTone},
					{Text: dashEmpty(s(st.LastGeneratedID)), Tone: ToneDim, TruncMiddle: true},
				},
			}
		},
		&ts,
		width,
		height,
		emptyHint,
		m.styles,
	)
}

func (m Model) renderSlowlogView(width, height int) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	st := m.styles
	s := redact.SanitizeInline
	var out []string
	if len(m.latencyEvents) > 0 && height >= 4 {
		top := make([]string, 0, min(3, len(m.latencyEvents)))
		for i := 0; i < min(3, len(m.latencyEvents)); i++ {
			ev := m.latencyEvents[i]
			top = append(top, fmt.Sprintf("%s=%dms(max %dms)", s(ev.Event), ev.LatestMs, ev.MaxMs))
		}
		summary := fmt.Sprintf(" LATENCY SPIKES (%d): %s", len(m.latencyEvents), strings.Join(top, " · "))
		out = append(out, renderSurfaceLine(summary, width, st.Masthead2, st.Color))
	}

	rows := m.filteredSlowlog()
	cols := []Column{
		{Title: "ID", MinWidth: 5, Weight: 0, RightAlign: true},
		{Title: "TIME", MinWidth: 8, Weight: 0},
		{Title: "DURATION", MinWidth: 8, Weight: 0, RightAlign: true},
		{Title: "NODE", MinWidth: 12, Weight: 1, TruncMiddle: true, HideBelow: narrowTableWidth},
		{Title: "CLIENT", MinWidth: 12, Weight: 1, TruncMiddle: true},
		{Title: "COMMAND", MinWidth: 16, Weight: 4},
	}
	ts := m.tableStates[ViewSlowlog]
	emptyHint := "No slowlog entries recorded"
	if m.filters[ViewSlowlog] != "" {
		emptyHint = "No slowlog entries match filter (press X to clear)"
	}

	tableH := max(1, height-len(out))
	tableLines := renderVirtualStyledTable(
		cols,
		len(rows),
		func(i int) string { return slowlogEntityKey(rows[i]) },
		nil,
		func(i int) TableRow {
			e := rows[i]
			tsStr := "-"
			if !e.Timestamp.IsZero() {
				tsStr = e.Timestamp.UTC().Format("15:04:05")
			}
			durTone := ToneDefault
			if e.DurationUs >= 100_000 {
				durTone = ToneFail
			} else if e.DurationUs >= 10_000 {
				durTone = ToneWarn
			}
			return TableRow{
				Key: slowlogEntityKey(e),
				Cells: []Cell{
					{Text: strconv.FormatInt(e.ID, 10), Tone: ToneDim},
					{Text: tsStr, Tone: ToneDim},
					{Text: formatDurationMicros(e.DurationUs), Tone: durTone},
					{Text: dashEmpty(s(e.Node)), Tone: ToneDim, TruncMiddle: true},
					{Text: formatClientLabel(e.ClientName, e.ClientAddr), Tone: ToneDim, TruncMiddle: true},
					{Text: formatRedactedCommand(e.Args), Tone: ToneBright},
				},
			}
		},
		&ts,
		width,
		tableH,
		emptyHint,
		st,
	)
	out = append(out, tableLines...)
	return padLinesToHeight(out, height)
}

func (m Model) renderClientsTable(width, height int) []string {
	s := redact.SanitizeInline
	rows := m.filteredClients()
	cols := []Column{
		{Title: "ID", MinWidth: 4, Weight: 0, RightAlign: true},
		{Title: "ADDR", MinWidth: 13, Weight: 2, TruncMiddle: true},
		{Title: "NAME", MinWidth: 8, Weight: 1, TruncMiddle: true},
		{Title: "USER", MinWidth: 7, Weight: 1},
		{Title: "DB", MinWidth: 2, Weight: 0, RightAlign: true},
		{Title: "CMD", MinWidth: 7, Weight: 1},
		{Title: "IDLE", MinWidth: 5, Weight: 0, RightAlign: true},
		{Title: "AGE", MinWidth: 5, Weight: 0, RightAlign: true, HideBelow: narrowTableWidth},
		{Title: "QBUF", MinWidth: 6, Weight: 0, RightAlign: true},
		{Title: "OMEM", MinWidth: 6, Weight: 0, RightAlign: true},
		{Title: "FLAGS", MinWidth: 5, Weight: 0, HideBelow: narrowTableWidth},
	}
	ts := m.tableStates[ViewClients]
	emptyHint := "No active client connections"
	if m.filters[ViewClients] != "" {
		emptyHint = "No clients match filter (press X to clear)"
	}
	return renderVirtualStyledTable(
		cols,
		len(rows),
		func(i int) string { return clientEntityKey(rows[i]) },
		nil,
		func(i int) TableRow {
			c := rows[i]
			qbufTone := ToneDefault
			if c.QBufBytes >= 10<<20 {
				qbufTone = ToneWarn
			}
			omemTone := ToneDefault
			if c.OMemBytes >= 32<<20 {
				omemTone = ToneFail
			} else if c.OMemBytes >= 10<<20 {
				omemTone = ToneWarn
			}
			return TableRow{
				Key: clientEntityKey(c),
				Cells: []Cell{
					{Text: dashEmpty(s(c.ID)), Tone: ToneDim},
					{Text: dashEmpty(s(c.Addr)), Tone: ToneBright, TruncMiddle: true},
					{Text: dashEmpty(s(c.Name)), Tone: ToneDefault, TruncMiddle: true},
					{Text: dashEmpty(s(c.User)), Tone: ToneDim},
					{Text: strconv.Itoa(c.DB), Tone: ToneDim},
					{Text: dashEmpty(s(c.Cmd)), Tone: ToneAccent},
					{Text: render.FormatDurationSec(c.IdleSec), Tone: ToneDim},
					{Text: render.FormatDurationSec(c.AgeSec), Tone: ToneDim},
					{Text: render.FormatBytes(c.QBufBytes), Tone: qbufTone},
					{Text: render.FormatBytes(c.OMemBytes), Tone: omemTone},
					{Text: dashEmpty(s(c.Flags)), Tone: ToneDim},
				},
			}
		},
		&ts,
		width,
		height,
		emptyHint,
		m.styles,
	)
}

func (m Model) helpLines() []string {
	st := m.styles
	w := max(40, m.width)
	keyW := 26
	if w < 85 {
		keyW = 20
	}
	descW := max(16, w-keyW-4)
	indent := strings.Repeat(" ", keyW+3)
	var out []string
	out = append(out, " "+st.Title.Render("keystat: Keybindings & Operator Reference"), "")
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

func findingEntityKey(f doctor.Finding) string {
	return string(f.Severity) + ":" + f.Code + ":" + f.Title
}

func nodeEntityKey(n client.NodeSnapshot) string {
	if n.ID != "" {
		return n.ID
	}
	return n.Addr
}

func streamEntityKey(s client.StreamInfo) string {
	return s.Node + ":" + s.Key
}

func slowlogEntityKey(e client.SlowlogEntry) string {
	return fmt.Sprintf("%s#%d", e.Node, e.ID)
}

func clientEntityKey(c client.ClientConn) string {
	return c.Node + "#" + c.ID + "@" + c.Addr
}

func findingSeverityCell(sev doctor.Severity) (string, CellTone) {
	switch sev {
	case doctor.SeverityCritical:
		return "CRIT", ToneFail
	case doctor.SeverityWarning:
		return "WARN", ToneWarn
	default:
		return "INFO", ToneDim
	}
}

func formatFindingTarget(f doctor.Finding) string {
	s := redact.SanitizeInline
	if len(f.Nodes) > 0 {
		if len(f.Nodes) == 1 {
			return s(f.Nodes[0])
		}
		return fmt.Sprintf("%s (+%d)", s(f.Nodes[0]), len(f.Nodes)-1)
	}
	if len(f.Prefixes) > 0 {
		if len(f.Prefixes) == 1 {
			return s(f.Prefixes[0])
		}
		return fmt.Sprintf("%s (+%d)", s(f.Prefixes[0]), len(f.Prefixes)-1)
	}
	return "cluster"
}

func nodeStateLabel(n client.NodeSnapshot) string {
	if n.Err != "" {
		return "error"
	}
	if strings.TrimSpace(n.LinkState) != "" {
		return redact.SanitizeInline(n.LinkState)
	}
	return "ok"
}
