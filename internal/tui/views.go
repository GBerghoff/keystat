package tui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
)

func (m Model) renderBodyLines(bodyHeight int) []string {
	if bodyHeight <= 0 {
		return nil
	}
	w := max(1, m.width)

	if m.overlay == OverlayHelp {
		return m.renderHelpOverlay(w, bodyHeight)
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
	ops, hitPct, isWinHit := m.effectiveOpsAndHit(sum)
	hitTag := "HIT:"
	if isWinHit {
		hitTag = "WIN-HIT:"
	}
	maxMemLabel := "unbounded"
	if sum.MaxMemory > 0 {
		maxMemLabel = fmt.Sprintf("%s (%.0f%%)", render.FormatBytes(sum.MaxMemory), sum.MaxMemPct)
	}
	kpi1 := fmt.Sprintf(" %s %s   %s %.1f%%   %s %s/%s   %s %.2fx",
		st.Section.Render("OPS/S:"), st.Title.Render(render.FormatCount(ops)),
		st.Section.Render(hitTag), hitPct,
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
	m.tableStates[ViewTriage] = ts
	out = append(out, tableLines...)
	return padLinesToHeight(out, height)
}

func (m Model) renderPrefixesBanner(width int) string {
	st := m.styles
	left := " PREFIX PROFILER"
	right := "R rescan(2k) · F deep(10k) "
	if width >= 100 {
		right = "H hotkeys · R rescan(2k) · F deep(10k) "
	}
	if m.scanning {
		left = fmt.Sprintf(" PREFIX PROFILER [SCANNING %d keys...]", m.scanSampleSize)
	} else if m.prefixRep != nil {
		srcTag := "[primary]"
		if m.prefixRep.UsedReplica {
			srcTag = "[replica]"
		}
		conf := ""
		if m.prefixRep.ConfidencePct > 0 {
			if width < 100 {
				conf = fmt.Sprintf(" ±%.1f%% share", m.prefixRep.ConfidencePct)
			} else {
				conf = fmt.Sprintf(" ±%.1f%% key-share", m.prefixRep.ConfidencePct)
			}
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
	return composeBarRightPriority(left, st.Dim.Render(right), width, st.Masthead2, st.Color)
}

func (m Model) renderPrefixesView(width, height int) []string {
	if m.hotKeysMode {
		return m.renderHotKeysView(width, height)
	}
	if width <= 0 || height <= 0 {
		return nil
	}
	st := m.styles
	var out []string
	if height >= 4 {
		out = append(out, m.renderPrefixesBanner(width))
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
	emptyHint := "Press R to run a 2,000-key replica-preferred prefix scan (or H for Hot Keys)"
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
			switch render.NoTTLSeverity(p.NoTTLPct, p.EstBytes, p.MemorySharePct) {
			case 2:
				noTTLTone = ToneFail
			case 1:
				noTTLTone = ToneWarn
			default:
				if p.NoTTLPct > 0 {
					noTTLTone = ToneDefault
				}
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
	m.tableStates[ViewPrefixes] = ts
	out = append(out, tableLines...)
	return padLinesToHeight(out, height)
}

func buildHotKeyTableRow(hk client.HotKeyEntry, isLFU bool) TableRow {
	s := redact.SanitizeInline
	rankStr, rankTone := formatHotKeyRankTone(hk, isLFU)
	memStr, memTone := "-", ToneDim
	if hk.MemoryBytes > 0 {
		memStr = render.FormatBytes(hk.MemoryBytes)
		memTone = ToneDefault
	}
	ttlStr, ttlTone := "no-ttl", ToneDim
	if hk.PTTLMs >= 0 {
		ttlStr = render.FormatTTLMs(hk.PTTLMs)
		ttlTone = ToneDefault
	}
	return TableRow{
		Key: hotKeyEntityKey(hk),
		Cells: []Cell{
			{Text: dashEmpty(s(hk.Key)), Tone: ToneBright, TruncMiddle: true},
			{Text: dashEmpty(s(hk.Type)), Tone: ToneAccent},
			{Text: rankStr, Tone: rankTone},
			{Text: memStr, Tone: memTone},
			{Text: ttlStr, Tone: ttlTone},
			{Text: dashEmpty(s(hk.Pattern)), Tone: ToneDim, TruncMiddle: true},
		},
	}
}

func formatHotKeyRankTone(hk client.HotKeyEntry, isLFU bool) (string, CellTone) {
	if isLFU {
		if !hk.FreqKnown {
			return "-", ToneDim
		}
		tone := ToneDefault
		if hk.Freq >= 64 {
			tone = ToneWarn
		}
		return strconv.FormatInt(hk.Freq, 10), tone
	}
	if !hk.IdleKnown || hk.IdleSeconds < 0 {
		return "-", ToneDim
	}
	tone := ToneDefault
	if hk.IdleSeconds < 60 {
		tone = ToneAccent
	}
	return render.FormatDurationSec(hk.IdleSeconds), tone
}

func (m Model) renderHotKeysBanner(width int) string {
	st := m.styles
	s := redact.SanitizeInline
	left := " HOT KEYS"
	right := "H prefixes · R rescan "
	if m.hotKeysLoading {
		left = " HOT KEYS [PROFILING 2,000 keys...]"
	} else if m.hotKeysRep != nil {
		mode := dashEmpty(s(m.hotKeysRep.RankingMode))
		policy := dashEmpty(s(m.hotKeysRep.MaxMemoryPolicy))
		left = fmt.Sprintf(" HOT KEYS [%s · %s] %s/%s sampled",
			mode,
			policy,
			render.FormatCount(m.hotKeysRep.SampledKeys),
			render.FormatCount(m.hotKeysRep.TotalDBKeys),
		)
	}
	return composeBarRightPriority(left, st.Dim.Render(right), width, st.Masthead2, st.Color)
}

func (m Model) renderHotKeysView(width, height int) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	st := m.styles
	isLFU := m.isHotKeysLFU()
	var out []string
	if height >= 4 {
		out = append(out, m.renderHotKeysBanner(width))
	}

	rankHeader := "IDLE"
	if isLFU {
		rankHeader = "FREQ"
	}
	cols := []Column{
		{Title: "KEY", MinWidth: 16, Weight: 4, TruncMiddle: true},
		{Title: "TYPE", MinWidth: 6, Weight: 0},
		{Title: rankHeader, MinWidth: 6, Weight: 0, RightAlign: true},
		{Title: "MEM", MinWidth: 7, Weight: 1, RightAlign: true},
		{Title: "TTL", MinWidth: 6, Weight: 0, RightAlign: true},
		{Title: "PATTERN", MinWidth: 14, Weight: 2, TruncMiddle: true, HideBelow: narrowTableWidth},
	}

	rows := m.filteredHotKeys()
	ts := m.tableStates[tableKeyHotKeys]
	emptyHint := "Press R to profile hot keys or H to return to Prefixes"
	if m.hotKeysLoading {
		emptyHint = "Profiling hot keys..."
	} else if m.filters[ViewPrefixes] != "" {
		emptyHint = "No hot keys match filter (press X to clear)"
	} else if m.hotKeysRep != nil && len(m.hotKeysRep.Keys) == 0 {
		emptyHint = "No keys matched (press R to rescan)"
	}

	tableH := max(1, height-len(out))
	tableLines := renderVirtualStyledTable(
		cols,
		len(rows),
		func(i int) string { return hotKeyEntityKey(rows[i]) },
		nil,
		func(i int) TableRow { return buildHotKeyTableRow(rows[i], isLFU) },
		&ts,
		width,
		tableH,
		emptyHint,
		st,
	)
	m.tableStates[tableKeyHotKeys] = ts
	out = append(out, tableLines...)
	return padLinesToHeight(out, height)
}

func (m Model) isClusterTopology() bool {
	if m.topo == nil {
		return false
	}
	return m.topo.HasClusterSlots() ||
		m.topo.UnassignedSlots > 0 ||
		m.topo.MigratingSlots > 0 ||
		m.topo.ImportingSlots > 0
}

func buildNodeTableRow(n client.NodeSnapshot, isCluster bool) TableRow {
	s := redact.SanitizeInline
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
	hitTxt := fmt.Sprintf("%.0f%%", n.Info.HitRatePct)
	hitTone := ToneDefault
	rttTxt := fmt.Sprintf("%.1fms", n.PingRTTMillis)
	if n.Err != "" {
		hitTxt = "-"
		hitTone = ToneDim
		rttTxt = "-"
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
			{Text: hitTxt, Tone: hitTone},
			{Text: rttTxt, Tone: ToneDim},
			{Text: stateTxt, Tone: stateTone},
		},
	}
}

func (m Model) renderNodesTable(width, height int) []string {
	rows := m.filteredNodes()
	isCluster := m.isClusterTopology()
	isStandalone := m.topo != nil && !strings.EqualFold(m.topo.Mode, "cluster") && m.topo.SlotsAssigned == 0
	shardHideBelow := narrowTableWidth
	slotsHideBelow := 0
	stateMinW := 6
	if isStandalone {
		shardHideBelow = 105
		slotsHideBelow = 105
		stateMinW = 9
	}
	cols := []Column{
		{Title: "ROLE", MinWidth: 4, Weight: 0},
		{Title: "SHARD", MinWidth: 5, Weight: 0, RightAlign: true, HideBelow: shardHideBelow},
		{Title: "ADDR", MinWidth: 11, Weight: 3, TruncMiddle: true},
		{Title: "SLOTS", MinWidth: 5, Weight: 0, RightAlign: true, HideBelow: slotsHideBelow},
		{Title: "KEYS", MinWidth: 6, Weight: 1, RightAlign: true},
		{Title: "MEM", MinWidth: 7, Weight: 1, RightAlign: true},
		{Title: "MAXMEM%", MinWidth: 7, Weight: 0, RightAlign: true},
		{Title: "OPS/S", MinWidth: 6, Weight: 1, RightAlign: true},
		{Title: "HIT%", MinWidth: 5, Weight: 0, RightAlign: true, HideBelow: narrowTableWidth},
		{Title: "RTT", MinWidth: 6, Weight: 0, RightAlign: true},
		{Title: "STATE", MinWidth: stateMinW, Weight: 1},
	}
	ts := m.tableStates[ViewNodes]
	emptyHint := "No nodes discovered"
	if m.filters[ViewNodes] != "" {
		emptyHint = "No nodes match filter (press X to clear)"
	}
	out := renderVirtualStyledTable(
		cols,
		len(rows),
		func(i int) string { return nodeEntityKey(rows[i]) },
		nil,
		func(i int) TableRow { return buildNodeTableRow(rows[i], isCluster) },
		&ts,
		width,
		height,
		emptyHint,
		m.styles,
	)
	m.tableStates[ViewNodes] = ts
	return out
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
	if m.streamsLoading {
		emptyHint = "Loading streams..."
	} else if m.filters[ViewStreams] != "" {
		emptyHint = "No streams match filter (press X to clear)"
	}
	out := renderVirtualStyledTable(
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
			lagText := render.FormatCount(st.MaxLag)
			lagTone := ToneDim
			if st.MaxLagUnknown {
				lagText = "-"
			} else if st.MaxLag > 0 {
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
					{Text: lagText, Tone: lagTone},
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
	m.tableStates[ViewStreams] = ts
	return out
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
	nodeHideBelow := narrowTableWidth
	if m.topo == nil || len(m.topo.Nodes) <= 1 {
		nodeHideBelow = 105
	}
	cols := []Column{
		{Title: "ID", MinWidth: 5, Weight: 0, RightAlign: true},
		{Title: "TIME", MinWidth: 8, Weight: 0},
		{Title: "DURATION", MinWidth: 8, Weight: 0, RightAlign: true},
		{Title: "NODE", MinWidth: 12, Weight: 1, TruncMiddle: true, HideBelow: nodeHideBelow},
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
					{Text: render.FormatDurationMicros(e.DurationUs), Tone: durTone},
					{Text: dashEmpty(s(e.Node)), Tone: ToneDim, TruncMiddle: true},
					{Text: render.FormatClientLabel(e.ClientAddr, e.ClientName), Tone: ToneDim, TruncMiddle: true},
					{Text: render.FormatRedactedCommand(e.Args, 0), Tone: ToneBright},
				},
			}
		},
		&ts,
		width,
		tableH,
		emptyHint,
		st,
	)
	m.tableStates[ViewSlowlog] = ts
	out = append(out, tableLines...)
	return padLinesToHeight(out, height)
}

func (m Model) renderClientsTable(width, height int) []string {
	s := redact.SanitizeInline
	rows, idxMap := m.getFilteredClients()
	cols := []Column{
		{Title: "ID", MinWidth: 4, Weight: 0, RightAlign: true},
		{Title: "ADDR", MinWidth: 13, Weight: 2, TruncMiddle: true},
		{Title: "NAME", MinWidth: 8, Weight: 1, TruncMiddle: true},
		{Title: "USER", MinWidth: 7, Weight: 1, HideBelow: 92},
		{Title: "DB", MinWidth: 2, Weight: 0, RightAlign: true, HideBelow: 92},
		{Title: "CMD", MinWidth: 7, Weight: 1},
		{Title: "IDLE", MinWidth: 5, Weight: 0, RightAlign: true},
		{Title: "AGE", MinWidth: 5, Weight: 0, RightAlign: true, HideBelow: 92},
		{Title: "QBUF", MinWidth: 8, MaxWidth: 10, Weight: 1, RightAlign: true, HideBelow: 92},
		{Title: "OMEM", MinWidth: 8, MaxWidth: 10, Weight: 1, RightAlign: true},
		{Title: "FLAGS", MinWidth: 5, Weight: 0, HideBelow: 92},
	}
	ts := m.tableStates[ViewClients]
	emptyHint := "No active client connections"
	if m.clientsLoading && len(rows) == 0 {
		emptyHint = "Loading clients..."
	} else if m.filters[ViewClients] != "" {
		emptyHint = "No clients match filter (press X to clear)"
	}
	out := renderVirtualStyledTable(
		cols,
		len(rows),
		func(i int) string { return clientEntityKey(rows[i]) },
		func(k string) int {
			if idx, ok := idxMap[k]; ok {
				return idx
			}
			return -1
		},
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
	m.tableStates[ViewClients] = ts
	return out
}
