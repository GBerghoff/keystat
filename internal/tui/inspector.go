package tui

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
	"github.com/GBerghoff/keystat/internal/ui"
)

func (m *Model) closeInspector() {
	m.inspectorOpen = false
	m.inspectorZoom = false
	m.inspectorFocused = false
	m.inspectorPreZoomFocused = false
	m.inspectorLoading = false
	m.inspectorScroll = 0
}

func (m *Model) syncInspectorForSelection(forceNetwork bool) tea.Cmd {
	if !m.inspectorOpen {
		return nil
	}
	if m.activeView == ViewWorkbench {
		m.closeInspector()
		return nil
	}

	prevKey := m.inspectorEntityKey
	m.inspectorLoading = false

	switch m.activeView {
	case ViewTriage:
		f, ok := m.selectedFinding()
		if !ok {
			m.setEmptyInspector("Finding")
			return nil
		}
		m.inspectorEntityKey = findingEntityKey(f)
		m.inspectorTitle = "Finding · " + redact.SanitizeInline(f.Code)
		m.inspectorLines = buildFindingInspectorLines(f, m.styles)
		m.inspectorRawJSON = marshalPrettySafe(f)

	case ViewPrefixes:
		if m.hotKeysMode {
			hk, ok := m.selectedHotKey()
			if !ok {
				m.setEmptyInspector("Hot Key")
				return nil
			}
			m.inspectorEntityKey = hotKeyEntityKey(hk)
			m.inspectorTitle = "Hot Key · " + redact.SanitizeInline(hk.Key)
			m.inspectorLines = buildHotKeyInspectorLines(hk, m.hotKeysRep, m.styles)
			m.inspectorRawJSON = marshalPrettySafe(hk)
			break
		}
		p, ok := m.selectedPrefix()
		if !ok {
			m.setEmptyInspector("Prefix")
			return nil
		}
		m.inspectorEntityKey = p.Pattern
		m.inspectorTitle = "Prefix · " + redact.SanitizeInline(p.Pattern)
		m.inspectorLines = buildPrefixInspectorLines(p, m.prefixRep, m.styles)
		m.inspectorRawJSON = marshalPrettySafe(p)

	case ViewNodes:
		n, ok := m.selectedNode()
		if !ok {
			m.setEmptyInspector("Node")
			return nil
		}
		m.inspectorEntityKey = nodeEntityKey(n)
		m.inspectorTitle = "Node · " + redact.SanitizeInline(n.Addr)
		m.inspectorLines = buildNodeInspectorLines(n, m.styles)
		m.inspectorRawJSON = marshalPrettySafe(n)

	case ViewStreams:
		st, ok := m.selectedStream()
		if !ok {
			m.setEmptyInspector("Stream")
			return nil
		}
		m.inspectorEntityKey = streamEntityKey(st)
		m.inspectorTitle = "Stream · " + redact.SanitizeInline(st.Key)
		ins, cached := m.streamInspectCache[st.Key]
		m.inspectorLines = buildStreamInspectorLines(st, ins, !cached && m.client != nil, m.styles)
		m.inspectorRawJSON = marshalPrettySafe(st)
		if m.inspectorEntityKey != prevKey {
			m.inspectorScroll = 0
		}
		if (!cached || forceNetwork) && m.client != nil {
			m.inspectorLoading = true
			return m.fetchStreamInspectCmd(st.Key)
		}
		return nil

	case ViewSlowlog:
		e, ok := m.selectedSlowlog()
		if !ok {
			m.setEmptyInspector("Slowlog")
			return nil
		}
		m.inspectorEntityKey = slowlogEntityKey(e)
		m.inspectorTitle = fmt.Sprintf("Slowlog #%d · %s", e.ID, redact.SanitizeInline(e.Node))
		m.inspectorLines = buildSlowlogInspectorLines(e, m.latencyEvents, m.styles)
		m.inspectorRawJSON = marshalPrettySafe(e)

	case ViewClients:
		c, ok := m.selectedClient()
		if !ok {
			m.setEmptyInspector("Client")
			return nil
		}
		m.inspectorEntityKey = clientEntityKey(c)
		m.inspectorTitle = "Client · " + redact.SanitizeInline(c.Addr)
		m.inspectorLines = buildClientInspectorLines(c, m.styles)
		m.inspectorRawJSON = marshalPrettySafe(c)
	}

	if m.inspectorEntityKey != prevKey {
		m.inspectorScroll = 0
	}
	return nil
}

func (m *Model) setEmptyInspector(kind string) {
	m.inspectorEntityKey = ""
	m.inspectorTitle = kind + " Inspector"
	m.inspectorLines = []string{" " + m.styles.Dim.Render("(no item selected)")}
	m.inspectorRawJSON = ""
	m.inspectorScroll = 0
}

func (m *Model) restyleInspectorForTheme() {
	if !m.inspectorOpen {
		return
	}
	_ = m.syncInspectorForSelection(false)
}

const splitSideBySideMinWidth = 126

func (m Model) inspectorContentDimensions() (paneW, contentH int) {
	w := max(1, m.width)
	bodyH := max(1, m.height-3)
	if m.inspectorZoom || bodyH < 6 {
		return w, max(1, bodyH-1)
	}
	if w >= splitSideBySideMinWidth {
		rightW := max(32, (w*44)/100)
		leftW := max(24, w-rightW-1)
		rightW = max(1, w-leftW-1)
		return rightW, max(1, bodyH-1)
	}
	botH := max(4, (bodyH*45)/100)
	if botH >= bodyH-2 {
		botH = max(2, bodyH/2)
	}
	topH := max(2, bodyH-botH)
	paneH := max(1, bodyH-topH)
	return w, max(1, paneH-1)
}

func (m Model) inspectorMaxScroll() int {
	paneW, contentH := m.inspectorContentDimensions()
	total := renderedLineCount(m.inspectorLines, paneW, m.wrapLines)
	return max(0, total-contentH)
}

func (m Model) composeAdaptiveSplit(width, height int, renderPrimary func(w, h int) []string) []string {
	if !m.inspectorOpen {
		return renderPrimary(width, height)
	}
	if m.inspectorZoom || height < 6 {
		return m.renderInspectorPane(width, height)
	}

	if width >= splitSideBySideMinWidth {
		rightW := max(32, (width*44)/100)
		leftW := max(24, width-rightW-1)
		rightW = max(1, width-leftW-1)
		leftLines := renderPrimary(leftW, height)
		rightLines := m.renderInspectorPane(rightW, height)
		sep := m.styles.Divider.Render("│")
		if !m.styles.Color {
			sep = "|"
		}
		out := make([]string, height)
		for i := range height {
			l := ""
			if i < len(leftLines) {
				l = leftLines[i]
			}
			r := ""
			if i < len(rightLines) {
				r = rightLines[i]
			}
			lw := lipgloss.Width(l)
			if lw < leftW {
				l += strings.Repeat(" ", leftW-lw)
			} else if lw > leftW {
				l = render.Truncate(l, leftW)
			}
			out[i] = l + sep + render.Truncate(r, rightW)
		}
		return out
	}

	botH := max(4, (height*45)/100)
	if botH >= height-2 {
		botH = max(2, height/2)
	}
	topH := max(2, height-botH)
	topLines := renderPrimary(width, topH)
	botLines := m.renderInspectorPane(width, height-topH)
	out := make([]string, 0, height)
	out = append(out, topLines...)
	out = append(out, botLines...)
	return padLinesToHeight(out, height)
}

func (m Model) renderInspectorPane(width, height int) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	st := m.styles
	title := redact.SanitizeInline(m.inspectorTitle)
	if m.inspectorLoading {
		title += " [loading...]"
	}
	var rightParts []string
	if m.inspectorFocused {
		rightParts = append(rightParts, st.Key.Render("FOCUSED"))
	} else {
		rightParts = append(rightParts, st.Dim.Render("Tab focus"))
	}
	if m.inspectorZoom {
		rightParts = append(rightParts, st.Dim.Render("z split"))
	} else {
		rightParts = append(rightParts, st.Dim.Render("z zoom"))
	}
	if m.wrapLines {
		rightParts = append(rightParts, st.Accent.Render("wrap:on"))
	} else {
		rightParts = append(rightParts, st.Dim.Render("w wrap"))
	}
	bar := composeBarRightPriority(" "+st.Title.Render(title), strings.Join(rightParts, " · ")+" ", width, st.BandHeader, st.Color)
	if height == 1 {
		return []string{bar}
	}

	contentH := height - 1
	visible := sliceAndClampLines(m.inspectorLines, m.inspectorScroll, contentH, width, m.wrapLines)
	out := make([]string, 0, height)
	out = append(out, bar)
	out = append(out, visible...)
	return padLinesToHeight(out, height)
}

func inspKV(label, val string, st ui.Styles) string {
	return " " + st.Section.Render(render.PadRight(label+":", 15)) + " " + val
}

func buildFindingInspectorLines(f doctor.Finding, st ui.Styles) []string {
	s := redact.SanitizeInline
	sevLabel := strings.ToUpper(string(f.Severity))
	sevStyled := st.Dim.Render(sevLabel)
	switch f.Severity {
	case doctor.SeverityCritical:
		sevStyled = st.Fail.Render(sevLabel)
	case doctor.SeverityWarning:
		sevStyled = st.Warn.Render(sevLabel)
	}

	lines := []string{
		inspKV("Code", st.Key.Render(s(f.Code)), st),
		inspKV("Severity", sevStyled, st),
		inspKV("Title", st.Title.Render(s(f.Title)), st),
		"",
		" " + st.Section.Render("Explanation"),
		"  " + st.Value.Render(s(f.Explanation)),
	}
	if len(f.Nodes) > 0 {
		lines = append(lines, "", " "+st.Section.Render("Affected Nodes"))
		for _, n := range f.Nodes {
			lines = append(lines, "  - "+st.Accent.Render(s(n)))
		}
	}
	if len(f.Prefixes) > 0 {
		lines = append(lines, "", " "+st.Section.Render("Affected Prefixes"))
		for _, p := range f.Prefixes {
			lines = append(lines, "  - "+st.Key.Render(s(p)))
		}
	}
	if strings.TrimSpace(f.Fix) != "" {
		lines = append(lines, "", " "+st.Section.Render("Recommended Fix"), "  "+st.Pass.Render(s(f.Fix)))
	}
	return lines
}

func buildPrefixInspectorLines(p model.PrefixStat, rep *model.PrefixReport, st ui.Styles) []string {
	s := redact.SanitizeInline
	avgBytes := int64(0)
	if p.SampledKeys > 0 {
		avgBytes = p.SampledBytes / p.SampledKeys
	}
	minBytes := int64(0)
	if p.MinKeyBytes > 0 {
		minBytes = p.MinKeyBytes
	} else if p.SampledKeys > 0 {
		minBytes = avgBytes
	}

	noTTLTone := st.Value
	switch render.NoTTLSeverity(p.NoTTLPct, p.EstBytes, p.MemorySharePct) {
	case 2:
		noTTLTone = st.Fail
	case 1:
		noTTLTone = st.Warn
	}

	lines := []string{
		inspKV("Pattern", st.Key.Render(s(p.Pattern)), st),
		inspKV("Top Prefix", st.Value.Render(s(p.TopPrefix)), st),
		inspKV("Dominant Type", st.Accent.Render(s(p.DominantType)), st),
		"",
		" " + st.Section.Render("Memory & Keys"),
		inspKV("Est Memory", st.Title.Render(render.FormatBytes(p.EstBytes)), st),
		inspKV("Memory Share", st.Accent.Render(fmt.Sprintf("%.2f%%", p.MemorySharePct)), st),
		inspKV("Sampled Bytes", st.Value.Render(render.FormatBytes(p.SampledBytes)), st),
		inspKV("Min/Avg/Max", st.Value.Render(fmt.Sprintf("%s / %s / %s", render.FormatBytes(minBytes), render.FormatBytes(avgBytes), render.FormatBytes(p.MaxKeyBytes))), st),
		inspKV("Est Keys", st.Value.Render(render.FormatCount(p.EstKeys)), st),
		inspKV("Sampled Keys", st.Value.Render(strconv.FormatInt(p.SampledKeys, 10)), st),
		"",
		" " + st.Section.Render("TTL & Activity"),
		inspKV("No-TTL Keys", noTTLTone.Render(fmt.Sprintf("%s (%.1f%%)", render.FormatCount(p.NoTTLKeys), p.NoTTLPct)), st),
		inspKV("Expiring <=5m", st.Value.Render(render.FormatCount(p.ExpiringSoonKeys)), st),
		inspKV("Avg TTL", st.Value.Render(formatTTLSeconds(p.AvgTTLSeconds)), st),
		inspKV("Idle P50 / P95", st.Value.Render(fmt.Sprintf("%s / %s", render.FormatDurationSec(p.IdleP50Seconds), render.FormatDurationSec(p.IdleP95Seconds))), st),
	}

	if len(p.Types) > 0 {
		types := slices.Sorted(maps.Keys(p.Types))
		parts := make([]string, 0, len(types))
		for _, k := range types {
			parts = append(parts, fmt.Sprintf("%s=%d", s(k), p.Types[k]))
		}
		lines = append(lines, inspKV("Type Mix", st.Dim.Render(strings.Join(parts, ", ")), st))
	}
	if strings.TrimSpace(p.ExampleKey) != "" {
		lines = append(lines, "", inspKV("Example Key", st.Value.Render(s(p.ExampleKey)), st))
	}
	if rep != nil && rep.TTLBuckets.Total() > 0 {
		lines = appendPrefixTTLBucketsLines(lines, rep.TTLBuckets, st)
	}
	if rep != nil && len(rep.TopKeys) > 0 {
		lines = appendPrefixTopKeysLines(lines, p.Pattern, rep.TopKeys, st)
	}
	return lines
}

func appendPrefixTTLBucketsLines(lines []string, b model.TTLBuckets, st ui.Styles) []string {
	expiring := b.Under5m + b.Under1h + b.Under24h + b.Under7d + b.Over7d
	under5m := "<5m " + render.FormatCount(b.Under5m)
	if expiring >= 100 && b.Under5m*2 >= expiring {
		under5m = st.Warn.Render(under5m)
	} else {
		under5m = st.Value.Render(under5m)
	}
	row1 := strings.Join([]string{
		st.Value.Render("no-ttl " + render.FormatCount(b.NoTTL)),
		under5m,
		st.Value.Render("5m-1h " + render.FormatCount(b.Under1h)),
	}, "  ")
	row2 := strings.Join([]string{
		st.Value.Render("1h-24h " + render.FormatCount(b.Under24h)),
		st.Value.Render("1d-7d " + render.FormatCount(b.Under7d)),
		st.Value.Render(">7d " + render.FormatCount(b.Over7d)),
	}, "  ")
	return append(lines,
		"",
		" "+st.Section.Render("TTL Buckets"),
		"  "+row1,
		"  "+row2,
	)
}

func appendPrefixTopKeysLines(lines []string, selectedPattern string, topKeys []model.BigKey, st ui.Styles) []string {
	const maxDisplayKeys = 5
	s := redact.SanitizeInline
	matched := make([]model.BigKey, 0, min(len(topKeys), maxDisplayKeys))
	for _, bk := range topKeys {
		if bk.Pattern == selectedPattern {
			matched = append(matched, bk)
			if len(matched) >= maxDisplayKeys {
				break
			}
		}
	}
	header := "Largest Keys in Prefix"
	chosen := matched
	if len(chosen) == 0 {
		header = "Largest Keys (Global)"
		limit := min(len(topKeys), maxDisplayKeys)
		chosen = topKeys[:limit]
	}

	lines = append(lines, "", " "+st.Section.Render(header))
	for _, bk := range chosen {
		ttlStr := "no-ttl"
		if bk.PTTLMs >= 0 {
			ttlStr = render.FormatTTLMs(bk.PTTLMs)
		}
		lines = append(lines, fmt.Sprintf("  %s  %s  %s  ttl=%s",
			st.Key.Render(dashEmpty(s(bk.Key))),
			st.Value.Render(render.FormatBytes(bk.EstBytes)),
			st.Dim.Render(dashEmpty(s(bk.Type))),
			st.Value.Render(ttlStr),
		))
	}
	return lines
}

func buildHotKeyInspectorLines(hk client.HotKeyEntry, rep *client.HotKeysReport, st ui.Styles) []string {
	s := redact.SanitizeInline
	memStr := "-"
	if hk.MemoryBytes > 0 {
		memStr = render.FormatBytes(hk.MemoryBytes)
	}
	ttlStr := "no-ttl"
	if hk.PTTLMs >= 0 {
		ttlStr = render.FormatTTLMs(hk.PTTLMs)
	}
	lines := []string{
		inspKV("Key", st.Key.Render(dashEmpty(s(hk.Key))), st),
		inspKV("Pattern", st.Value.Render(dashEmpty(s(hk.Pattern))), st),
		inspKV("Type", st.Accent.Render(dashEmpty(s(hk.Type))), st),
		inspKV("Node", st.Dim.Render(dashEmpty(s(hk.Node))), st),
		"",
		" " + st.Section.Render("Activity & Size"),
		inspKV("Memory", st.Title.Render(memStr), st),
		inspKV("TTL", st.Value.Render(ttlStr), st),
	}
	if hk.FreqKnown {
		lines = append(lines, inspKV("LFU Freq", st.Accent.Render(fmt.Sprintf("%d (0-255)", hk.Freq)), st))
	}
	if hk.IdleKnown && hk.IdleSeconds >= 0 {
		lines = append(lines, inspKV("Idle Time", st.Value.Render(render.FormatDurationSec(hk.IdleSeconds)), st))
	}
	if rep != nil {
		lines = append(lines,
			"",
			" "+st.Section.Render("Profiler Context"),
			inspKV("Ranking Mode", st.Value.Render(dashEmpty(s(rep.RankingMode))), st),
			inspKV("Eviction Policy", st.Value.Render(dashEmpty(s(rep.MaxMemoryPolicy))), st),
			inspKV("Hint", st.Dim.Render("Press Enter to inspect key value in 7:Workbench"), st),
		)
	}
	return lines
}

func buildNodeInspectorLines(n client.NodeSnapshot, st ui.Styles) []string {
	s := redact.SanitizeInline
	info := n.Info
	maxMemStr := "unbounded"
	if info.MaxMemory > 0 {
		pct := float64(info.UsedMemory) * 100.0 / float64(info.MaxMemory)
		maxMemStr = fmt.Sprintf("%s (%.1f%%)", render.FormatBytes(info.MaxMemory), pct)
	}
	slotSummary := "-"
	if len(n.Slots) > 0 {
		parts := make([]string, 0, min(len(n.Slots), 6))
		for i, sr := range n.Slots {
			if i >= 6 {
				parts = append(parts, fmt.Sprintf("+%d more", len(n.Slots)-6))
				break
			}
			if sr.Start == sr.End {
				parts = append(parts, strconv.Itoa(sr.Start))
			} else {
				parts = append(parts, fmt.Sprintf("%d-%d", sr.Start, sr.End))
			}
		}
		slotSummary = fmt.Sprintf("%d (%s)", n.SlotCount, strings.Join(parts, ", "))
	}

	engMode := strings.TrimSpace(render.FormatEngineVersion(info.Engine, info.Version) + " " + s(info.Mode))
	lines := []string{
		inspKV("Address", st.Key.Render(s(n.Addr)), st),
		inspKV("Role / Shard", st.Accent.Render(fmt.Sprintf("%s (shard %d)", s(n.Role), n.ShardIndex)), st),
		inspKV("Link / RTT", st.Value.Render(fmt.Sprintf("%s · %.2fms", dashEmpty(s(n.LinkState)), n.PingRTTMillis)), st),
		inspKV("Engine", st.Value.Render(dashEmpty(engMode)), st),
		inspKV("Slots", st.Value.Render(slotSummary), st),
	}
	if n.ID != "" {
		lines = append(lines, inspKV("Node ID", st.Dim.Render(s(n.ID)), st))
	}
	if n.MasterID != "" {
		lines = append(lines, inspKV("Master ID", st.Dim.Render(s(n.MasterID)), st))
	}
	if n.Err != "" {
		lines = append(lines, inspKV("Error", st.Fail.Render(s(n.Err)), st))
	}

	lines = append(lines,
		"",
		" "+st.Section.Render("Memory"),
		inspKV("Used / RSS", st.Value.Render(fmt.Sprintf("%s / %s", render.FormatBytes(info.UsedMemory), render.FormatBytes(info.UsedMemoryRSS))), st),
		inspKV("Peak / Max", st.Value.Render(fmt.Sprintf("%s / %s", render.FormatBytes(info.UsedMemoryPeak), maxMemStr)), st),
		inspKV("Frag / Policy", st.Value.Render(fmt.Sprintf("%.2fx · %s", info.MemFragmentationRatio, dashEmpty(s(info.MaxMemoryPolicy)))), st),
		"",
		" "+st.Section.Render("Throughput & Clients"),
		inspKV("Ops/s / Hit%", st.Value.Render(fmt.Sprintf("%s · %.1f%%", render.FormatCount(info.InstantaneousOpsPerSec), info.HitRatePct)), st),
		inspKV("Evict / Exp", st.Value.Render(fmt.Sprintf("%s / %s", render.FormatCount(info.EvictedKeys), render.FormatCount(info.ExpiredKeys))), st),
		inspKV("Clients", st.Value.Render(fmt.Sprintf("conn=%d blocked=%d max=%d rej=%d", info.ConnectedClients, info.BlockedClients, info.MaxClients, info.RejectedConnections)), st),
		"",
		" "+st.Section.Render("Replication & Persistence"),
		inspKV("Repl Role", st.Value.Render(fmt.Sprintf("%s · slaves=%d · offset=%d", dashEmpty(s(info.Role)), info.ConnectedSlaves, info.MasterReplOffset)), st),
	)
	if info.MasterHost != "" {
		lines = append(lines, inspKV("Master Link", st.Value.Render(fmt.Sprintf("%s:%d (%s, last_io=%ds)", s(info.MasterHost), info.MasterPort, dashEmpty(s(info.MasterLinkStatus)), info.MasterLastIOSecondsAgo)), st))
	}
	aofState := "off"
	if info.AOFEnabled {
		aofState = "on (" + dashEmpty(s(info.AOFLastWriteStatus)) + ")"
	}
	lines = append(lines, inspKV("RDB / AOF", st.Value.Render(fmt.Sprintf("rdb=%s (changes=%d) · aof=%s", dashEmpty(s(info.RDBLastBgsaveStatus)), info.RDBChangesSinceLastSave, aofState)), st))

	if len(info.Keyspace) > 0 {
		lines = append(lines, "", " "+st.Section.Render("Keyspace"))
		dbs := slices.Sorted(maps.Keys(info.Keyspace))
		for _, db := range dbs {
			ks := info.Keyspace[db]
			lines = append(lines, fmt.Sprintf("  %s  keys=%s  expires=%s  avg_ttl=%s",
				st.Key.Render(fmt.Sprintf("db%d", db)),
				render.FormatCount(ks.Keys),
				render.FormatCount(ks.Expires),
				render.FormatTTLMs(ks.AvgTTLMs),
			))
		}
	}
	return lines
}

func buildStreamInspectorLines(stream client.StreamInfo, ins *client.KeyInspection, loading bool, st ui.Styles) []string {
	s := redact.SanitizeInline
	maxLagStr := strconv.FormatInt(stream.MaxLag, 10)
	if stream.MaxLagUnknown {
		maxLagStr = "-"
	}
	lines := []string{
		inspKV("Stream", st.Key.Render(s(stream.Key)), st),
		inspKV("Node", st.Dim.Render(dashEmpty(s(stream.Node))), st),
		inspKV("Length", st.Title.Render(render.FormatCount(stream.Length)), st),
		inspKV("Groups / Pend", st.Value.Render(fmt.Sprintf("%d groups · %d pending · max_lag=%s", stream.GroupsCount, stream.TotalPending, maxLagStr)), st),
		inspKV("Last ID", st.Accent.Render(dashEmpty(s(stream.LastGeneratedID))), st),
	}
	if stream.FirstEntryID != "" || stream.LastEntryID != "" {
		lines = append(lines, inspKV("Entry Span", st.Dim.Render(dashEmpty(s(stream.FirstEntryID))+" .. "+dashEmpty(s(stream.LastEntryID))), st))
	}

	lines = append(lines, "", " "+st.Section.Render(fmt.Sprintf("Consumer Groups (%d)", len(stream.Groups))))
	if len(stream.Groups) == 0 {
		lines = append(lines, "  "+st.Dim.Render("(no consumer groups)"))
	} else {
		for _, g := range stream.Groups {
			pendSpan := ""
			if g.PendingMinID != "" || g.PendingMaxID != "" {
				pendSpan = fmt.Sprintf(" [%s..%s]", s(g.PendingMinID), s(g.PendingMaxID))
			}
			groupLagStr := strconv.FormatInt(g.Lag, 10)
			if g.LagUnknown {
				groupLagStr = "-"
			}
			lines = append(lines, fmt.Sprintf("  %s  cons=%d  pend=%d  lag=%s  last=%s%s",
				st.Key.Render(s(g.Name)),
				g.Consumers,
				g.Pending,
				groupLagStr,
				dashEmpty(s(g.LastDeliveredID)),
				st.Dim.Render(pendSpan),
			))
			if len(g.PendingConsumers) > 0 {
				lines = append(lines, "    "+st.Dim.Render("pending consumers:")+" "+st.Warn.Render(render.FormatPendingConsumers(g.PendingConsumers, 5)))
			}
		}
	}

	lines = append(lines, "", " "+st.Section.Render("Recent Entries"))
	switch {
	case loading && ins == nil:
		lines = append(lines, "  "+st.Dim.Render("Fetching recent stream entries..."))
	case ins == nil || len(ins.StreamEntries) == 0:
		lines = append(lines, "  "+st.Dim.Render("(no recent entries fetched)"))
	default:
		for _, entry := range ins.StreamEntries {
			keys := slices.Sorted(maps.Keys(entry.Fields))
			pairs := make([]string, 0, len(keys))
			for _, k := range keys {
				pairs = append(pairs, s(k)+"="+s(entry.Fields[k]))
			}
			lines = append(lines, "  "+st.Key.Render(s(entry.ID))+"  "+st.Value.Render(strings.Join(pairs, " ")))
		}
	}
	return lines
}

func buildSlowlogInspectorLines(e client.SlowlogEntry, latency []client.LatencyEvent, st ui.Styles) []string {
	s := redact.SanitizeInline
	cmdText := render.FormatRedactedCommand(e.Args, 0)
	clientText := render.FormatClientLabel(e.ClientAddr, e.ClientName)
	ts := "-"
	if !e.Timestamp.IsZero() {
		ts = e.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC")
	}

	lines := []string{
		inspKV("Entry ID", st.Key.Render(strconv.FormatInt(e.ID, 10)), st),
		inspKV("Timestamp", st.Dim.Render(ts), st),
		inspKV("Duration", styleMicros(e.DurationUs, st), st),
		inspKV("Node", st.Accent.Render(dashEmpty(s(e.Node))), st),
		inspKV("Client", st.Value.Render(clientText), st),
		"",
		" " + st.Section.Render("Command (redacted)"),
		"  " + st.Value.Render(cmdText),
	}

	var nodeLat []client.LatencyEvent
	for _, ev := range latency {
		if e.Node == "" || ev.Node == "" || ev.Node == e.Node {
			nodeLat = append(nodeLat, ev)
		}
	}
	lines = append(lines, "", " "+st.Section.Render(fmt.Sprintf("Node Latency Spikes (%d)", len(nodeLat))))
	if len(nodeLat) == 0 {
		lines = append(lines, "  "+st.Dim.Render("(no latency events recorded)"))
	} else {
		for _, ev := range nodeLat {
			evTS := "-"
			if !ev.Timestamp.IsZero() {
				evTS = ev.Timestamp.UTC().Format("15:04:05")
			}
			lines = append(lines, fmt.Sprintf("  %s  latest=%dms  max=%dms  at=%s",
				st.Key.Render(s(ev.Event)),
				ev.LatestMs,
				ev.MaxMs,
				st.Dim.Render(evTS),
			))
		}
	}
	return lines
}

func buildClientInspectorLines(c client.ClientConn, st ui.Styles) []string {
	s := redact.SanitizeInline
	bufDiag := st.Pass.Render("healthy (buffers within limits)")
	if c.OMemBytes >= 32<<20 || c.QBufBytes >= 10<<20 {
		bufDiag = st.Fail.Render("high buffer memory (>=32 MiB omem or >=10 MiB qbuf)")
	} else if c.OMemBytes >= 10<<20 || c.QBufBytes >= 1<<20 {
		bufDiag = st.Warn.Render("elevated client buffer memory")
	}

	return []string{
		inspKV("Client ID", st.Key.Render(dashEmpty(s(c.ID))), st),
		inspKV("Node", st.Dim.Render(dashEmpty(s(c.Node))), st),
		inspKV("Address", st.Title.Render(dashEmpty(s(c.Addr))), st),
		inspKV("Name", st.Value.Render(dashEmpty(s(c.Name))), st),
		inspKV("User / DB", st.Value.Render(fmt.Sprintf("%s · db%d", dashEmpty(s(c.User)), c.DB)), st),
		inspKV("Flags", st.Accent.Render(dashEmpty(s(c.Flags))), st),
		inspKV("Last Cmd", st.Key.Render(dashEmpty(s(c.Cmd))), st),
		"",
		" " + st.Section.Render("Timing & Buffers"),
		inspKV("Idle / Age", st.Value.Render(fmt.Sprintf("%s / %s", render.FormatDurationSec(c.IdleSec), render.FormatDurationSec(c.AgeSec))), st),
		inspKV("Query Buf", st.Value.Render(render.FormatBytes(c.QBufBytes)), st),
		inspKV("Output Mem", st.Value.Render(render.FormatBytes(c.OMemBytes)), st),
		inspKV("Subscriptions", st.Dim.Render(fmt.Sprintf("sub=%d psub=%d ssub=%d", c.Sub, c.PSub, c.SSub)), st),
		inspKV("Diagnostics", bufDiag, st),
	}
}

func marshalPrettySafe(v any) string {
	var buf bytes.Buffer
	if err := render.WriteJSON(&buf, v); err != nil {
		return ""
	}
	return strings.TrimRight(buf.String(), "\n")
}

func formatTTLSeconds(sec int64) string {
	if sec <= 0 {
		return "-"
	}
	return render.FormatDurationSec(sec)
}

func styleMicros(us int64, st ui.Styles) string {
	txt := render.FormatDurationMicros(us)
	switch {
	case us >= 100_000:
		return st.Fail.Render(txt)
	case us >= 10_000:
		return st.Warn.Render(txt)
	default:
		return st.Value.Render(txt)
	}
}

func dashEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
