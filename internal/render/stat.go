package render

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

const (
	statWindowHitWarnFloorPct = 70.0
	statWindowHitDropWarnPct  = 15.0
	statShortWarnMax          = 2
	statShortLineMax          = 110
)

// StatText renders a real-time throughput, cache hit-rate delta, resource, and
// per-node PING RTT latency report.
func StatText(rep *client.StatReport, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No stat report data.") + "\n"
	}

	var b strings.Builder
	b.WriteString(renderStatHeader(rep, st))
	b.WriteString(renderStatMetrics(rep, st))
	b.WriteByte('\n')

	if len(rep.Nodes) == 0 {
		b.WriteString(st.Dim.Render("No node RTT samples.") + "\n")
	} else {
		b.WriteString(renderStatNodesTable(rep.Nodes, st))
	}

	WriteWarningsBlock(&b, rep.Warnings, st)
	return b.String()
}

// StatShort renders a compact 1-2 line summary of window rates, hit delta, and RTT percentiles.
func StatShort(rep *client.StatReport, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No stat report data.") + "\n"
	}

	target := redact.SanitizeInline(strings.TrimSpace(rep.Target))
	if target == "" {
		target = "-"
	}

	winHitVal := formatStatShortWinHit(rep, st)
	evictVal := fmt.Sprintf("%.1f/s", rep.EvictedPerSec)
	if rep.EvictedPerSec > 0 {
		evictVal = st.Fail.Render(evictVal)
	} else {
		evictVal = st.Value.Render(evictVal)
	}

	p50Str, tailLabel, tailVal := summarizeStatNodeRTT(rep.Nodes)

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s%dms %s%s %s%s %s%.1f%% %s%s %s%s %s%s\n",
		st.Title.Render("STAT"),
		st.Key.Render(target),
		st.Dim.Render("window="), rep.WindowMs,
		st.Dim.Render("ops="), st.Value.Render(fmt.Sprintf("%.1f/s", rep.OpsPerSec)),
		st.Dim.Render("win_hit="), winHitVal,
		st.Dim.Render("life_hit="), rep.LifetimeHitRatePct,
		st.Dim.Render("evict="), evictVal,
		st.Dim.Render("p50="), st.Value.Render(p50Str),
		st.Dim.Render(tailLabel), st.Value.Render(tailVal),
	)

	warnings := cleanNonEmptySlice(rep.Warnings)
	if len(warnings) > 0 {
		limit := min(len(warnings), statShortWarnMax)
		for i := range limit {
			fmt.Fprintf(&b, "  %s %s\n", st.Warn.Render("!"), truncateWordBoundary(warnings[i], statShortLineMax-4))
		}
		writeMoreLine(&b, len(warnings), limit, st)
	}
	return b.String()
}

func renderStatHeader(rep *client.StatReport, st ui.Styles) string {
	parts := []string{st.Title.Render("STAT")}
	if target := redact.SanitizeInline(strings.TrimSpace(rep.Target)); target != "" {
		parts = append(parts, st.Key.Render(target))
	}
	if eng := FormatEngineVersion(rep.Engine, rep.Version); eng != "" {
		parts = append(parts, st.Dim.Render("["+eng+"]"))
	}
	if mode := redact.SanitizeInline(strings.TrimSpace(rep.Mode)); mode != "" {
		parts = append(parts, st.Dim.Render("["+mode+"]"))
	}
	parts = append(parts,
		st.Dim.Render("window:")+" "+st.Value.Render(fmt.Sprintf("%dms (%d samples)", rep.WindowMs, rep.Samples)),
	)
	return strings.Join(parts, "  ") + "\n"
}

func renderStatMetrics(rep *client.StatReport, st ui.Styles) string {
	var b strings.Builder

	opsPart := st.Value.Render(fmt.Sprintf("%.1f", rep.OpsPerSec))
	if rep.ReplicaOpsPerSec > 0 {
		opsPart += " " + st.Dim.Render(fmt.Sprintf("(replica: %.1f)", rep.ReplicaOpsPerSec))
	}
	winHitPart := formatStatTextWinHit(rep, st)
	fmt.Fprintf(&b, "%s %s  %s %s  %s %s  %s %s\n",
		st.Dim.Render("ops/s:"), opsPart,
		st.Dim.Render("hits/s:"), st.Value.Render(fmt.Sprintf("%.1f", rep.HitsPerSec)),
		st.Dim.Render("misses/s:"), st.Value.Render(fmt.Sprintf("%.1f", rep.MissesPerSec)),
		st.Dim.Render("window-hit:"), winHitPart,
	)

	evictText := fmt.Sprintf("%.1f", rep.EvictedPerSec)
	if rep.EvictedPerSec > 0 {
		evictText = st.Fail.Render(evictText)
	} else {
		evictText = st.Value.Render(evictText)
	}
	fmt.Fprintf(&b, "%s %s  %s %s  %s %s  %s %s  %s %s\n",
		st.Dim.Render("evicted/s:"), evictText,
		st.Dim.Render("expired/s:"), st.Value.Render(fmt.Sprintf("%.1f", rep.ExpiredPerSec)),
		st.Dim.Render("net-in:"), st.Value.Render(fmt.Sprintf("%.1f KB/s", rep.InputKbps)),
		st.Dim.Render("net-out:"), st.Value.Render(fmt.Sprintf("%.1f KB/s", rep.OutputKbps)),
		st.Dim.Render("conns/s:"), st.Value.Render(fmt.Sprintf("%.1f", rep.NewConnsPerSec)),
	)

	memVal := FormatBytes(rep.UsedMemory)
	if rep.MaxMemory > 0 {
		memVal += " / " + FormatBytes(rep.MaxMemory)
	}
	fmt.Fprintf(&b, "%s %s  %s %s\n",
		st.Dim.Render("mem:"), st.Value.Render(memVal),
		st.Dim.Render("clients:"), st.Value.Render(fmt.Sprintf("%d (blocked: %d)", rep.ConnectedClients, rep.BlockedClients)),
	)
	return b.String()
}

func isStatWindowHitWarn(rep *client.StatReport) bool {
	if !rep.WindowHitKnown {
		return false
	}
	return rep.WindowHitRatePct < statWindowHitWarnFloorPct ||
		rep.WindowHitRatePct < rep.LifetimeHitRatePct-statWindowHitDropWarnPct
}

func formatStatTextWinHit(rep *client.StatReport, st ui.Styles) string {
	if !rep.WindowHitKnown {
		return st.Dim.Render(fmt.Sprintf("- (0 lookups; lifetime: %.1f%%)", rep.LifetimeHitRatePct))
	}
	life := st.Dim.Render(fmt.Sprintf("(lifetime: %.1f%%)", rep.LifetimeHitRatePct))
	rate := fmt.Sprintf("%.1f%%", rep.WindowHitRatePct)
	if isStatWindowHitWarn(rep) {
		return st.Warn.Render(rate) + " " + life
	}
	return st.Value.Render(rate) + " " + life
}

func formatStatShortWinHit(rep *client.StatReport, st ui.Styles) string {
	if !rep.WindowHitKnown {
		return st.Dim.Render("-")
	}
	rate := fmt.Sprintf("%.1f%%", rep.WindowHitRatePct)
	if isStatWindowHitWarn(rep) {
		return st.Warn.Render(rate)
	}
	return st.Value.Render(rate)
}

func summarizeStatNodeRTT(nodes []client.NodeRTTStat) (p50, tailLabel, tailVal string) {
	var (
		hasSamples bool
		hasP99     bool
		maxP50     float64
		maxP99     float64
		maxRTT     float64
	)
	for _, n := range nodes {
		if n.Samples <= 0 {
			continue
		}
		if !hasSamples || n.P50Ms > maxP50 {
			maxP50 = n.P50Ms
		}
		if !hasSamples || n.MaxMs > maxRTT {
			maxRTT = n.MaxMs
		}
		hasSamples = true
		if n.P99Known {
			if !hasP99 || n.P99Ms > maxP99 {
				maxP99 = n.P99Ms
			}
			hasP99 = true
		}
	}
	if !hasSamples {
		return "-", "max=", "-"
	}
	p50Str := fmt.Sprintf("%.2fms", maxP50)
	if hasP99 {
		return p50Str, "p99=", fmt.Sprintf("%.2fms", maxP99)
	}
	return p50Str, "max=", fmt.Sprintf("%.2fms", maxRTT)
}

func renderStatNodesTable(nodes []client.NodeRTTStat, st ui.Styles) string {
	cols := []tableCol{
		{header: "NODE", maxWidth: 32},
		{header: "ROLE", maxWidth: 10},
		{header: "SAMPLES", alignRight: true},
		{header: "MIN", alignRight: true},
		{header: "P50", alignRight: true},
		{header: "P95", alignRight: true},
		{header: "P99", alignRight: true},
		{header: "MAX", alignRight: true},
		{header: "JITTER", alignRight: true},
		{header: "ERRS", alignRight: true},
	}

	rows := make([][]string, len(nodes))
	for i, n := range nodes {
		rows[i] = []string{
			dashIfEmpty(n.Addr),
			dashIfEmpty(n.Role),
			strconv.Itoa(n.Samples),
			formatStatMs(n.MinMs, n.Samples > 0),
			formatStatMs(n.P50Ms, n.Samples > 0),
			formatStatMs(n.P95Ms, n.Samples > 0 && n.P95Known),
			formatStatMs(n.P99Ms, n.Samples > 0 && n.P99Known),
			formatStatMs(n.MaxMs, n.Samples > 0),
			formatStatMs(n.JitterMs, n.Samples > 0),
			strconv.Itoa(n.Errors),
		}
	}

	return renderTable(cols, rows, st, "", func(row, col int, raw, padded string) string {
		switch col {
		case 0:
			return st.Key.Render(padded)
		case 1:
			return st.Dim.Render(padded)
		case 9:
			if nodes[row].Errors > 0 {
				return st.Fail.Render(padded)
			}
			return st.Dim.Render(padded)
		default:
			if raw == "-" {
				return st.Dim.Render(padded)
			}
			return st.Value.Render(padded)
		}
	})
}

func formatStatMs(ms float64, known bool) string {
	if !known {
		return "-"
	}
	return fmt.Sprintf("%.2fms", ms)
}
