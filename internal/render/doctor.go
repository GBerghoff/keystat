package render

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

const (
	doctorMemWarnPct    = 80.0
	doctorMemFailPct    = 90.0
	doctorFragWarnMin   = 1.5
	doctorShortWarnMax  = 2
	doctorShortLineMax  = 110
	doctorShortInlineMx = 100
)

// DoctorText renders a full diagnostic report including cluster summary metrics,
// severity-styled findings with remediation guidance, and any collection warnings.
func DoctorText(rep *doctor.Report, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No doctor report data.") + "\n"
	}

	var b strings.Builder
	b.WriteString(renderDoctorHeader(rep, st))
	b.WriteByte('\n')

	if len(rep.Findings) == 0 {
		b.WriteString(st.Pass.Render("No issues detected.") + "\n")
	} else {
		b.WriteString(st.Section.Render(fmt.Sprintf("Findings (%d)", len(rep.Findings))) + "\n")
		for i, f := range rep.Findings {
			if i > 0 {
				b.WriteByte('\n')
			}
			writeDoctorFinding(&b, f, st)
		}
	}

	WriteWarningsBlock(&b, rep.Warnings, st)

	return b.String()
}

// DoctorShort renders a compact digest line followed by one line per finding.
func DoctorShort(rep *doctor.Report, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No doctor report data.") + "\n"
	}

	s := rep.Summary
	warnings := cleanNonEmptySlice(rep.Warnings)
	parts := make([]string, 0, 8)
	parts = append(parts, st.HealthBadge(s.Status))
	if target := redact.SanitizeInline(strings.TrimSpace(rep.Target)); target != "" {
		parts = append(parts, st.Key.Render(target))
	}
	if eng := FormatEngineVersion(s.Engine, s.Version); eng != "" {
		parts = append(parts, st.Dim.Render(eng))
	}
	parts = append(parts,
		st.Dim.Render("mem=")+formatDoctorMemoryCompact(s, st),
		st.Dim.Render("ops=")+st.Value.Render(FormatCount(s.OpsPerSec)+"/s"),
		st.Dim.Render("hit=")+st.Value.Render(fmt.Sprintf("%.1f%%", s.HitRatePct)),
		st.Dim.Render("findings=")+formatFindingCount(len(rep.Findings), s.Status, st),
	)
	if len(warnings) > 0 {
		parts = append(parts, st.Dim.Render("warnings=")+st.Warn.Render(fmt.Sprintf("%d", len(warnings))))
	}

	var b strings.Builder
	b.WriteString(strings.Join(parts, "  ") + "\n")

	if len(rep.Findings) == 0 {
		b.WriteString("  " + st.Pass.Render("No issues detected.") + "\n")
	} else {
		for _, f := range rep.Findings {
			writeDoctorShortFinding(&b, f, st)
		}
	}

	if len(warnings) > 0 {
		limit := min(len(warnings), doctorShortWarnMax)
		for i := range limit {
			fmt.Fprintf(&b, "  %s %s\n", st.Warn.Render("!"), truncateWordBoundary(warnings[i], doctorShortLineMax-4))
		}
		writeMoreLine(&b, len(warnings), limit, st)
	}

	return b.String()
}

func writeDoctorShortFinding(b *strings.Builder, f doctor.Finding, st ui.Styles) {
	badge := formatDoctorSeverityTag(f.Severity, st)
	code := redact.SanitizeInline(strings.TrimSpace(f.Code))
	title := redact.SanitizeInline(strings.TrimSpace(f.Title))
	fix := redact.SanitizeInline(strings.TrimSpace(f.Fix))

	var head strings.Builder
	head.WriteString("  ")
	head.WriteString(badge)
	if code != "" {
		head.WriteByte(' ')
		head.WriteString(st.Key.Render(code))
		if title != "" {
			head.WriteString(": ")
		}
	} else if title != "" {
		head.WriteByte(' ')
	}
	if title != "" {
		head.WriteString(st.Value.Render(title))
	}
	headStr := head.String()

	if fix != "" {
		inlineWidth := lipgloss.Width(headStr) + 4 + lipgloss.Width(fix)
		if inlineWidth <= doctorShortInlineMx {
			b.WriteString(headStr)
			b.WriteString(" -> ")
			b.WriteString(st.Dim.Render(fix))
			b.WriteByte('\n')
			return
		}
		b.WriteString(Truncate(headStr, doctorShortLineMax))
		b.WriteByte('\n')
		b.WriteString("    " + st.Dim.Render("fix: "+Truncate(fix, doctorShortLineMax-9)) + "\n")
		return
	}
	b.WriteString(Truncate(headStr, doctorShortLineMax))
	b.WriteByte('\n')
}

func renderDoctorHeader(rep *doctor.Report, st ui.Styles) string {
	s := rep.Summary
	var b strings.Builder

	var line1 []string
	line1 = append(line1, st.Title.Render("DOCTOR"))
	if target := redact.SanitizeInline(strings.TrimSpace(rep.Target)); target != "" {
		line1 = append(line1, st.Key.Render(target))
	}
	line1 = append(line1, st.HealthBadge(s.Status))
	if env := formatDoctorEngineMode(s); env != "" {
		line1 = append(line1, st.Dim.Render(env))
	}
	b.WriteString(strings.Join(line1, "  ") + "\n")

	topoVal := fmt.Sprintf("%d primaries / %d replicas (%d nodes)", s.Primaries, s.Replicas, s.Nodes)
	fmt.Fprintf(&b, "%s %s  %s %s\n",
		st.Section.Render("topology:"), st.Value.Render(topoVal),
		st.Section.Render("keys:"), st.Value.Render(FormatCount(s.TotalKeys)),
	)

	fmt.Fprintf(&b, "%s %s  %s %s\n",
		st.Section.Render("memory:"), formatDoctorMemoryFull(s, st),
		st.Section.Render("frag:"), formatDoctorFrag(s.MaxFragRatio, s.UsedMemory, st),
	)

	evictStr := FormatCount(s.EvictedKeys)
	if s.EvictedKeys > 0 {
		evictStr = st.Warn.Render(evictStr)
	} else {
		evictStr = st.Value.Render(evictStr)
	}
	fmt.Fprintf(&b, "%s %s  %s %s  %s %s\n",
		st.Section.Render("throughput:"), st.Value.Render(FormatCount(s.OpsPerSec)+"/s"),
		st.Section.Render("hit_rate:"), st.Value.Render(fmt.Sprintf("%.1f%%", s.HitRatePct)),
		st.Section.Render("evictions:"), evictStr,
	)

	rejectedStr := fmt.Sprintf("%d rejected", s.RejectedConnections)
	if s.RejectedConnections > 0 {
		rejectedStr = st.Warn.Render(rejectedStr)
	} else {
		rejectedStr = st.Value.Render(rejectedStr)
	}
	fmt.Fprintf(&b, "%s %s, %s, %s\n",
		st.Section.Render("clients:"),
		st.Value.Render(fmt.Sprintf("%d connected", s.ConnectedClients)),
		st.Value.Render(fmt.Sprintf("%d blocked", s.BlockedClients)),
		rejectedStr,
	)

	return b.String()
}

func writeDoctorFinding(b *strings.Builder, f doctor.Finding, st ui.Styles) {
	badge := formatDoctorSeverityTag(f.Severity, st)
	code := redact.SanitizeInline(strings.TrimSpace(f.Code))
	title := redact.SanitizeInline(strings.TrimSpace(f.Title))

	b.WriteString(badge)
	if code != "" {
		b.WriteByte(' ')
		b.WriteString(st.Key.Render(code))
	}
	if title != "" {
		if code != "" {
			b.WriteString(": ")
		} else {
			b.WriteByte(' ')
		}
		b.WriteString(st.Title.Render(title))
	}
	b.WriteByte('\n')

	if expl := redact.SanitizeInline(strings.TrimSpace(f.Explanation)); expl != "" {
		b.WriteString("  " + st.Value.Render(expl) + "\n")
	}
	if nodes := cleanNonEmptySlice(f.Nodes); len(nodes) > 0 {
		b.WriteString("  " + st.Dim.Render("Nodes:") + " " + st.Value.Render(strings.Join(nodes, ", ")) + "\n")
	}
	if prefixes := cleanNonEmptySlice(f.Prefixes); len(prefixes) > 0 {
		b.WriteString("  " + st.Dim.Render("Prefixes:") + " " + st.Value.Render(strings.Join(prefixes, ", ")) + "\n")
	}
	if fix := redact.SanitizeInline(strings.TrimSpace(f.Fix)); fix != "" {
		b.WriteString("  " + st.Accent.Render("Fix:") + " " + st.Value.Render(fix) + "\n")
	}
}

func formatDoctorSeverityTag(sev doctor.Severity, st ui.Styles) string {
	switch sev {
	case doctor.SeverityCritical:
		return st.Fail.Render("[CRITICAL]")
	case doctor.SeverityWarning:
		return st.Warn.Render("[WARNING]")
	case doctor.SeverityInfo:
		return st.Key.Render("[INFO]")
	default:
		label := strings.ToUpper(redact.SanitizeInline(strings.TrimSpace(string(sev))))
		if label == "" {
			label = "INFO"
		}
		return st.Dim.Render("[" + label + "]")
	}
}

func formatDoctorEngineMode(s doctor.Summary) string {
	engVer := FormatEngineVersion(s.Engine, s.Version)
	mode := redact.SanitizeInline(strings.TrimSpace(s.Mode))
	switch {
	case engVer != "" && mode != "":
		return engVer + " (" + mode + ")"
	case engVer != "":
		return engVer
	case mode != "":
		return mode
	default:
		return ""
	}
}

func formatDoctorMemoryFull(s doctor.Summary, st ui.Styles) string {
	used := FormatBytes(s.UsedMemory)
	if s.MaxMemory > 0 {
		pct := fmt.Sprintf("%.1f%%", s.MaxMemPct)
		styledPct := st.Value.Render(pct)
		switch {
		case s.MaxMemPct >= doctorMemFailPct:
			styledPct = st.Fail.Render(pct)
		case s.MaxMemPct >= doctorMemWarnPct:
			styledPct = st.Warn.Render(pct)
		}
		return st.Value.Render(used+" / "+FormatBytes(s.MaxMemory)) + " (" + styledPct + ")"
	}
	return st.Value.Render(used) + " " + st.Dim.Render("(unbounded)")
}

func formatDoctorMemoryCompact(s doctor.Summary, st ui.Styles) string {
	used := FormatBytes(s.UsedMemory)
	if s.MaxMemory > 0 {
		raw := fmt.Sprintf("%s/%s (%.0f%%)", used, FormatBytes(s.MaxMemory), s.MaxMemPct)
		switch {
		case s.MaxMemPct >= doctorMemFailPct:
			return st.Fail.Render(raw)
		case s.MaxMemPct >= doctorMemWarnPct:
			return st.Warn.Render(raw)
		default:
			return st.Value.Render(raw)
		}
	}
	return st.Value.Render(used)
}

func formatDoctorFrag(ratio float64, usedMemory int64, st ui.Styles) string {
	if ratio <= 0 {
		return st.Dim.Render("-")
	}
	raw := fmt.Sprintf("%.2fx", ratio)
	if usedMemory >= fragWarnMinMemoryBytes && (ratio >= doctorFragWarnMin || ratio < 1.0) {
		return st.Warn.Render(raw)
	}
	return st.Value.Render(raw)
}

func formatFindingCount(n int, status string, st ui.Styles) string {
	raw := fmt.Sprintf("%d", n)
	if n == 0 {
		return st.Pass.Render(raw)
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "fail", "critical", "crit":
		return st.Fail.Render(raw)
	case "warn", "warning":
		return st.Warn.Render(raw)
	default:
		return st.Value.Render(raw)
	}
}

func cleanNonEmptySlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if clean := redact.SanitizeInline(strings.TrimSpace(it)); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}
