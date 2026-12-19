package render

import (
	"fmt"
	"strings"

	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

const (
	noTTLWarnPct   = 95.0
	noTTLWarnBytes = 1 << 20 // 1 MiB
	shortMaxRows   = 5
)

// PrefixesText renders a full keyspace prefix report with summary header,
// aligned prefix table, optional multi-DB breakdown, and warnings.
func PrefixesText(rep *model.PrefixReport, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No prefix report data.") + "\n"
	}

	var b strings.Builder
	b.WriteString(renderPrefixHeader(rep, st))
	b.WriteByte('\n')

	if len(rep.Prefixes) == 0 {
		b.WriteString(st.Dim.Render("No keys matched.") + "\n")
	} else {
		b.WriteString(renderPrefixTable(rep.Prefixes, st))
	}

	if len(rep.Databases) > 1 {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("Databases") + "\n")
		b.WriteString(renderDBTable(rep.Databases, st))
	}

	if len(rep.Warnings) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Warn.Render("Warnings") + "\n")
		for _, w := range rep.Warnings {
			clean := redact.SanitizeInline(w)
			if clean == "" {
				continue
			}
			b.WriteString("  " + st.Warn.Render("!") + " " + clean + "\n")
		}
	}

	return b.String()
}

// PrefixesShort renders a compact 4-10 line keyspace summary suitable for
// quick terminal checks or tool output.
func PrefixesShort(rep *model.PrefixReport, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No prefix report data.") + "\n"
	}

	var b strings.Builder
	source := prefixSourceLabel(rep)
	target := redact.SanitizeInline(rep.Target)
	engine := formatEngineLabel(rep)

	var srcParts []string
	srcParts = append(srcParts, source)
	if target != "" {
		srcParts = append(srcParts, target)
	}
	if engine != "" {
		srcParts = append(srcParts, "("+engine+")")
	}
	if rep.UsedReplica {
		srcParts = append(srcParts, st.Accent.Render("[replica]"))
	}
	fmt.Fprintf(&b, "%s %s\n", st.Section.Render("source:"), strings.Join(srcParts, " "))

	keysStr := formatPrefixKeysSummary(rep)
	noTTLStr := fmt.Sprintf("%.1f%%", rep.NoTTLPct)
	if rep.NoTTLPct >= noTTLWarnPct && rep.EstTotalBytes >= noTTLWarnBytes {
		noTTLStr = st.Warn.Render(noTTLStr)
	}
	fmt.Fprintf(&b, "%s %s  %s %s\n",
		st.Section.Render("keys:"), keysStr,
		st.Section.Render("no-ttl:"), noTTLStr,
	)
	fmt.Fprintf(&b, "%s %s\n", st.Section.Render("memory:"), st.Value.Render(FormatBytes(rep.EstTotalBytes)))

	if len(rep.Prefixes) == 0 {
		b.WriteString(st.Dim.Render("prefixes: none") + "\n")
		return b.String()
	}

	limit := min(len(rep.Prefixes), shortMaxRows)
	for i := range limit {
		p := rep.Prefixes[i]
		pat := TruncateMiddle(redact.SanitizeInline(p.Pattern), 36)
		typ := redact.SanitizeInline(p.DominantType)
		if typ == "" {
			typ = "-"
		}
		pNoTTL := fmt.Sprintf("%.1f%%", p.NoTTLPct)
		if p.NoTTLPct >= noTTLWarnPct && p.EstBytes >= noTTLWarnBytes {
			pNoTTL = st.Warn.Render(pNoTTL)
		}
		fmt.Fprintf(&b, "  %s (%s)  %s keys  %s (%.1f%%)  no-ttl %s\n",
			st.Key.Render(pat),
			st.Dim.Render(typ),
			FormatCount(p.EstKeys),
			FormatBytes(p.EstBytes),
			p.MemorySharePct,
			pNoTTL,
		)
	}
	if len(rep.Prefixes) > limit {
		fmt.Fprintf(&b, "  %s\n", st.Dim.Render(fmt.Sprintf("+%d more", len(rep.Prefixes)-limit)))
	}
	return b.String()
}

func renderPrefixHeader(rep *model.PrefixReport, st ui.Styles) string {
	var line1 []string
	line1 = append(line1, st.Title.Render(strings.ToUpper(prefixSourceLabel(rep))))
	if target := redact.SanitizeInline(rep.Target); target != "" {
		line1 = append(line1, st.Value.Render(target))
	}
	if eng := formatEngineLabel(rep); eng != "" {
		line1 = append(line1, st.Dim.Render(eng))
	}
	if rep.UsedReplica {
		line1 = append(line1, st.Accent.Render("[replica]"))
	}

	noTTL := fmt.Sprintf("%.1f%%", rep.NoTTLPct)
	if rep.NoTTLPct >= noTTLWarnPct && rep.EstTotalBytes >= noTTLWarnBytes {
		noTTL = st.Warn.Render(noTTL)
	} else {
		noTTL = st.Value.Render(noTTL)
	}

	var line2 []string
	line2 = append(line2, st.Dim.Render("keys:")+" "+st.Value.Render(formatPrefixKeysSummary(rep)))
	line2 = append(line2, st.Dim.Render("mem:")+" "+st.Value.Render(FormatBytes(rep.EstTotalBytes)))
	line2 = append(line2, st.Dim.Render("no-ttl:")+" "+noTTL)
	if rep.DurationMillis > 0 {
		line2 = append(line2, st.Dim.Render("elapsed:")+" "+st.Dim.Render(formatMillisCompact(rep.DurationMillis)))
	}

	return strings.Join(line1, "  ") + "\n" + strings.Join(line2, "  ") + "\n"
}

func renderPrefixTable(prefixes []model.PrefixStat, st ui.Styles) string {
	cols := []tableCol{
		{header: "PATTERN", maxWidth: 44, middleTrunc: true},
		{header: "TYPE", maxWidth: 12},
		{header: "EST_KEYS", alignRight: true},
		{header: "EST_MEM", alignRight: true},
		{header: "SHARE", alignRight: true},
		{header: "NO_TTL", alignRight: true},
		{header: "IDLE_P50", alignRight: true},
	}

	rows := make([][]string, len(prefixes))
	for i, p := range prefixes {
		typ := p.DominantType
		if typ == "" {
			typ = "-"
		}
		idle := "-"
		if p.IdleP50Seconds > 0 {
			idle = FormatDurationSec(p.IdleP50Seconds)
		}
		rows[i] = []string{
			p.Pattern,
			typ,
			FormatCount(p.EstKeys),
			FormatBytes(p.EstBytes),
			fmt.Sprintf("%.1f%%", p.MemorySharePct),
			fmt.Sprintf("%.1f%%", p.NoTTLPct),
			idle,
		}
	}

	return renderTable(cols, rows, st, "", func(row, col int, raw, padded string) string {
		switch col {
		case 0:
			return st.Key.Render(padded)
		case 1:
			return st.Dim.Render(padded)
		case 5:
			p := prefixes[row]
			if p.NoTTLPct >= noTTLWarnPct && p.EstBytes >= noTTLWarnBytes {
				return st.Warn.Render(padded)
			}
			return st.Value.Render(padded)
		case 6:
			if raw == "-" {
				return st.Dim.Render(padded)
			}
			return st.Value.Render(padded)
		default:
			return st.Value.Render(padded)
		}
	})
}

func renderDBTable(dbs []model.DBStat, st ui.Styles) string {
	cols := []tableCol{
		{header: "DB"},
		{header: "KEYS", alignRight: true},
		{header: "EXPIRES", alignRight: true},
		{header: "NO_TTL", alignRight: true},
		{header: "EST_MEM", alignRight: true},
	}
	rows := make([][]string, len(dbs))
	for i, db := range dbs {
		rows[i] = []string{
			fmt.Sprintf("db%d", db.DB),
			FormatCount(db.TotalKeys),
			FormatCount(db.ExpiresKeys),
			FormatCount(db.NoTTLKeys),
			FormatBytes(db.EstBytes),
		}
	}
	return renderTable(cols, rows, st, "  ", func(_, col int, _, padded string) string {
		if col == 0 {
			return st.Key.Render(padded)
		}
		return st.Value.Render(padded)
	})
}

func prefixSourceLabel(rep *model.PrefixReport) string {
	src := redact.SanitizeInline(strings.TrimSpace(rep.Source))
	if src == "" {
		return "live"
	}
	return src
}

func formatEngineLabel(rep *model.PrefixReport) string {
	eng := redact.SanitizeInline(strings.TrimSpace(rep.Engine))
	ver := redact.SanitizeInline(strings.TrimSpace(rep.Version))
	switch {
	case eng != "" && ver != "":
		return eng + " " + ver
	case eng != "":
		return eng
	case ver != "":
		return ver
	case rep.RDBVersion > 0:
		return fmt.Sprintf("rdb v%d", rep.RDBVersion)
	default:
		return ""
	}
}

func formatPrefixKeysSummary(rep *model.PrefixReport) string {
	total := rep.TotalDBKeys
	if total == 0 && rep.SampledKeys > 0 {
		total = rep.SampledKeys
	}
	if rep.Exact {
		return fmt.Sprintf("%s (exact)", FormatCount(total))
	}
	base := fmt.Sprintf("%s / %s sampled", FormatCount(rep.SampledKeys), FormatCount(total))
	if rep.ConfidencePct > 0 {
		base += fmt.Sprintf(" ±%.1f%%", rep.ConfidencePct)
	}
	return base
}

func formatMillisCompact(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.2fs", float64(ms)/1000.0)
}
