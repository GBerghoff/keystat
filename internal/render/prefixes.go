package render

import (
	"fmt"
	"strings"

	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

const (
	noTTLWarnPct        = 95.0
	noTTLWarnBytes      = 1 << 20  // 1 MiB
	noTTLCritBytes      = 32 << 20 // 32 MiB
	noTTLCritShareBytes = 16 << 20 // 16 MiB
	noTTLCritSharePct   = 25.0
	ttlCliffMinExpiring = 100
	shortMaxRows        = 5
)

// NoTTLSeverity classifies a prefix's missing-TTL risk:
// 0 = normal (< 95% or < 1 MiB), 1 = warning (amber), 2 = critical (red).
func NoTTLSeverity(noTTLPct float64, estBytes int64, memorySharePct float64) int {
	if noTTLPct < noTTLWarnPct || estBytes < noTTLWarnBytes {
		return 0
	}
	if estBytes >= noTTLCritBytes || (estBytes >= noTTLCritShareBytes && memorySharePct >= noTTLCritSharePct) {
		return 2
	}
	return 1
}

func styleNoTTLText(text string, sev int, st ui.Styles, useValueDefault bool) string {
	switch sev {
	case 2:
		return st.Fail.Render(text)
	case 1:
		return st.Warn.Render(text)
	default:
		if useValueDefault {
			return st.Value.Render(text)
		}
		return text
	}
}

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

	if len(rep.TopKeys) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("TOP LARGEST KEYS") + "\n")
		includeDB := strings.EqualFold(strings.TrimSpace(rep.Source), "rdb") || len(rep.Databases) > 1
		b.WriteString(renderTopKeysTable(rep.TopKeys, includeDB, st))
	}

	WriteWarningsBlock(&b, rep.Warnings, st)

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

	noTTLStr := styleNoTTLText(fmt.Sprintf("%.1f%%", rep.NoTTLPct), NoTTLSeverity(rep.NoTTLPct, rep.EstTotalBytes, 100.0), st, false)
	if pat := redact.SanitizeInline(strings.TrimSpace(rep.Pattern)); pat != "" {
		matched := prefixMatchedKeys(rep)
		fmt.Fprintf(&b, "%s%s  %s%s/%s  %s %s\n",
			st.Section.Render("filter="), st.Key.Render(pat),
			st.Section.Render("matched="), FormatCount(matched), FormatCount(rep.TotalDBKeys),
			st.Section.Render("no-ttl:"), noTTLStr,
		)
	} else {
		keysStr := formatPrefixKeysSummary(rep)
		fmt.Fprintf(&b, "%s %s  %s %s\n",
			st.Section.Render("keys:"), keysStr,
			st.Section.Render("no-ttl:"), noTTLStr,
		)
	}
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
		pNoTTL := styleNoTTLText(fmt.Sprintf("%.1f%%", p.NoTTLPct), NoTTLSeverity(p.NoTTLPct, p.EstBytes, p.MemorySharePct), st, false)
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

	noTTL := styleNoTTLText(fmt.Sprintf("%.1f%%", rep.NoTTLPct), NoTTLSeverity(rep.NoTTLPct, rep.EstTotalBytes, 100.0), st, true)

	var line2 []string
	if pat := redact.SanitizeInline(strings.TrimSpace(rep.Pattern)); pat != "" {
		matched := prefixMatchedKeys(rep)
		line2 = append(line2, st.Dim.Render("filter:")+" "+st.Key.Render(pat))
		line2 = append(line2, st.Dim.Render("matched:")+" "+st.Value.Render(fmt.Sprintf("%s / %s", FormatCount(matched), FormatCount(rep.TotalDBKeys))))
	} else {
		line2 = append(line2, st.Dim.Render("keys:")+" "+st.Value.Render(formatPrefixKeysSummary(rep)))
	}
	line2 = append(line2, st.Dim.Render("mem:")+" "+st.Value.Render(FormatBytes(rep.EstTotalBytes)))
	line2 = append(line2, st.Dim.Render("no-ttl:")+" "+noTTL)
	if rep.DurationMillis > 0 {
		line2 = append(line2, st.Dim.Render("elapsed:")+" "+st.Dim.Render(formatMillisCompact(rep.DurationMillis)))
	}

	out := strings.Join(line1, "  ") + "\n" + strings.Join(line2, "  ") + "\n"
	if rep.TTLBuckets.Total() > 0 {
		out += renderTTLBucketsLine(rep.TTLBuckets, st) + "\n"
	}
	return out
}

func renderTTLBucketsLine(b model.TTLBuckets, st ui.Styles) string {
	expiring := b.Under5m + b.Under1h + b.Under24h + b.Under7d + b.Over7d
	under5mText := "<5m " + FormatCount(b.Under5m)
	if expiring >= ttlCliffMinExpiring && b.Under5m*2 >= expiring {
		under5mText = st.Warn.Render(under5mText)
	} else {
		under5mText = st.Value.Render(under5mText)
	}

	parts := []string{
		st.Value.Render("no-ttl " + FormatCount(b.NoTTL)),
		under5mText,
		st.Value.Render("5m-1h " + FormatCount(b.Under1h)),
		st.Value.Render("1h-24h " + FormatCount(b.Under24h)),
		st.Value.Render("1d-7d " + FormatCount(b.Under7d)),
		st.Value.Render(">7d " + FormatCount(b.Over7d)),
	}
	return st.Dim.Render("ttl:") + " " + strings.Join(parts, "  ")
}

func renderTopKeysTable(keys []model.BigKey, includeDB bool, st ui.Styles) string {
	cols := []tableCol{
		{header: "KEY", maxWidth: 44, middleTrunc: true},
		{header: "TYPE", maxWidth: 12},
	}
	if includeDB {
		cols = append(cols, tableCol{header: "DB", alignRight: true})
	}
	cols = append(cols,
		tableCol{header: "EST_MEM", alignRight: true},
		tableCol{header: "ELEMENTS", alignRight: true},
		tableCol{header: "TTL", alignRight: true},
		tableCol{header: "PATTERN", maxWidth: 36, middleTrunc: true},
	)

	rows := make([][]string, len(keys))
	for i, k := range keys {
		elems := "-"
		if k.Elements > 0 {
			elems = FormatCount(k.Elements)
		}
		row := make([]string, 0, len(cols))
		row = append(row, dashIfEmpty(k.Key), dashIfEmpty(k.Type))
		if includeDB {
			row = append(row, fmt.Sprintf("db%d", k.DB))
		}
		row = append(row,
			FormatBytes(k.EstBytes),
			elems,
			formatKeyPTTL(k.PTTLMs),
			dashIfEmpty(k.Pattern),
		)
		rows[i] = row
	}

	patCol := len(cols) - 1
	return renderTable(cols, rows, st, "", func(_, col int, raw, padded string) string {
		switch col {
		case 0:
			return st.Key.Render(padded)
		case 1, patCol:
			return st.Dim.Render(padded)
		default:
			if raw == "-" {
				return st.Dim.Render(padded)
			}
			return st.Value.Render(padded)
		}
	})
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
			return styleNoTTLText(padded, NoTTLSeverity(p.NoTTLPct, p.EstBytes, p.MemorySharePct), st, true)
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
	if s := FormatEngineVersion(rep.Engine, rep.Version); s != "" {
		return s
	}
	if rep.RDBVersion > 0 {
		return fmt.Sprintf("rdb v%d", rep.RDBVersion)
	}
	return ""
}

func prefixMatchedKeys(rep *model.PrefixReport) int64 {
	if rep.Exact {
		return rep.SampledKeys
	}
	var sum int64
	for _, p := range rep.Prefixes {
		sum += p.EstKeys
	}
	if sum == 0 {
		sum = rep.SampledKeys
	}
	return sum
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
		base += fmt.Sprintf(" ±%.1f%% key-share", rep.ConfidencePct)
	}
	return base
}

func formatMillisCompact(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.2fs", float64(ms)/1000.0)
}
