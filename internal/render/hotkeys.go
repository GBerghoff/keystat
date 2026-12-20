package render

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

// HotKeysText renders sampled hot prefixes and hot keys using either LFU frequency
// or active IDLETIME recency columns depending on rep.RankingMode.
func HotKeysText(rep *client.HotKeysReport, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No hotkeys report data.") + "\n"
	}

	isLFU := isLFUMode(rep.RankingMode)

	var b strings.Builder
	b.WriteString(renderHotKeysHeader(rep, st))
	b.WriteByte('\n')

	if len(rep.Prefixes) > 0 {
		b.WriteString(st.Section.Render("HOT PREFIXES") + "\n")
		b.WriteString(renderHotPrefixesTable(rep.Prefixes, isLFU, st))
		b.WriteByte('\n')
	}

	if len(rep.Keys) == 0 {
		b.WriteString(st.Dim.Render("No keys matched.") + "\n")
	} else {
		b.WriteString(st.Section.Render("HOT KEYS") + "\n")
		b.WriteString(renderHotKeysTable(rep.Keys, isLFU, st))
	}

	WriteWarningsBlock(&b, rep.Warnings, st)
	return b.String()
}

// HotKeysShort renders a summary header followed by up to 5 top hot keys.
func HotKeysShort(rep *client.HotKeysReport, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No hotkeys report data.") + "\n"
	}

	isLFU := isLFUMode(rep.RankingMode)
	target := dashIfEmpty(redact.SanitizeInline(strings.TrimSpace(rep.Target)))
	mode := dashIfEmpty(redact.SanitizeInline(strings.TrimSpace(rep.RankingMode)))
	policy := dashIfEmpty(redact.SanitizeInline(strings.TrimSpace(rep.MaxMemoryPolicy)))

	parts := []string{
		st.Title.Render("HOTKEYS"),
		st.Key.Render(target),
		st.Dim.Render("mode=") + st.Value.Render(mode),
		st.Dim.Render("policy=") + st.Value.Render(policy),
		st.Dim.Render("sampled=") + st.Value.Render(fmt.Sprintf("%s/%s", FormatCount(rep.SampledKeys), FormatCount(rep.TotalDBKeys))),
	}
	if rep.UsedReplica {
		parts = append(parts, st.Accent.Render("[replica]"))
	}

	var b strings.Builder
	b.WriteString(strings.Join(parts, " ") + "\n")

	if len(rep.Keys) == 0 {
		b.WriteString("  " + st.Dim.Render("No keys matched.") + "\n")
	} else {
		limit := min(len(rep.Keys), shortMaxRows)
		for i := range limit {
			k := rep.Keys[i]
			keyStr := TruncateMiddle(redact.SanitizeInline(k.Key), 44)
			typ := dashIfEmpty(redact.SanitizeInline(k.Type))
			rankPart := formatHotKeyRankShort(k, isLFU)
			memStr := "-"
			if k.MemoryBytes > 0 {
				memStr = FormatBytes(k.MemoryBytes)
			}
			fmt.Fprintf(&b, "  %s  %s  mem=%s  type=%s\n",
				st.Key.Render(keyStr),
				st.Value.Render(rankPart),
				st.Value.Render(memStr),
				st.Dim.Render(typ),
			)
		}
		writeMoreLine(&b, len(rep.Keys), limit, st)
	}

	warnings := filterHotKeysShortWarnings(rep.Warnings)
	if len(warnings) > 0 {
		limit := min(len(warnings), statShortWarnMax)
		for i := range limit {
			fmt.Fprintf(&b, "  %s %s\n", st.Warn.Render("!"), truncateWordBoundary(warnings[i], statShortLineMax-4))
		}
		writeMoreLine(&b, len(warnings), limit, st)
	}
	return b.String()
}

func filterHotKeysShortWarnings(raw []string) []string {
	cleaned := cleanNonEmptySlice(raw)
	if len(cleaned) == 0 {
		return nil
	}
	out := make([]string, 0, len(cleaned))
	for _, w := range cleaned {
		if strings.Contains(strings.ToLower(w), "not *-lfu") {
			continue
		}
		out = append(out, w)
	}
	return out
}

func isLFUMode(rankingMode string) bool {
	return strings.EqualFold(strings.TrimSpace(rankingMode), "lfu")
}

func renderHotKeysHeader(rep *client.HotKeysReport, st ui.Styles) string {
	parts := []string{st.Title.Render("HOTKEYS")}
	if target := redact.SanitizeInline(strings.TrimSpace(rep.Target)); target != "" {
		parts = append(parts, st.Key.Render(target))
	}
	mode := dashIfEmpty(redact.SanitizeInline(strings.TrimSpace(rep.RankingMode)))
	policy := dashIfEmpty(redact.SanitizeInline(strings.TrimSpace(rep.MaxMemoryPolicy)))
	parts = append(parts,
		st.Dim.Render("mode:")+" "+st.Value.Render(mode),
		st.Dim.Render("policy:")+" "+st.Value.Render(policy),
		st.Dim.Render("sampled:")+" "+st.Value.Render(fmt.Sprintf("%s/%s", FormatCount(rep.SampledKeys), FormatCount(rep.TotalDBKeys))),
	)
	if rep.UsedReplica {
		parts = append(parts, st.Accent.Render("[replica]"))
	}
	parts = append(parts,
		st.Dim.Render("elapsed:")+" "+st.Dim.Render(fmt.Sprintf("%dms", rep.DurationMillis)),
	)
	return strings.Join(parts, "  ") + "\n"
}

func renderHotPrefixesTable(prefixes []client.HotPrefixEntry, isLFU bool, st ui.Styles) string {
	var cols []tableCol
	if isLFU {
		cols = []tableCol{
			{header: "PATTERN", maxWidth: 44, middleTrunc: true},
			{header: "SAMPLED", alignRight: true},
			{header: "MAX_FREQ", alignRight: true},
			{header: "HOT>=64", alignRight: true},
			{header: "SAMPLED_MEM", alignRight: true},
		}
	} else {
		cols = []tableCol{
			{header: "PATTERN", maxWidth: 44, middleTrunc: true},
			{header: "SAMPLED", alignRight: true},
			{header: "MIN_IDLE", alignRight: true},
			{header: "ACTIVE<60S", alignRight: true},
			{header: "SAMPLED_MEM", alignRight: true},
		}
	}

	rows := make([][]string, len(prefixes))
	for i, p := range prefixes {
		mem := "-"
		if p.SampledBytes > 0 {
			mem = FormatBytes(p.SampledBytes)
		}
		if isLFU {
			rows[i] = []string{
				dashIfEmpty(p.Pattern),
				FormatCount(p.SampledKeys),
				strconv.FormatInt(p.MaxFreq, 10),
				FormatCount(p.HotCount),
				mem,
			}
		} else {
			rows[i] = []string{
				dashIfEmpty(p.Pattern),
				FormatCount(p.SampledKeys),
				FormatDurationSec(p.MinIdleSeconds),
				FormatCount(p.ActiveUnder60s),
				mem,
			}
		}
	}

	return renderTable(cols, rows, st, "", func(_, col int, raw, padded string) string {
		if col == 0 {
			return st.Key.Render(padded)
		}
		if raw == "-" {
			return st.Dim.Render(padded)
		}
		return st.Value.Render(padded)
	})
}

func renderHotKeysTable(keys []client.HotKeyEntry, isLFU bool, st ui.Styles) string {
	rankHeader := "IDLE"
	if isLFU {
		rankHeader = "FREQ(0-255)"
	}
	cols := []tableCol{
		{header: "KEY", maxWidth: 44, middleTrunc: true},
		{header: "TYPE", maxWidth: 12},
		{header: rankHeader, alignRight: true},
		{header: "MEM", alignRight: true},
		{header: "TTL", alignRight: true},
		{header: "PATTERN", maxWidth: 36, middleTrunc: true},
	}

	rows := make([][]string, len(keys))
	for i, k := range keys {
		mem := "-"
		if k.MemoryBytes > 0 {
			mem = FormatBytes(k.MemoryBytes)
		}
		rows[i] = []string{
			dashIfEmpty(k.Key),
			dashIfEmpty(k.Type),
			formatHotKeyRankCell(k, isLFU),
			mem,
			formatKeyPTTL(k.PTTLMs),
			dashIfEmpty(k.Pattern),
		}
	}

	return renderTable(cols, rows, st, "", func(_, col int, raw, padded string) string {
		switch col {
		case 0:
			return st.Key.Render(padded)
		case 1, 5:
			return st.Dim.Render(padded)
		default:
			if raw == "-" {
				return st.Dim.Render(padded)
			}
			return st.Value.Render(padded)
		}
	})
}

func formatHotKeyRankCell(k client.HotKeyEntry, isLFU bool) string {
	if isLFU {
		if !k.FreqKnown {
			return "-"
		}
		return strconv.FormatInt(k.Freq, 10)
	}
	if !k.IdleKnown || k.IdleSeconds < 0 {
		return "-"
	}
	return FormatDurationSec(k.IdleSeconds)
}

func formatHotKeyRankShort(k client.HotKeyEntry, isLFU bool) string {
	if isLFU {
		if !k.FreqKnown {
			return "freq=-"
		}
		return fmt.Sprintf("freq=%d", k.Freq)
	}
	if !k.IdleKnown || k.IdleSeconds < 0 {
		return "idle=-"
	}
	return fmt.Sprintf("idle=%ds", k.IdleSeconds)
}

func formatKeyPTTL(pttlMs int64) string {
	if pttlMs < 0 {
		return "no-ttl"
	}
	return FormatTTLMs(pttlMs)
}
