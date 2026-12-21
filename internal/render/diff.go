package render

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/diff"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

const (
	diffShortMaxRows = 10
	diffValMaxW      = 28
)

// DiffText renders an environment diff report with endpoint comparison headers,
// severity summary counts, an aligned diff table, and optional warnings.
func DiffText(rep *diff.Report, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No diff report data.") + "\n"
	}

	var b strings.Builder
	b.WriteString(renderDiffHeader(rep, st))
	b.WriteString(renderDiffSummaryLine(rep, st))

	if len(rep.Diffs) > 0 {
		b.WriteByte('\n')
		b.WriteString(renderDiffTable(rep.Diffs, st))
	}

	WriteWarningsBlock(&b, rep.Warnings, st)

	return b.String()
}

// DiffShort renders a compact diff digest followed by up to 10 differences.
func DiffShort(rep *diff.Report, st ui.Styles) string {
	if rep == nil {
		return st.Dim.Render("No diff report data.") + "\n"
	}

	leftLbl := diffEndpointLabel(rep.Left, "left")
	rightLbl := diffEndpointLabel(rep.Right, "right")

	var identStr string
	switch {
	case rep.Partial && len(rep.Diffs) == 0:
		identStr = st.Warn.Render("partial")
	case rep.Identical:
		identStr = st.Pass.Render("true")
	case rep.Summary.Breaking > 0:
		identStr = st.Fail.Render("false")
	default:
		identStr = st.Warn.Render("false")
	}
	partialTag := ""
	if rep.Partial {
		partialTag = " " + st.Warn.Render("[PARTIAL]")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s vs %s  %s%s  %s%s %s%s %s%s%s\n",
		st.Key.Render(leftLbl),
		st.Key.Render(rightLbl),
		st.Dim.Render("identical="), identStr,
		st.Dim.Render("breaking="), styleDiffCount(rep.Summary.Breaking, diff.SeverityBreaking, st),
		st.Dim.Render("warning="), styleDiffCount(rep.Summary.Warning, diff.SeverityWarning, st),
		st.Dim.Render("info="), styleDiffCount(rep.Summary.Info, diff.SeverityInfo, st),
		partialTag,
	)

	if len(rep.Diffs) == 0 {
		return b.String()
	}

	limit := min(len(rep.Diffs), diffShortMaxRows)
	for i := range limit {
		d := rep.Diffs[i]
		tag := formatDiffSeverityTag(d.Severity, st)
		cat := redact.SanitizeInline(strings.TrimSpace(d.Category))
		key := redact.SanitizeInline(strings.TrimSpace(d.Key))
		item := key
		if cat != "" && key != "" {
			item = cat + "/" + key
		} else if cat != "" {
			item = cat
		}
		leftVal := dashIfEmpty(redact.SanitizeInline(d.Left))
		rightVal := dashIfEmpty(redact.SanitizeInline(d.Right))
		note := redact.SanitizeInline(strings.TrimSpace(d.Note))

		b.WriteString("  ")
		b.WriteString(tag)
		b.WriteByte(' ')
		b.WriteString(st.Key.Render(TruncateMiddle(item, 40)))
		b.WriteString(": ")
		b.WriteString(st.Value.Render(Truncate(leftVal, 32)))
		b.WriteString(" -> ")
		b.WriteString(st.Value.Render(Truncate(rightVal, 32)))
		if note != "" {
			b.WriteString(" (" + st.Dim.Render(Truncate(note, 64)) + ")")
		}
		b.WriteByte('\n')
	}
	writeMoreLine(&b, len(rep.Diffs), limit, st)

	return b.String()
}

func renderDiffHeader(rep *diff.Report, st ui.Styles) string {
	leftLbl := diffEndpointLabel(rep.Left, "left")
	rightLbl := diffEndpointLabel(rep.Right, "right")

	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s vs %s\n",
		st.Title.Render("DIFF"),
		st.Key.Render(leftLbl),
		st.Key.Render(rightLbl),
	)
	b.WriteString(formatEndpointLine("left", rep.Left, st))
	b.WriteString(formatEndpointLine("right", rep.Right, st))
	return b.String()
}

func formatEndpointLine(side string, ep diff.EndpointSummary, st ui.Styles) string {
	lbl := diffEndpointLabel(ep, side)
	parts := []string{
		st.Key.Render(lbl),
	}
	if eng := FormatEngineVersion(ep.Engine, ep.Version); eng != "" {
		parts = append(parts, st.Dim.Render(eng))
	}
	if mode := redact.SanitizeInline(strings.TrimSpace(ep.Mode)); mode != "" {
		parts = append(parts, st.Dim.Render("mode=")+st.Value.Render(mode))
	}
	parts = append(parts,
		st.Dim.Render("nodes=")+st.Value.Render(fmt.Sprintf("%dp/%dr", ep.Primaries, ep.Replicas)),
		st.Dim.Render("keys=")+st.Value.Render(FormatCount(ep.TotalKeys)),
	)
	return fmt.Sprintf("  %s %s\n", st.Section.Render(PadRight(side+":", 6)), strings.Join(parts, "  "))
}

func renderDiffSummaryLine(rep *diff.Report, st ui.Styles) string {
	if rep.Partial && len(rep.Diffs) == 0 {
		return fmt.Sprintf("%s  %s\n",
			st.Warn.Render("IDENTICAL (PARTIAL)"),
			st.Dim.Render(fmt.Sprintf("(unchanged_configs: %d)", rep.UnchangedConfigs)),
		)
	}
	if rep.Identical {
		return fmt.Sprintf("%s  %s\n",
			st.Pass.Render("IDENTICAL"),
			st.Dim.Render(fmt.Sprintf("(unchanged_configs: %d)", rep.UnchangedConfigs)),
		)
	}
	partialTag := ""
	if rep.Partial {
		partialTag = "  " + st.Warn.Render("[PARTIAL]")
	}
	return fmt.Sprintf("%s %s  %s %s  %s %s  %s %s%s\n",
		st.Section.Render("breaking:"), styleDiffCount(rep.Summary.Breaking, diff.SeverityBreaking, st),
		st.Section.Render("warning:"), styleDiffCount(rep.Summary.Warning, diff.SeverityWarning, st),
		st.Section.Render("info:"), styleDiffCount(rep.Summary.Info, diff.SeverityInfo, st),
		st.Section.Render("unchanged_configs:"), st.Dim.Render(fmt.Sprintf("%d", rep.UnchangedConfigs)),
		partialTag,
	)
}

func renderDiffTable(diffs []diff.ItemDiff, st ui.Styles) string {
	cols := []tableCol{
		{header: "SEVERITY", maxWidth: 10},
		{header: "CATEGORY", maxWidth: 12},
		{header: "KEY", maxWidth: 32, middleTrunc: true},
		{header: "LEFT", maxWidth: diffValMaxW},
		{header: "RIGHT", maxWidth: diffValMaxW},
		{header: "NOTE", maxWidth: 48},
	}

	rows := make([][]string, len(diffs))
	for i, d := range diffs {
		leftVal, rightVal := formatDiffPairValues(d.Left, d.Right)
		rows[i] = []string{
			diffSeverityLabel(d.Severity),
			dashIfEmpty(d.Category),
			dashIfEmpty(d.Key),
			leftVal,
			rightVal,
			dashIfEmpty(d.Note),
		}
	}

	return renderTable(cols, rows, st, "", func(row, col int, raw, padded string) string {
		switch col {
		case 0:
			return styleDiffSeverity(diffs[row].Severity, padded, st)
		case 1:
			return st.Dim.Render(padded)
		case 2:
			return st.Key.Render(padded)
		case 3, 4:
			if raw == "-" {
				return st.Dim.Render(padded)
			}
			return st.Value.Render(padded)
		default:
			return st.Dim.Render(padded)
		}
	})
}

func formatDiffPairValues(leftRaw, rightRaw string) (string, string) {
	left := redact.SanitizeInline(leftRaw)
	right := redact.SanitizeInline(rightRaw)
	switch {
	case left == "" && right == "":
		return "-", "-"
	case left == "":
		left = `""`
	case right == "":
		right = `""`
	}
	if lipgloss.Width(left) > diffValMaxW && lipgloss.Width(right) > diffValMaxW &&
		commonPrefixDisplayWidth(left, right) >= diffValMaxW/2 {
		left = TruncateMiddle(left, diffValMaxW)
		right = TruncateMiddle(right, diffValMaxW)
	}
	return left, right
}

func commonPrefixDisplayWidth(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	n := min(len(ra), len(rb))
	i := 0
	for i < n && ra[i] == rb[i] {
		i++
	}
	if i == 0 {
		return 0
	}
	return lipgloss.Width(string(ra[:i]))
}

func diffEndpointLabel(ep diff.EndpointSummary, fallback string) string {
	if s := redact.SanitizeInline(strings.TrimSpace(ep.Label)); s != "" {
		return s
	}
	return fallback
}

func diffSeverityLabel(sev diff.Severity) string {
	switch sev {
	case diff.SeverityBreaking:
		return "BREAKING"
	case diff.SeverityWarning:
		return "WARNING"
	case diff.SeverityInfo:
		return "INFO"
	default:
		label := strings.ToUpper(redact.SanitizeInline(strings.TrimSpace(string(sev))))
		if label == "" {
			return "INFO"
		}
		return label
	}
}

func formatDiffSeverityTag(sev diff.Severity, st ui.Styles) string {
	return styleDiffSeverity(sev, "["+diffSeverityLabel(sev)+"]", st)
}

func styleDiffSeverity(sev diff.Severity, text string, st ui.Styles) string {
	switch sev {
	case diff.SeverityBreaking:
		return st.Fail.Render(text)
	case diff.SeverityWarning:
		return st.Warn.Render(text)
	case diff.SeverityInfo:
		return st.Key.Render(text)
	default:
		return st.Dim.Render(text)
	}
}

func styleDiffCount(n int, sev diff.Severity, st ui.Styles) string {
	raw := fmt.Sprintf("%d", n)
	if n == 0 {
		return st.Dim.Render(raw)
	}
	return styleDiffSeverity(sev, raw, st)
}
