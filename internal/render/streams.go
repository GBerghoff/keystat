package render

import (
	"fmt"
	"strings"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

// StreamsText renders a summary table of streams followed by nested consumer group tables.
func StreamsText(streams []client.StreamInfo, st ui.Styles) string {
	if len(streams) == 0 {
		return st.Dim.Render("No streams found.") + "\n"
	}

	cols := []tableCol{
		{header: "STREAM", maxWidth: 40, middleTrunc: true},
		{header: "NODE", maxWidth: 24},
		{header: "LENGTH", alignRight: true},
		{header: "GROUPS", alignRight: true},
		{header: "PENDING", alignRight: true},
		{header: "MAX_LAG", alignRight: true},
		{header: "LAST_ID", maxWidth: 24},
	}

	rows := make([][]string, len(streams))
	for i, s := range streams {
		node := s.Node
		if strings.TrimSpace(node) == "" {
			node = "-"
		}
		lastID := s.LastGeneratedID
		if strings.TrimSpace(lastID) == "" {
			lastID = "-"
		}
		groupCnt := s.GroupsCount
		if groupCnt == 0 && len(s.Groups) > 0 {
			groupCnt = int64(len(s.Groups))
		}
		rows[i] = []string{
			s.Key,
			node,
			FormatCount(s.Length),
			FormatCount(groupCnt),
			FormatCount(s.TotalPending),
			formatStreamLag(s.MaxLag, s.MaxLagUnknown),
			lastID,
		}
	}

	var b strings.Builder
	b.WriteString(renderTable(cols, rows, st, "", func(row, col int, raw, padded string) string {
		s := streams[row]
		switch col {
		case 0:
			return st.Key.Render(padded)
		case 1, 6:
			return st.Dim.Render(padded)
		case 4:
			if s.TotalPending > 0 {
				return st.Warn.Render(padded)
			}
			return st.Value.Render(padded)
		case 5:
			if s.MaxLagUnknown {
				return st.Dim.Render(padded)
			}
			if s.MaxLag > 0 {
				return st.Warn.Render(padded)
			}
			return st.Value.Render(padded)
		default:
			if raw == "-" {
				return st.Dim.Render(padded)
			}
			return st.Value.Render(padded)
		}
	}))

	for _, s := range streams {
		if len(s.Groups) == 0 {
			continue
		}
		b.WriteByte('\n')
		hdr := fmt.Sprintf("Groups: %s", redact.SanitizeInline(s.Key))
		b.WriteString(st.Section.Render(hdr) + "\n")
		b.WriteString(renderStreamGroupsTable(s.Groups, st))
		for _, g := range s.Groups {
			if len(g.PendingConsumers) == 0 {
				continue
			}
			fmt.Fprintf(&b, "    %s %s\n",
				st.Dim.Render(fmt.Sprintf("%s pending consumers:", redact.SanitizeInline(g.Name))),
				st.Warn.Render(FormatPendingConsumers(g.PendingConsumers, 5)),
			)
		}
	}
	return b.String()
}

// StreamsShort renders a compact multi-line summary of streams and backlog totals.
func StreamsShort(streams []client.StreamInfo, st ui.Styles) string {
	if len(streams) == 0 {
		return st.Dim.Render("No streams found.") + "\n"
	}

	var totalPending, maxLag int64
	anyKnownLag := false
	anyUnknownLag := false
	for _, s := range streams {
		totalPending += s.TotalPending
		if s.MaxLagUnknown {
			anyUnknownLag = true
			continue
		}
		anyKnownLag = true
		if s.MaxLag > maxLag {
			maxLag = s.MaxLag
		}
	}

	var b strings.Builder
	pendStr := FormatCount(totalPending)
	if totalPending > 0 {
		pendStr = st.Warn.Render(pendStr)
	}
	lagStr := "-"
	if anyKnownLag || !anyUnknownLag {
		lagStr = FormatCount(maxLag)
		if maxLag > 0 {
			lagStr = st.Warn.Render(lagStr)
		}
	}
	fmt.Fprintf(&b, "%s %d  %s %s  %s %s\n",
		st.Section.Render("streams:"), len(streams),
		st.Section.Render("pending:"), pendStr,
		st.Section.Render("max_lag:"), lagStr,
	)

	limit := min(len(streams), shortMaxRows)
	for _, s := range streams[:limit] {
		key := TruncateMiddle(redact.SanitizeInline(s.Key), 36)
		groupCnt := s.GroupsCount
		if groupCnt == 0 && len(s.Groups) > 0 {
			groupCnt = int64(len(s.Groups))
		}
		fmt.Fprintf(&b, "  %s  len=%s  groups=%d  pending=%s  lag=%s\n",
			st.Key.Render(key),
			FormatCount(s.Length),
			groupCnt,
			FormatCount(s.TotalPending),
			formatStreamLag(s.MaxLag, s.MaxLagUnknown),
		)
		for _, g := range s.Groups {
			if len(g.PendingConsumers) == 0 {
				continue
			}
			fmt.Fprintf(&b, "    %s %s\n",
				st.Dim.Render(fmt.Sprintf("%s pending consumers:", redact.SanitizeInline(g.Name))),
				st.Warn.Render(FormatPendingConsumers(g.PendingConsumers, 3)),
			)
		}
	}
	writeMoreLine(&b, len(streams), limit, st)
	return b.String()
}

func renderStreamGroupsTable(groups []client.StreamGroupInfo, st ui.Styles) string {
	cols := []tableCol{
		{header: "GROUP", maxWidth: 32},
		{header: "CONSUMERS", alignRight: true},
		{header: "PENDING", alignRight: true},
		{header: "LAG", alignRight: true},
		{header: "LAST_ID", maxWidth: 24},
	}

	rows := make([][]string, len(groups))
	for i, g := range groups {
		lastID := g.LastDeliveredID
		if strings.TrimSpace(lastID) == "" {
			lastID = "-"
		}
		rows[i] = []string{
			g.Name,
			FormatCount(g.Consumers),
			FormatCount(g.Pending),
			formatStreamLag(g.Lag, g.LagUnknown),
			lastID,
		}
	}

	return renderTable(cols, rows, st, "  ", func(row, col int, _, padded string) string {
		g := groups[row]
		switch col {
		case 0:
			return st.Key.Render(padded)
		case 2:
			if g.Pending > 0 {
				return st.Warn.Render(padded)
			}
			return st.Value.Render(padded)
		case 3:
			if g.LagUnknown {
				return st.Dim.Render(padded)
			}
			if g.Lag > 0 {
				return st.Warn.Render(padded)
			}
			return st.Value.Render(padded)
		case 4:
			return st.Dim.Render(padded)
		default:
			return st.Value.Render(padded)
		}
	})
}

// FormatPendingConsumers formats a concise comma-separated summary of consumers with pending entries.
func FormatPendingConsumers(consumers []client.StreamConsumerInfo, maxShow int) string {
	if len(consumers) == 0 {
		return ""
	}
	limit := len(consumers)
	if maxShow > 0 && limit > maxShow {
		limit = maxShow
	}
	parts := make([]string, 0, limit+1)
	for _, c := range consumers[:limit] {
		name := redact.SanitizeInline(c.Name)
		if name == "" {
			name = "-"
		}
		if c.IdleMs > 0 {
			parts = append(parts, fmt.Sprintf("%s (%s pending, idle %s)", name, FormatCount(c.Pending), formatIdleMs(c.IdleMs)))
		} else {
			parts = append(parts, fmt.Sprintf("%s (%s pending)", name, FormatCount(c.Pending)))
		}
	}
	if len(consumers) > limit {
		parts = append(parts, fmt.Sprintf("+%d more", len(consumers)-limit))
	}
	return strings.Join(parts, ", ")
}

func formatStreamLag(lag int64, unknown bool) string {
	if unknown {
		return "-"
	}
	return FormatCount(lag)
}

func formatIdleMs(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return FormatDurationSec(ms / 1000)
}
