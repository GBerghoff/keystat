package render

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
	"github.com/GBerghoff/keystat/internal/ui"
)

const (
	slowWarnMicros = 10_000  // 10ms
	slowFailMicros = 100_000 // 100ms
	latWarnMs      = 50
	latFailMs      = 200
	clientBufWarn  = 10 << 20 // 10 MiB
	shortMaxLat    = 3
)

// SlowlogText renders slowlog entries and optional latency spike events as aligned tables.
func SlowlogText(entries []client.SlowlogEntry, latency []client.LatencyEvent, st ui.Styles) string {
	if len(entries) == 0 && len(latency) == 0 {
		return st.Dim.Render("No slowlog entries or latency events.") + "\n"
	}

	var b strings.Builder
	b.WriteString(st.Title.Render(fmt.Sprintf("Slowlog (%d)", len(entries))) + "\n")
	if len(entries) == 0 {
		b.WriteString(st.Dim.Render("No slowlog entries.") + "\n")
	} else {
		b.WriteString(renderSlowlogTable(entries, st))
	}

	if len(latency) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Title.Render(fmt.Sprintf("Latency Events (%d)", len(latency))) + "\n")
		b.WriteString(renderLatencyTable(latency, st))
	}
	return b.String()
}

// SlowlogShort renders a compact multi-line summary of slowlog entries and latency events.
func SlowlogShort(entries []client.SlowlogEntry, latency []client.LatencyEvent, st ui.Styles) string {
	if len(entries) == 0 && len(latency) == 0 {
		return st.Dim.Render("No slowlog entries or latency events.") + "\n"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %d  %s %d\n",
		st.Section.Render("slowlog:"), len(entries),
		st.Section.Render("latency_events:"), len(latency),
	)

	limit := min(len(entries), shortMaxRows)
	for i := range limit {
		e := entries[i]
		dur := styleSlowDuration(e.DurationUs, formatDurationMicros(e.DurationUs), st)
		cmd := Truncate(formatSlowlogCommand(e.Args), 64)
		fmt.Fprintf(&b, "  #%d  %s  %s\n", e.ID, dur, st.Value.Render(cmd))
	}
	writeMoreLine(&b, len(entries), limit, st)

	if len(latency) > 0 {
		latLimit := min(len(latency), shortMaxLat)
		for i := range latLimit {
			ev := latency[i]
			evName := redact.SanitizeInline(ev.Event)
			maxStr := styleLatencyMs(ev.MaxMs, fmt.Sprintf("%dms", ev.MaxMs), st)
			fmt.Fprintf(&b, "  latency %s  latest=%dms  max=%s\n", st.Key.Render(evName), ev.LatestMs, maxStr)
		}
		writeMoreLine(&b, len(latency), latLimit, st)
	}
	return b.String()
}

func renderSlowlogTable(entries []client.SlowlogEntry, st ui.Styles) string {
	cols := []tableCol{
		{header: "ID", alignRight: true},
		{header: "TIME"},
		{header: "DURATION", alignRight: true},
		{header: "NODE", maxWidth: 24},
		{header: "CLIENT", maxWidth: 26},
		{header: "COMMAND", maxWidth: 64},
	}

	rows := make([][]string, len(entries))
	for i, e := range entries {
		node := e.Node
		if strings.TrimSpace(node) == "" {
			node = "-"
		}
		rows[i] = []string{
			strconv.FormatInt(e.ID, 10),
			formatTimestampUTC(e.Timestamp),
			formatDurationMicros(e.DurationUs),
			node,
			formatSlowlogClient(e),
			formatSlowlogCommand(e.Args),
		}
	}

	return renderTable(cols, rows, st, "", func(row, col int, _, padded string) string {
		switch col {
		case 0, 1, 3, 4:
			return st.Dim.Render(padded)
		case 2:
			return styleSlowDuration(entries[row].DurationUs, padded, st)
		default:
			return st.Value.Render(padded)
		}
	})
}

func renderLatencyTable(events []client.LatencyEvent, st ui.Styles) string {
	cols := []tableCol{
		{header: "EVENT", maxWidth: 28},
		{header: "NODE", maxWidth: 24},
		{header: "LATEST", alignRight: true},
		{header: "MAX", alignRight: true},
		{header: "TIME"},
	}

	rows := make([][]string, len(events))
	for i, ev := range events {
		node := ev.Node
		if strings.TrimSpace(node) == "" {
			node = "-"
		}
		rows[i] = []string{
			ev.Event,
			node,
			fmt.Sprintf("%dms", ev.LatestMs),
			fmt.Sprintf("%dms", ev.MaxMs),
			formatTimestampUTC(ev.Timestamp),
		}
	}

	return renderTable(cols, rows, st, "", func(row, col int, _, padded string) string {
		switch col {
		case 0:
			return st.Key.Render(padded)
		case 2:
			return styleLatencyMs(events[row].LatestMs, padded, st)
		case 3:
			return styleLatencyMs(events[row].MaxMs, padded, st)
		default:
			return st.Dim.Render(padded)
		}
	})
}

// ClientsText renders active client connections as an aligned table.
func ClientsText(conns []client.ClientConn, st ui.Styles) string {
	if len(conns) == 0 {
		return st.Dim.Render("No active clients.") + "\n"
	}

	var totalOMem int64
	for _, c := range conns {
		totalOMem += c.OMemBytes
	}

	var b strings.Builder
	hdr := fmt.Sprintf("Clients (%d)", len(conns))
	if totalOMem > 0 {
		hdr += "  " + st.Dim.Render("total_omem:") + " " + st.Value.Render(FormatBytes(totalOMem))
	}
	b.WriteString(st.Title.Render(hdr) + "\n")

	cols := []tableCol{
		{header: "ID", alignRight: true},
		{header: "ADDR", maxWidth: 24},
		{header: "NAME", maxWidth: 20},
		{header: "USER", maxWidth: 16},
		{header: "DB", alignRight: true},
		{header: "AGE", alignRight: true},
		{header: "IDLE", alignRight: true},
		{header: "FLAGS", maxWidth: 8},
		{header: "CMD", maxWidth: 18},
		{header: "QBUF", alignRight: true},
		{header: "OMEM", alignRight: true},
	}

	rows := make([][]string, len(conns))
	for i, c := range conns {
		rows[i] = []string{
			dashIfEmpty(c.ID),
			dashIfEmpty(c.Addr),
			dashIfEmpty(c.Name),
			dashIfEmpty(c.User),
			strconv.Itoa(c.DB),
			FormatDurationSec(c.AgeSec),
			FormatDurationSec(c.IdleSec),
			dashIfEmpty(c.Flags),
			dashIfEmpty(c.Cmd),
			FormatBytes(c.QBufBytes),
			FormatBytes(c.OMemBytes),
		}
	}

	b.WriteString(renderTable(cols, rows, st, "", func(row, col int, raw, padded string) string {
		c := conns[row]
		switch col {
		case 1:
			return st.Key.Render(padded)
		case 9:
			if c.QBufBytes >= clientBufWarn {
				return st.Warn.Render(padded)
			}
			return st.Value.Render(padded)
		case 10:
			if c.OMemBytes >= clientBufWarn {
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
	return b.String()
}

// ClientsShort renders a compact multi-line summary of active client connections.
func ClientsShort(conns []client.ClientConn, st ui.Styles) string {
	if len(conns) == 0 {
		return st.Dim.Render("No active clients.") + "\n"
	}

	var totalOMem int64
	for _, c := range conns {
		totalOMem += c.OMemBytes
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %d  %s %s\n",
		st.Section.Render("clients:"), len(conns),
		st.Section.Render("total_omem:"), FormatBytes(totalOMem),
	)

	limit := min(len(conns), shortMaxRows)
	for i := range limit {
		c := conns[i]
		addr := redact.SanitizeInline(c.Addr)
		name := redact.SanitizeInline(c.Name)
		label := addr
		if name != "" {
			label += " (" + name + ")"
		}
		fmt.Fprintf(&b, "  %s  user=%s  db=%d  cmd=%s  idle=%s  omem=%s\n",
			st.Key.Render(Truncate(label, 34)),
			dashIfEmpty(redact.SanitizeInline(c.User)),
			c.DB,
			dashIfEmpty(redact.SanitizeInline(c.Cmd)),
			FormatDurationSec(c.IdleSec),
			FormatBytes(c.OMemBytes),
		)
	}
	writeMoreLine(&b, len(conns), limit, st)
	return b.String()
}

// RESPText formats a decoded RESP2 or RESP3 value in a redis-cli-style layout
// with terminal escape sequences stripped.
func RESPText(val resp.Value, st ui.Styles) string {
	return formatRESPValue(val, st, "", 0) + "\n"
}

func formatRESPValue(val resp.Value, st ui.Styles, indent string, depth int) string {
	if depth > resp.MaxDepth {
		return st.Dim.Render("(max depth reached)")
	}
	switch val.Kind {
	case resp.KindNull:
		return st.Dim.Render("(nil)")
	case resp.KindSimpleString:
		return st.Pass.Render(redact.SanitizeInline(val.Str))
	case resp.KindError:
		return st.Fail.Render("(error) " + redact.SanitizeInline(val.Str))
	case resp.KindInt:
		return st.Accent.Render(fmt.Sprintf("(integer) %d", val.Int))
	case resp.KindDouble:
		return st.Accent.Render("(double) " + strconv.FormatFloat(val.Float, 'g', -1, 64))
	case resp.KindBool:
		return st.Bool.Render(fmt.Sprintf("(boolean) %t", val.Bool))
	case resp.KindBigNumber:
		return st.Accent.Render("(big number) " + redact.SanitizeInline(val.Str))
	case resp.KindBulkString:
		return formatRESPBulk(val, st)
	case resp.KindVerbatimString:
		return st.Value.Render(strconv.Quote(redact.SanitizeInline(val.Str)))
	case resp.KindArray:
		return formatRESPAggregate(val.Elems, "(empty array)", st, indent, depth)
	case resp.KindSet:
		return formatRESPAggregate(val.Elems, "(empty set)", st, indent, depth)
	case resp.KindMap:
		return formatRESPMap(val.KV, st, indent, depth)
	default:
		return st.Dim.Render(fmt.Sprintf("(unknown %s)", val.Kind.String()))
	}
}

func formatRESPBulk(val resp.Value, st ui.Styles) string {
	raw := val.AsBytes()
	if !utf8.Valid(raw) {
		return st.Dim.Render(fmt.Sprintf("<binary %d bytes>", len(raw)))
	}
	return st.Value.Render(strconv.Quote(redact.SanitizeInline(string(raw))))
}

func formatRESPAggregate(elems []resp.Value, emptyLabel string, st ui.Styles, indent string, depth int) string {
	if len(elems) == 0 {
		return st.Dim.Render(emptyLabel)
	}
	numW := len(strconv.Itoa(len(elems)))
	childIndent := indent + strings.Repeat(" ", numW+2)

	var b strings.Builder
	for i, elem := range elems {
		if i > 0 {
			b.WriteByte('\n')
			b.WriteString(indent)
		}
		prefix := fmt.Sprintf("%*d) ", numW, i+1)
		b.WriteString(st.Dim.Render(prefix))
		b.WriteString(formatRESPValue(elem, st, childIndent, depth+1))
	}
	return b.String()
}

func formatRESPMap(kvs []resp.KeyValue, st ui.Styles, indent string, depth int) string {
	if len(kvs) == 0 {
		return st.Dim.Render("(empty map)")
	}
	numW := len(strconv.Itoa(len(kvs)))
	childIndent := indent + strings.Repeat(" ", numW+2)

	var b strings.Builder
	for i, kv := range kvs {
		if i > 0 {
			b.WriteByte('\n')
			b.WriteString(indent)
		}
		prefix := fmt.Sprintf("%*d# ", numW, i+1)
		b.WriteString(st.Dim.Render(prefix))
		kStr := formatRESPValue(kv.Key, st, childIndent, depth+1)
		vStr := formatRESPValue(kv.Val, st, childIndent+"   ", depth+1)
		b.WriteString(kStr)
		b.WriteString(st.Dim.Render(" => "))
		b.WriteString(vStr)
	}
	return b.String()
}

// ProfilesText renders saved connection profiles with an active marker and redacted URLs.
func ProfilesText(cfg *config.File, st ui.Styles) string {
	if cfg == nil || len(cfg.Profiles) == 0 {
		return st.Dim.Render("No saved profiles.") + "\n"
	}

	names := cfg.SortedNames()
	cols := []tableCol{
		{header: "ACTIVE"},
		{header: "NAME", maxWidth: 28},
		{header: "URL", maxWidth: 48},
		{header: "DB", alignRight: true},
		{header: "MODE", maxWidth: 24},
		{header: "FLAGS", maxWidth: 36},
	}

	rows := make([][]string, len(names))
	for i, name := range names {
		p := cfg.Profiles[name].Redacted()
		active := ""
		if name == cfg.ActiveProfile {
			active = "*"
		}
		rows[i] = []string{
			active,
			name,
			dashIfEmpty(p.URL),
			strconv.Itoa(p.DB),
			profileMode(p),
			profileFlags(p),
		}
	}

	return renderTable(cols, rows, st, "", func(row, col int, raw, padded string) string {
		switch col {
		case 0:
			if raw == "*" {
				return st.Pass.Render(padded)
			}
			return padded
		case 1:
			if names[row] == cfg.ActiveProfile {
				return st.Pass.Render(padded)
			}
			return st.Key.Render(padded)
		case 2, 3:
			return st.Value.Render(padded)
		default:
			return st.Dim.Render(padded)
		}
	})
}

func profileMode(p config.Profile) string {
	if p.Cluster {
		return "cluster"
	}
	if m := redact.SanitizeInline(strings.TrimSpace(p.SentinelMaster)); m != "" {
		return "sentinel:" + m
	}
	return "standalone"
}

func profileFlags(p config.Profile) string {
	var flags []string
	if p.TLS {
		flags = append(flags, "tls")
	}
	if p.Insecure {
		flags = append(flags, "insecure")
	}
	if p.AWSIAM {
		flags = append(flags, "aws-iam")
	}
	if env := redact.SanitizeInline(strings.TrimSpace(p.PasswordEnv)); env != "" {
		flags = append(flags, "pass-env:"+env)
	}
	if len(flags) == 0 {
		return "-"
	}
	return strings.Join(flags, ",")
}

func formatTimestampUTC(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

func formatSlowlogClient(e client.SlowlogEntry) string {
	name := redact.SanitizeInline(strings.TrimSpace(e.ClientName))
	addr := redact.SanitizeInline(strings.TrimSpace(e.ClientAddr))
	switch {
	case name != "" && addr != "":
		return name + "@" + addr
	case name != "":
		return name
	case addr != "":
		return addr
	default:
		return "-"
	}
}

func formatSlowlogCommand(args []string) string {
	if len(args) == 0 {
		return "-"
	}
	redacted := redact.RedactCommandArgs(args)
	for i, a := range redacted {
		redacted[i] = redact.SanitizeInline(a)
	}
	return strings.Join(redacted, " ")
}

func styleSlowDuration(us int64, text string, st ui.Styles) string {
	switch {
	case us >= slowFailMicros:
		return st.Fail.Render(text)
	case us >= slowWarnMicros:
		return st.Warn.Render(text)
	default:
		return st.Value.Render(text)
	}
}

func styleLatencyMs(ms int64, text string, st ui.Styles) string {
	switch {
	case ms >= latFailMs:
		return st.Fail.Render(text)
	case ms >= latWarnMs:
		return st.Warn.Render(text)
	default:
		return st.Value.Render(text)
	}
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
