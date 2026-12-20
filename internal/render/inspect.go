package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

const shortInspectItems = 3

// InspectText renders full key metadata and a type-specific formatted preview.
func InspectText(ins *client.KeyInspection, st ui.Styles) string {
	if ins == nil {
		return st.Dim.Render("No key inspection data.") + "\n"
	}
	cleanKey := redact.SanitizeInline(ins.Key)
	if !ins.Exists {
		if cleanKey == "" {
			return st.Warn.Render("Key not found") + "\n"
		}
		return st.Warn.Render("Key not found:") + " " + st.Key.Render(cleanKey) + "\n"
	}

	var b strings.Builder
	writeInspectMetadata(&b, ins, cleanKey, st)
	writeInspectBody(&b, ins, st)

	WriteWarningsBlock(&b, ins.Warnings, st)
	return b.String()
}

// InspectShort renders a compact 3-8 line summary of a key inspection.
func InspectShort(ins *client.KeyInspection, st ui.Styles) string {
	if ins == nil {
		return st.Dim.Render("No key inspection data.") + "\n"
	}
	cleanKey := redact.SanitizeInline(ins.Key)
	if !ins.Exists {
		if cleanKey == "" {
			return st.Warn.Render("Key not found") + "\n"
		}
		return st.Warn.Render("Key not found:") + " " + st.Key.Render(cleanKey) + "\n"
	}

	var b strings.Builder
	typeLabel := formatInspectTypeLine(ins, st)
	fmt.Fprintf(&b, "%s %s  %s %s\n",
		st.Section.Render("key:"), st.Key.Render(cleanKey),
		st.Section.Render("type:"), typeLabel,
	)

	mem := "-"
	if ins.MemoryBytes > 0 {
		mem = FormatBytes(ins.MemoryBytes)
	}
	lenVal := strconv.FormatInt(ins.Length, 10)
	if ins.LengthUnknown {
		lenVal = "-"
	}
	fmt.Fprintf(&b, "%s %s  %s %s  %s %s  %s %s\n",
		st.Section.Render("ttl:"), FormatTTLMs(ins.PTTLMs),
		st.Section.Render("memory:"), mem,
		st.Section.Render("idle:"), formatInspectIdle(ins),
		st.Section.Render("length:"), lenVal,
	)

	if len(ins.JSONKeys) > 0 {
		keys := sanitizeSlice(ins.JSONKeys)
		fmt.Fprintf(&b, "%s %s\n", st.Section.Render("json_keys:"), Truncate(strings.Join(keys, ", "), 72))
	}

	writeInspectShortPreview(&b, ins, st)
	return b.String()
}

func writeInspectMetadata(b *strings.Builder, ins *client.KeyInspection, cleanKey string, st ui.Styles) {
	writeMetaRow(b, "Key", st.Key.Render(cleanKey), st)
	writeMetaRow(b, "Type", formatInspectTypeLine(ins, st), st)
	if enc := redact.SanitizeInline(ins.Encoding); enc != "" {
		writeMetaRow(b, "Encoding", st.Value.Render(enc), st)
	}
	writeMetaRow(b, "TTL", st.Value.Render(FormatTTLMs(ins.PTTLMs)), st)
	mem := "-"
	if ins.MemoryBytes > 0 {
		mem = FormatBytes(ins.MemoryBytes)
	}
	writeMetaRow(b, "Memory", st.Value.Render(mem), st)
	writeMetaRow(b, "Idle", st.Value.Render(formatInspectIdle(ins)), st)
	writeMetaRow(b, "Length", formatInspectLength(ins, st), st)
	if len(ins.JSONKeys) > 0 {
		keys := sanitizeSlice(ins.JSONKeys)
		writeMetaRow(b, "JSONKeys", st.Accent.Render(strings.Join(keys, ", ")), st)
	}
}

func writeMetaRow(b *strings.Builder, label, value string, st ui.Styles) {
	fmt.Fprintf(b, "%s %s\n", st.Section.Render(PadRight(label+":", 10)), value)
}

func formatInspectIdle(ins *client.KeyInspection) string {
	if ins.IdleUnknown {
		return "-"
	}
	return FormatDurationSec(ins.IdleSeconds)
}

func formatInspectLength(ins *client.KeyInspection, st ui.Styles) string {
	if ins.LengthUnknown {
		if ins.Truncated {
			return st.Value.Render("-") + " " + st.Dim.Render("[truncated]")
		}
		return st.Value.Render("-")
	}
	if !ins.Truncated {
		return st.Value.Render(strconv.FormatInt(ins.Length, 10))
	}
	if strings.EqualFold(ins.Type, "string") && ins.Length > 4096 {
		return st.Value.Render(fmt.Sprintf("%d bytes", ins.Length)) + " " + st.Dim.Render("(showing first 4.0 KB)")
	}
	if shown := inspectShownCount(ins); shown > 0 {
		return st.Value.Render(strconv.FormatInt(ins.Length, 10)) + " " +
			st.Dim.Render(fmt.Sprintf("(showing %d; pass --count to adjust)", shown))
	}
	return st.Value.Render(strconv.FormatInt(ins.Length, 10)) + " " + st.Dim.Render("[truncated]")
}

func inspectShownCount(ins *client.KeyInspection) int {
	switch {
	case len(ins.HashFields) > 0:
		return len(ins.HashFields)
	case len(ins.ListItems) > 0:
		return len(ins.ListItems)
	case len(ins.SetMembers) > 0:
		return len(ins.SetMembers)
	case len(ins.ZSetMembers) > 0:
		return len(ins.ZSetMembers)
	case len(ins.StreamEntries) > 0:
		return len(ins.StreamEntries)
	default:
		return 0
	}
}

func formatInspectTypeLine(ins *client.KeyInspection, st ui.Styles) string {
	typ := redact.SanitizeInline(ins.Type)
	if typ == "" {
		typ = "unknown"
	}
	parts := []string{st.Accent.Render(typ)}
	if ins.IsVector {
		parts = append(parts, st.Dim.Render(fmt.Sprintf("[vector dims=%d]", ins.VectorDims)))
	} else if ins.IsBinary {
		parts = append(parts, st.Dim.Render("[binary]"))
	}
	return strings.Join(parts, " ")
}

func writeInspectBody(b *strings.Builder, ins *client.KeyInspection, st ui.Styles) {
	if ins.StringPreview != "" {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("Preview") + "\n")
		b.WriteString(formatStringPreview(ins.StringPreview, ins.IsBinary || ins.IsVector, st))
		b.WriteByte('\n')
	}
	if len(ins.HashFields) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("Fields") + "\n")
		b.WriteString(renderHashFieldsTable(ins.HashFields, st))
	}
	if len(ins.ListItems) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("Items") + "\n")
		b.WriteString(renderListItemsTable(ins.ListItems, st))
	}
	if len(ins.SetMembers) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("Members") + "\n")
		for _, m := range ins.SetMembers {
			b.WriteString("  - " + st.Value.Render(redact.SanitizeInline(m)) + "\n")
		}
	}
	if len(ins.ZSetMembers) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("Members") + "\n")
		b.WriteString(renderZSetTable(ins.ZSetMembers, st))
	}
	if len(ins.StreamEntries) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("Entries") + "\n")
		writeStreamEntries(b, ins.StreamEntries, st)
	}
	if len(ins.StreamGroups) > 0 {
		b.WriteByte('\n')
		b.WriteString(st.Section.Render("Consumer Groups") + "\n")
		b.WriteString(renderStreamGroupsTable(ins.StreamGroups, st))
	}
}

func formatStringPreview(raw string, isBinary bool, st ui.Styles) string {
	clean := redact.SanitizeTerminal(raw)
	if isBinary {
		return st.Dim.Render(clean)
	}
	if pretty, ok := prettyPrintJSON(clean); ok {
		return ColorizeJSON(pretty, st)
	}
	return st.Value.Render(clean)
}

func prettyPrintJSON(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 {
		return "", false
	}
	first := trimmed[0]
	if first != '{' && first != '[' {
		return "", false
	}
	rawBytes := []byte(trimmed)
	if !json.Valid(rawBytes) {
		return "", false
	}
	var out bytes.Buffer
	if err := json.Indent(&out, rawBytes, "", "  "); err != nil {
		return "", false
	}
	return redact.SanitizeTerminal(out.String()), true
}

func renderHashFieldsTable(fields []client.HashField, st ui.Styles) string {
	cols := []tableCol{
		{header: "FIELD", maxWidth: 40},
		{header: "VALUE", maxWidth: 80},
	}
	rows := make([][]string, len(fields))
	for i, f := range fields {
		rows[i] = []string{f.Field, f.Value}
	}
	return renderTable(cols, rows, st, "  ", func(_, col int, _, padded string) string {
		if col == 0 {
			return st.Key.Render(padded)
		}
		return st.Value.Render(padded)
	})
}

func renderListItemsTable(items []string, st ui.Styles) string {
	cols := []tableCol{
		{header: "IDX", alignRight: true},
		{header: "VALUE", maxWidth: 80},
	}
	rows := make([][]string, len(items))
	for i, item := range items {
		rows[i] = []string{strconv.Itoa(i), item}
	}
	return renderTable(cols, rows, st, "  ", func(_, col int, _, padded string) string {
		if col == 0 {
			return st.Dim.Render(padded)
		}
		return st.Value.Render(padded)
	})
}

func renderZSetTable(members []client.ZSetMember, st ui.Styles) string {
	cols := []tableCol{
		{header: "MEMBER", maxWidth: 60},
		{header: "SCORE", alignRight: true},
	}
	rows := make([][]string, len(members))
	for i, m := range members {
		rows[i] = []string{m.Member, strconv.FormatFloat(m.Score, 'g', -1, 64)}
	}
	return renderTable(cols, rows, st, "  ", func(_, col int, _, padded string) string {
		if col == 0 {
			return st.Value.Render(padded)
		}
		return st.Accent.Render(padded)
	})
}

func writeStreamEntries(b *strings.Builder, entries []client.StreamEntry, st ui.Styles) {
	for _, entry := range entries {
		id := redact.SanitizeInline(entry.ID)
		pairs := formatSortedFieldPairs(entry.Fields)
		fmt.Fprintf(b, "  %s  %s\n", st.Key.Render(id), st.Value.Render(pairs))
	}
}

func formatSortedFieldPairs(fields map[string]string) string {
	if len(fields) == 0 {
		return "-"
	}
	keys := slices.Sorted(maps.Keys(fields))
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = redact.SanitizeInline(k) + "=" + redact.SanitizeInline(fields[k])
	}
	return strings.Join(parts, " ")
}

func writeInspectShortPreview(b *strings.Builder, ins *client.KeyInspection, st ui.Styles) {
	switch {
	case ins.StringPreview != "":
		preview := Truncate(redact.SanitizeInline(ins.StringPreview), 88)
		fmt.Fprintf(b, "%s %s\n", st.Section.Render("preview:"), st.Value.Render(preview))
	case len(ins.HashFields) > 0:
		limit := min(len(ins.HashFields), shortInspectItems)
		for i := range limit {
			f := ins.HashFields[i]
			fmt.Fprintf(b, "  %s = %s\n",
				st.Key.Render(Truncate(redact.SanitizeInline(f.Field), 32)),
				st.Value.Render(Truncate(redact.SanitizeInline(f.Value), 56)),
			)
		}
		writeMoreLine(b, len(ins.HashFields), limit, st)
	case len(ins.ListItems) > 0:
		limit := min(len(ins.ListItems), shortInspectItems)
		for i := range limit {
			fmt.Fprintf(b, "  [%d] %s\n", i, st.Value.Render(Truncate(redact.SanitizeInline(ins.ListItems[i]), 72)))
		}
		writeMoreLine(b, len(ins.ListItems), limit, st)
	case len(ins.SetMembers) > 0:
		limit := min(len(ins.SetMembers), shortInspectItems)
		for i := range limit {
			fmt.Fprintf(b, "  - %s\n", st.Value.Render(Truncate(redact.SanitizeInline(ins.SetMembers[i]), 72)))
		}
		writeMoreLine(b, len(ins.SetMembers), limit, st)
	case len(ins.ZSetMembers) > 0:
		limit := min(len(ins.ZSetMembers), shortInspectItems)
		for i := range limit {
			m := ins.ZSetMembers[i]
			fmt.Fprintf(b, "  %s (%s)\n",
				st.Value.Render(Truncate(redact.SanitizeInline(m.Member), 56)),
				st.Accent.Render(strconv.FormatFloat(m.Score, 'g', -1, 64)),
			)
		}
		writeMoreLine(b, len(ins.ZSetMembers), limit, st)
	case len(ins.StreamEntries) > 0:
		limit := min(len(ins.StreamEntries), shortInspectItems)
		for i := range limit {
			e := ins.StreamEntries[i]
			fmt.Fprintf(b, "  %s  %s\n",
				st.Key.Render(redact.SanitizeInline(e.ID)),
				st.Value.Render(Truncate(formatSortedFieldPairs(e.Fields), 64)),
			)
		}
		writeMoreLine(b, len(ins.StreamEntries), limit, st)
	}
}

func writeMoreLine(b *strings.Builder, total, shown int, st ui.Styles) {
	if total > shown {
		fmt.Fprintf(b, "  %s\n", st.Dim.Render(fmt.Sprintf("+%d more", total-shown)))
	}
}

func sanitizeSlice(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = redact.SanitizeInline(s)
	}
	return out
}
