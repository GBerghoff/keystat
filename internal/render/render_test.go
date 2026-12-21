package render

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/resp"
	"github.com/GBerghoff/keystat/internal/ui"
)

func allStyles() []struct {
	name string
	st   ui.Styles
} {
	return []struct {
		name string
		st   ui.Styles
	}{
		{name: "plain", st: ui.NewStyles(false)},
		{name: "dark", st: ui.NewStylesWithBg(true, true)},
		{name: "light", st: ui.NewStylesWithBg(true, false)},
	}
}

func assertNoUnsafeTerminalSequences(t *testing.T, rendered string) {
	t.Helper()
	stripped := ansi.Strip(rendered)
	for _, bad := range []string{"\x1b]0;", "\x1b[31m", "\u202e", "\u2066", "\x07", "\x7f", "\u0085"} {
		if strings.Contains(stripped, bad) {
			t.Fatalf("rendered output retained unsafe sequence %q in %q", bad, stripped)
		}
	}
}

func TestWriteJSONAndCompact(t *testing.T) {
	payload := map[string]any{
		"html": "a < b & c > d",
		"bidi": "safe\u202eevil\x7f\u0085",
		"num":  42,
	}

	var pretty bytes.Buffer
	if err := WriteJSON(&pretty, payload); err != nil {
		t.Fatalf("WriteJSON error: %v", err)
	}
	gotPretty := pretty.String()
	if !strings.Contains(gotPretty, "\n  \"html\": \"a < b & c > d\"") {
		t.Fatalf("expected indented unescaped HTML JSON, got:\n%s", gotPretty)
	}
	if strings.Contains(gotPretty, "\u202e") || !strings.Contains(gotPretty, `\u202e`) {
		t.Fatalf("expected escaped BiDi rune in JSON, got:\n%s", gotPretty)
	}
	if !strings.Contains(gotPretty, `\u007f`) || !strings.Contains(gotPretty, `\u0085`) {
		t.Fatalf("expected escaped DEL and C1 control in JSON, got:\n%s", gotPretty)
	}
	if !json.Valid(pretty.Bytes()) {
		t.Fatalf("WriteJSON output is not valid JSON:\n%s", gotPretty)
	}

	var compact bytes.Buffer
	if err := WriteJSONCompact(&compact, payload); err != nil {
		t.Fatalf("WriteJSONCompact error: %v", err)
	}
	gotCompact := compact.String()
	if strings.Count(gotCompact, "\n") != 1 {
		t.Fatalf("expected single-line compact JSON, got:\n%s", gotCompact)
	}
	if !strings.Contains(gotCompact, `"a < b & c > d"`) || !strings.Contains(gotCompact, `\u202e`) {
		t.Fatalf("unexpected compact JSON:\n%s", gotCompact)
	}
	if !json.Valid(compact.Bytes()) {
		t.Fatalf("WriteJSONCompact output is not valid JSON:\n%s", gotCompact)
	}

	if err := WriteJSON(nil, payload); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if err := WriteJSON(&bytes.Buffer{}, make(chan int)); err == nil {
		t.Fatal("expected error for unsupported value type")
	}
}

func TestColorizeJSON(t *testing.T) {
	raw := "{\n  \"key\": \"val\\\"ue\",\n  \"num\": -12.5e2,\n  \"ok\": true,\n  \"no\": false,\n  \"empty\": null\n}"

	plain := ColorizeJSON(raw, ui.NewStyles(false))
	if plain != raw {
		t.Fatalf("plain ColorizeJSON modified input:\ngot:  %q\nwant: %q", plain, raw)
	}
	if got := ColorizeJSON("", ui.NewStyles(true)); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}

	for _, tc := range allStyles()[1:] {
		colored := ColorizeJSON(raw, tc.st)
		if colored == raw {
			t.Fatalf("%s: expected ANSI codes in colored JSON", tc.name)
		}
		if stripped := ansi.Strip(colored); stripped != raw {
			t.Fatalf("%s: stripped colored JSON differs:\ngot:  %q\nwant: %q", tc.name, stripped, raw)
		}
	}

	// Malformed/unterminated string should not panic.
	unterm := `{"k": "unterminated\`
	colored := ColorizeJSON(unterm, ui.NewStyles(true))
	if ansi.Strip(colored) != unterm {
		t.Fatalf("unterminated JSON string altered: %q", ansi.Strip(colored))
	}
	unterm2 := `"abc`
	if ansi.Strip(ColorizeJSON(unterm2, ui.NewStyles(true))) != unterm2 {
		t.Fatalf("unterminated string altered")
	}
}

func TestTruncateAndPadDisplayWidth(t *testing.T) {
	if Truncate("hello", 0) != "" || Truncate("hello", -3) != "" {
		t.Fatal("Truncate with non-positive width should return empty string")
	}
	if Truncate("hi", 5) != "hi" {
		t.Fatal("Truncate should leave short strings unchanged")
	}
	if got := Truncate("abcdef", 4); got != "abc…" || lipgloss.Width(got) != 4 {
		t.Fatalf("Truncate ASCII got %q (w=%d)", got, lipgloss.Width(got))
	}

	// CJK wide runes: each rune occupies 2 display columns.
	cjk := "你好世界测试"
	for maxW := 1; maxW <= 14; maxW++ {
		got := Truncate(cjk, maxW)
		if w := lipgloss.Width(got); w > maxW {
			t.Fatalf("Truncate(%q, %d) = %q has width %d > %d", cjk, maxW, got, w, maxW)
		}
	}

	// TruncateMiddle on ASCII and CJK wide runes.
	if TruncateMiddle("hello", 0) != "" {
		t.Fatal("TruncateMiddle(0) should be empty")
	}
	if TruncateMiddle("hi", 5) != "hi" {
		t.Fatal("TruncateMiddle should leave short strings unchanged")
	}
	if got := TruncateMiddle("session:v2:abcdef123456", 12); lipgloss.Width(got) > 12 || !strings.Contains(got, "…") {
		t.Fatalf("TruncateMiddle ASCII got %q (w=%d)", got, lipgloss.Width(got))
	}
	mixed := "prefix:你好世界测试:suffix"
	for maxW := 1; maxW <= lipgloss.Width(mixed)+2; maxW++ {
		got := TruncateMiddle(mixed, maxW)
		if w := lipgloss.Width(got); w > maxW {
			t.Fatalf("TruncateMiddle(%q, %d) = %q has width %d > %d", mixed, maxW, got, w, maxW)
		}
	}
	for maxW := 1; maxW <= lipgloss.Width(cjk)+2; maxW++ {
		got := TruncateMiddle(cjk, maxW)
		if w := lipgloss.Width(got); w > maxW {
			t.Fatalf("TruncateMiddle(%q, %d) = %q has width %d > %d", cjk, maxW, got, w, maxW)
		}
	}

	// PadRight & PadLeft with CJK and ANSI codes.
	styled := ui.NewStyles(true).Key.Render("你好")
	pr := PadRight(styled, 6)
	if lipgloss.Width(pr) != 6 {
		t.Fatalf("PadRight width = %d, want 6", lipgloss.Width(pr))
	}
	pl := PadLeft(styled, 6)
	if lipgloss.Width(pl) != 6 {
		t.Fatalf("PadLeft width = %d, want 6", lipgloss.Width(pl))
	}
	if PadRight("abcdef", 3) != "abcdef" || PadLeft("abcdef", 3) != "abcdef" {
		t.Fatal("Pad functions should not shorten strings wider than target")
	}
}

func TestFormatHelpers(t *testing.T) {
	byteCases := []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1434, "1.4 KB"},
		{5 * 1024 * 1024, "5.0 MB"},
		{38 * (1 << 30) / 10, "3.8 GB"},
		{2 << 40, "2.0 TB"},
		{-1434, "-1.4 KB"},
		{math.MinInt64, "-8.0 EB"},
	}
	for _, tc := range byteCases {
		if got := FormatBytes(tc.in); got != tc.want {
			t.Errorf("FormatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	countCases := []struct {
		in   int64
		want string
	}{
		{0, "0"},
		{312, "312"},
		{48200, "48.2K"},
		{1_400_000, "1.4M"},
		{2_500_000_000, "2.5B"},
		{-1200, "-1.2K"},
	}
	for _, tc := range countCases {
		if got := FormatCount(tc.in); got != tc.want {
			t.Errorf("FormatCount(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	durCases := []struct {
		in   int64
		want string
	}{
		{-1, "-"},
		{0, "0s"},
		{18, "18s"},
		{840, "14m"},
		{5400, "1.5h"},
		{967680, "11.2d"},
	}
	for _, tc := range durCases {
		if got := FormatDurationSec(tc.in); got != tc.want {
			t.Errorf("FormatDurationSec(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	ttlCases := []struct {
		in   int64
		want string
	}{
		{-5, "-"},
		{-2, "missing"},
		{-1, "none"},
		{0, "0ms"},
		{450, "450ms"},
		{18_000, "18s"},
		{840_000, "14m"},
	}
	for _, tc := range ttlCases {
		if got := FormatTTLMs(tc.in); got != tc.want {
			t.Errorf("FormatTTLMs(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if got := FormatDurationMicros(-1); got != "-" {
		t.Errorf("FormatDurationMicros(-1) = %q", got)
	}
	if got := FormatDurationMicros(500); got != "500us" {
		t.Errorf("FormatDurationMicros(500) = %q", got)
	}
	if got := FormatDurationMicros(12_500); got != "12.5ms" {
		t.Errorf("FormatDurationMicros(12500) = %q", got)
	}
	if got := FormatDurationMicros(1_250_000); got != "1.25s" {
		t.Errorf("FormatDurationMicros(1250000) = %q", got)
	}
	if got := FormatEngineVersion("Valkey", "8.0.2"); got != "Valkey 8.0.2" {
		t.Errorf("FormatEngineVersion = %q", got)
	}
	if got := FormatClientLabel("10.0.0.1:5000", "api"); got != "api@10.0.0.1:5000" {
		t.Errorf("FormatClientLabel = %q", got)
	}
	if got := FormatClientLabel("10.0.0.1:5000", ""); got != "10.0.0.1:5000" {
		t.Errorf("FormatClientLabel addr-only = %q", got)
	}
	if got := FormatClientLabel("", ""); got != "-" {
		t.Errorf("FormatClientLabel empty = %q", got)
	}
}

func TestPrefixesTextAndShort(t *testing.T) {
	if !strings.Contains(PrefixesText(nil, ui.NewStyles(false)), "No prefix report data") {
		t.Fatal("nil PrefixesText should render empty state")
	}
	if !strings.Contains(PrefixesShort(nil, ui.NewStyles(false)), "No prefix report data") {
		t.Fatal("nil PrefixesShort should render empty state")
	}

	emptyRep := &model.PrefixReport{Source: "rdb", Target: "dump.rdb", RDBVersion: 11, Exact: true}
	if !strings.Contains(PrefixesText(emptyRep, ui.NewStyles(false)), "No keys matched") {
		t.Fatal("empty prefixes should render No keys matched")
	}
	if !strings.Contains(PrefixesShort(emptyRep, ui.NewStyles(false)), "prefixes: none") {
		t.Fatal("empty PrefixesShort should mention prefixes: none")
	}

	rep := &model.PrefixReport{
		Source:         "live",
		Target:         "valkey://prod:6379\x1b]0;pwn\x07\u202e",
		Engine:         "Valkey",
		Version:        "8.0.1",
		Exact:          false,
		UsedReplica:    true,
		TotalDBKeys:    1_200_000,
		SampledKeys:    50_000,
		EstTotalBytes:  4 << 30,
		NoTTLPct:       96.5,
		ConfidencePct:  1.8,
		DurationMillis: 1450,
		Databases: []model.DBStat{
			{DB: 0, TotalKeys: 1_000_000, ExpiresKeys: 40_000, NoTTLKeys: 960_000, EstBytes: 3 << 30},
			{DB: 1, TotalKeys: 200_000, ExpiresKeys: 2000, NoTTLKeys: 198_000, EstBytes: 1 << 30},
		},
		Prefixes: []model.PrefixStat{
			{Pattern: "sess:v2:<uuid>\x1b[31m", DominantType: "hash", EstKeys: 800_000, EstBytes: 2 << 30, MemorySharePct: 50.0, NoTTLPct: 98.2, IdleP50Seconds: 967680},
			{Pattern: "cache:med:<int>", DominantType: "string", EstKeys: 4_000, EstBytes: 4 << 20, MemorySharePct: 2.0, NoTTLPct: 97.5, IdleP50Seconds: 120},
			{Pattern: "cache:small:<int>", DominantType: "string", EstKeys: 500, EstBytes: 512 << 10, MemorySharePct: 0.1, NoTTLPct: 100.0, IdleP50Seconds: 0},
			{Pattern: "feed:item:<int>", DominantType: "zset", EstKeys: 100_000, EstBytes: 512 << 20, MemorySharePct: 12.5, NoTTLPct: 12.0, IdleP50Seconds: 840},
			{Pattern: "jobs:queue:<int>", DominantType: "list", EstKeys: 50_000, EstBytes: 256 << 20, MemorySharePct: 6.2, NoTTLPct: 0.0, IdleP50Seconds: 18},
			{Pattern: "metrics:node:<int>", DominantType: "stream", EstKeys: 10_000, EstBytes: 128 << 20, MemorySharePct: 3.1, NoTTLPct: 50.0, IdleP50Seconds: 5400},
			{Pattern: "extra:sixth:<int>", DominantType: "", EstKeys: 5_000, EstBytes: 64 << 20, MemorySharePct: 1.5, NoTTLPct: 10.0, IdleP50Seconds: 60},
		},
		Warnings: []string{"replica lag exceeded 5s\x1b[31m", ""},
	}

	for _, tc := range allStyles() {
		out := PrefixesText(rep, tc.st)
		assertNoUnsafeTerminalSequences(t, out)
		stripped := ansi.Strip(out)
		for _, want := range []string{
			"LIVE", "valkey://prod:6379", "Valkey 8.0.1", "[replica]",
			"50.0K / 1.2M sampled ±1.8% key-share", "4.0 GB", "96.5%",
			"PATTERN", "TYPE", "EST_KEYS", "EST_MEM", "SHARE", "NO_TTL", "IDLE_P50",
			"sess:v2:<uuid>", "11.2d", "Databases", "db0", "db1", "Warnings", "replica lag exceeded 5s",
		} {
			if !strings.Contains(stripped, want) {
				t.Errorf("%s PrefixesText missing %q in:\n%s", tc.name, want, stripped)
			}
		}

		// Verify 3-tier NO_TTL severity styling: Fail (>=32 MiB), Warn (1..32 MiB), Value (<1 MiB).
		if tc.st.Color {
			if !strings.Contains(out, tc.st.Fail.Render(" 98.2%")) && !strings.Contains(out, tc.st.Fail.Render("98.2%")) {
				t.Errorf("%s expected major memory hog no-TTL cell to use Fail style", tc.name)
			}
			if !strings.Contains(out, tc.st.Warn.Render(" 97.5%")) && !strings.Contains(out, tc.st.Warn.Render("97.5%")) {
				t.Errorf("%s expected 4 MiB no-TTL cell to use Warn style", tc.name)
			}
			if strings.Contains(out, tc.st.Warn.Render("100.0%")) || strings.Contains(out, tc.st.Fail.Render("100.0%")) {
				t.Errorf("%s expected tiny <1 MiB prefix with 100%% no-TTL not to use Warn or Fail style", tc.name)
			}
		}

		short := PrefixesShort(rep, tc.st)
		assertNoUnsafeTerminalSequences(t, short)
		sStripped := ansi.Strip(short)
		lines := strings.Split(strings.TrimRight(sStripped, "\n"), "\n")
		if len(lines) < 4 || len(lines) > 10 {
			t.Errorf("%s PrefixesShort line count = %d, want 4-10:\n%s", tc.name, len(lines), sStripped)
		}
		for _, want := range []string{"source:", "keys:", "±1.8% key-share", "memory:", "sess:v2:<uuid>", "+2 more"} {
			if !strings.Contains(sStripped, want) {
				t.Errorf("%s PrefixesShort missing %q in:\n%s", tc.name, want, sStripped)
			}
		}
	}
}

func TestNoTTLSeverityThresholds(t *testing.T) {
	cases := []struct {
		name  string
		pct   float64
		bytes int64
		share float64
		want  int
	}{
		{"below_pct", 94.9, 64 << 20, 80.0, 0},
		{"below_byte_floor", 100.0, (1 << 20) - 1, 90.0, 0},
		{"warn_floor", 95.0, 1 << 20, 1.0, 1},
		{"warn_mid_low_share", 99.0, 16 << 20, 24.9, 1},
		{"crit_16m_high_share", 95.0, 16 << 20, 25.0, 2},
		{"crit_32m_any_share", 95.0, 32 << 20, 2.0, 2},
	}
	for _, tc := range cases {
		if got := NoTTLSeverity(tc.pct, tc.bytes, tc.share); got != tc.want {
			t.Errorf("%s: NoTTLSeverity(%.1f, %d, %.1f) = %d, want %d", tc.name, tc.pct, tc.bytes, tc.share, got, tc.want)
		}
	}
}

func TestInspectTextAndShort(t *testing.T) {
	plain := ui.NewStyles(false)
	if !strings.Contains(InspectText(nil, plain), "No key inspection data") {
		t.Fatal("nil InspectText failed")
	}
	if !strings.Contains(InspectShort(nil, plain), "No key inspection data") {
		t.Fatal("nil InspectShort failed")
	}
	missing := &client.KeyInspection{Key: "missing:key\x1b[31m", Exists: false}
	if got := InspectText(missing, plain); !strings.Contains(got, "Key not found") || strings.Contains(got, "\x1b") {
		t.Fatalf("unexpected missing InspectText: %q", got)
	}
	if got := InspectShort(&client.KeyInspection{Exists: false}, plain); !strings.Contains(got, "Key not found") {
		t.Fatalf("unexpected empty-key missing InspectShort: %q", got)
	}

	// JSON string key with metadata & warnings.
	jsonKey := &client.KeyInspection{
		Key:           "user:profile:42\u202e",
		Exists:        true,
		Type:          "string",
		Encoding:      "embstr",
		PTTLMs:        45_000,
		MemoryBytes:   2048,
		IdleSeconds:   18,
		Length:        44,
		Truncated:     true,
		StringPreview: `{"active":true,"name":"alice","roles":["admin"]}`,
		JSONKeys:      []string{"active", "name", "roles"},
		Warnings:      []string{"MEMORY USAGE sampled"},
	}
	for _, tc := range allStyles() {
		out := InspectText(jsonKey, tc.st)
		assertNoUnsafeTerminalSequences(t, out)
		stripped := ansi.Strip(out)
		for _, want := range []string{"Key:", "user:profile:42", "Type:", "string", "Encoding:", "embstr", "TTL:", "45s", "Memory:", "2.0 KB", "Idle:", "18s", "Length:", "44", "[truncated]", "JSONKeys:", "active, name, roles", "Preview", "\"name\": \"alice\"", "Warnings"} {
			if !strings.Contains(stripped, want) {
				t.Errorf("%s InspectText JSON missing %q in:\n%s", tc.name, want, stripped)
			}
		}
		short := InspectShort(jsonKey, tc.st)
		assertNoUnsafeTerminalSequences(t, short)
		sLines := strings.Split(strings.TrimRight(ansi.Strip(short), "\n"), "\n")
		if len(sLines) < 3 || len(sLines) > 8 {
			t.Errorf("%s InspectShort JSON lines = %d, want 3-8:\n%s", tc.name, len(sLines), ansi.Strip(short))
		}
	}

	// Vector & binary string keys.
	vecKey := &client.KeyInspection{
		Key: "vec:doc:1", Exists: true, Type: "string", PTTLMs: -1,
		IsBinary: true, IsVector: true, VectorDims: 1536, Length: 6144,
		StringPreview: "<float32 vector 1536 dims, 6144 bytes>",
	}
	if got := ansi.Strip(InspectText(vecKey, ui.NewStyles(true))); !strings.Contains(got, "[vector dims=1536]") || !strings.Contains(got, "none") {
		t.Fatalf("unexpected vector InspectText:\n%s", got)
	}
	binKey := &client.KeyInspection{
		Key: "blob:1", Exists: true, Type: "string", PTTLMs: -2,
		IsBinary: true, Length: 128, StringPreview: "<binary 128 bytes>",
	}
	if got := InspectText(binKey, plain); !strings.Contains(got, "[binary]") || !strings.Contains(got, "missing") {
		t.Fatalf("unexpected binary InspectText:\n%s", got)
	}

	// Hash, List, Set, ZSet, Stream inspections.
	cases := []*client.KeyInspection{
		{
			Key: "h:1", Exists: true, Type: "hash", PTTLMs: -1, Length: 4,
			HashFields: []client.HashField{
				{Field: "f1", Value: "v1"}, {Field: "f2", Value: "v2"},
				{Field: "f3", Value: "v3"}, {Field: "f4", Value: "v4"},
			},
		},
		{
			Key: "l:1", Exists: true, Type: "list", PTTLMs: -1, Length: 4,
			ListItems: []string{"a", "b", "c", "d"},
		},
		{
			Key: "s:1", Exists: true, Type: "set", PTTLMs: -1, Length: 4,
			SetMembers: []string{"m1", "m2", "m3", "m4"},
		},
		{
			Key: "z:1", Exists: true, Type: "zset", PTTLMs: -1, Length: 4,
			ZSetMembers: []client.ZSetMember{
				{Member: "u1", Score: 1.5}, {Member: "u2", Score: 2.5},
				{Member: "u3", Score: 3.5}, {Member: "u4", Score: 4.5},
			},
		},
		{
			Key: "st:1", Exists: true, Type: "stream", PTTLMs: -1, Length: 4,
			StreamEntries: []client.StreamEntry{
				{ID: "1700-0", Fields: map[string]string{"b": "2", "a": "1"}},
				{ID: "1700-1", Fields: map[string]string{"k": "v"}},
				{ID: "1700-2", Fields: map[string]string{}},
				{ID: "1700-3", Fields: map[string]string{"x": "y"}},
			},
			StreamGroups: []client.StreamGroupInfo{
				{Name: "workers", Consumers: 3, Pending: 12, Lag: 5, LastDeliveredID: "1700-1"},
			},
		},
	}
	for _, ins := range cases {
		full := InspectText(ins, ui.NewStyles(true))
		short := InspectShort(ins, ui.NewStyles(true))
		assertNoUnsafeTerminalSequences(t, full)
		assertNoUnsafeTerminalSequences(t, short)
		if !strings.Contains(ansi.Strip(short), "+1 more") {
			t.Errorf("InspectShort(%s) expected +1 more:\n%s", ins.Type, ansi.Strip(short))
		}
	}
}

func TestNodesTextAndShort(t *testing.T) {
	plain := ui.NewStyles(false)
	if !strings.Contains(NodesText(nil, plain), "No topology data") {
		t.Fatal("nil NodesText failed")
	}
	if !strings.Contains(NodesShort(nil, plain), "No topology data") {
		t.Fatal("nil NodesShort failed")
	}
	empty := &client.Topology{Mode: "standalone"}
	if !strings.Contains(NodesText(empty, plain), "No nodes discovered") {
		t.Fatal("empty NodesText failed")
	}
	if !strings.Contains(NodesShort(empty, plain), "No nodes discovered") {
		t.Fatal("empty NodesShort failed")
	}

	topo := &client.Topology{
		Mode:            "cluster",
		ClusterState:    "ok",
		SlotsAssigned:   16380,
		UnassignedSlots: 4,
		MigratingSlots:  2,
		ImportingSlots:  1,
		Nodes: []client.NodeSnapshot{
			{
				Addr: "10.0.0.1:6379\x1b[31m", Role: "primary", ShardIndex: 0,
				Slots:     []client.SlotRange{{Start: 0, End: 5460}, {Start: 5461, End: 5461}, {Start: 5462, End: 5463}},
				LinkState: "connected", PingRTTMillis: 0.8, TotalKeys: 250_000,
				Info: client.ServerInfo{UsedMemory: 2 << 30, MaxMemory: 4 << 30, MemFragmentationRatio: 1.65, InstantaneousOpsPerSec: 12500, KeyspaceHits: 900, KeyspaceMisses: 100, HitRatePct: 90.0},
			},
			{
				Addr: "10.0.0.2:6379", Role: "replica", ShardIndex: 0, SlotCount: 5461,
				LinkState: "connected", PingRTTMillis: 1.2,
				Info: client.ServerInfo{UsedMemory: 1 << 30, MemFragmentationRatio: 1.05, Keyspace: map[int]client.DBKeyspace{0: {Keys: 250_000}}},
			},
			{Addr: "10.0.0.3:6379", Role: "primary", ShardIndex: 1, LinkState: "disconnected", Err: "dial timeout\u202e"},
			{Addr: "10.0.0.4:6379", Info: client.ServerInfo{Role: "replica"}, LinkState: "handshake"},
			{Addr: "10.0.0.5:6379", Role: "primary", ShardIndex: 2},
			{Addr: "10.0.0.6:6379", Role: "replica", ShardIndex: 2},
			{Addr: "10.0.0.7:6379", Role: "replica", ShardIndex: 3},
		},
	}

	for _, tc := range allStyles() {
		out := NodesText(topo, tc.st)
		assertNoUnsafeTerminalSequences(t, out)
		stripped := ansi.Strip(out)
		for _, want := range []string{
			"TOPOLOGY", "cluster", "16380 assigned", "unassigned:", "migrating:2 importing:1",
			"ADDR", "ROLE", "SHARD/SLOTS", "KEYS", "MEM/MAX", "FRAG", "OPS/S", "HIT%", "RTT", "STATE",
			"10.0.0.1:6379", "s0 0-5460,5461 +1", "2.0 GB/4.0 GB", "1.65x", "90.0%", "0.8ms",
			"Node Errors", "dial timeout",
		} {
			if !strings.Contains(stripped, want) {
				t.Errorf("%s NodesText missing %q in:\n%s", tc.name, want, stripped)
			}
		}

		short := NodesShort(topo, tc.st)
		assertNoUnsafeTerminalSequences(t, short)
		sStripped := ansi.Strip(short)
		if !strings.Contains(sStripped, "+1 more") || !strings.Contains(sStripped, "4 unassigned") {
			t.Errorf("%s NodesShort missing expected details:\n%s", tc.name, sStripped)
		}
	}

	// Shard 0 cluster replica with no slots must render "s0" (not "-").
	clusterRep0 := &client.Topology{
		Mode:          "cluster",
		ClusterState:  "ok",
		SlotsAssigned: 16384,
		Nodes: []client.NodeSnapshot{
			{Addr: "10.0.0.10:6379", Role: "primary", ShardIndex: 0, Slots: []client.SlotRange{{Start: 0, End: 16383}}, SlotCount: 16384},
			{Addr: "10.0.0.11:6379", Role: "replica", ShardIndex: 0},
		},
	}
	outCluster := ansi.Strip(NodesText(clusterRep0, plain))
	for _, line := range strings.Split(outCluster, "\n") {
		if strings.Contains(line, "10.0.0.11:6379") {
			if !strings.Contains(line, " s0 ") {
				t.Fatalf("expected shard 0 cluster replica to render s0, got line: %q", line)
			}
		}
	}

	// Standalone node with ShardIndex 0 and no slots still renders "-".
	standaloneTopo := &client.Topology{
		Mode: "standalone",
		Nodes: []client.NodeSnapshot{
			{Addr: "127.0.0.1:6379", Role: "primary", ShardIndex: 0},
		},
	}
	outStandalone := ansi.Strip(NodesText(standaloneTopo, plain))
	if strings.Contains(outStandalone, " s0 ") {
		t.Fatalf("standalone node should not render s0:\n%s", outStandalone)
	}
}

func TestStreamsTextAndShort(t *testing.T) {
	plain := ui.NewStyles(false)
	if !strings.Contains(StreamsText(nil, plain), "No streams found") {
		t.Fatal("empty StreamsText failed")
	}
	if !strings.Contains(StreamsShort(nil, plain), "No streams found") {
		t.Fatal("empty StreamsShort failed")
	}

	streams := []client.StreamInfo{
		{
			Node: "127.0.0.1:6379", Key: "orders:events\x1b[31m", Length: 45_000,
			LastGeneratedID: "1700000-0", TotalPending: 120, MaxLag: 42,
			Groups: []client.StreamGroupInfo{
				{
					Name: "billing\u202e", Consumers: 4, Pending: 120, Lag: 42, LastDeliveredID: "1699999-0",
					PendingConsumers: []client.StreamConsumerInfo{
						{Name: "worker-dead-03\x1b[31m", Pending: 37, IdleMs: 120_000},
						{Name: "worker-02", Pending: 12, IdleMs: 500},
						{Name: "worker-01", Pending: 4},
						{Name: "worker-04", Pending: 1},
					},
				},
				{Name: "audit", Consumers: 2, Pending: 0, Lag: 0, LastDeliveredID: ""},
			},
		},
		{Key: "logs:app", Length: 1000, GroupsCount: 0},
		{Key: "logs:db", Length: 2000},
		{Key: "logs:net", Length: 3000},
		{Key: "logs:auth", Length: 4000},
		{Key: "logs:extra", Length: 5000},
	}

	for _, tc := range allStyles() {
		out := StreamsText(streams, tc.st)
		assertNoUnsafeTerminalSequences(t, out)
		stripped := ansi.Strip(out)
		for _, want := range []string{
			"STREAM", "LENGTH", "GROUPS", "PENDING", "MAX_LAG", "LAST_ID",
			"orders:events", "Groups: orders:events",
			"GROUP", "CONSUMERS", "LAG", "billing", "audit",
			"billing pending consumers:",
			"worker-dead-03 (37 pending, idle 2m)",
			"worker-02 (12 pending, idle 500ms)",
			"worker-01 (4 pending)",
		} {
			if !strings.Contains(stripped, want) {
				t.Errorf("%s StreamsText missing %q in:\n%s", tc.name, want, stripped)
			}
		}

		short := StreamsShort(streams, tc.st)
		assertNoUnsafeTerminalSequences(t, short)
		sStripped := ansi.Strip(short)
		for _, want := range []string{
			"streams: 6",
			"billing pending consumers:",
			"worker-dead-03 (37 pending, idle 2m)",
			"+1 more",
		} {
			if !strings.Contains(sStripped, want) {
				t.Errorf("%s StreamsShort missing %q in:\n%s", tc.name, want, sStripped)
			}
		}
	}
}

func TestSlowlogClientsRESPAndProfiles(t *testing.T) {
	plain := ui.NewStyles(false)
	if !strings.Contains(SlowlogText(nil, nil, plain), "No slowlog entries or latency events") {
		t.Fatal("empty SlowlogText failed")
	}
	if !strings.Contains(SlowlogShort(nil, nil, plain), "No slowlog entries or latency events") {
		t.Fatal("empty SlowlogShort failed")
	}
	if !strings.Contains(ClientsText(nil, plain), "No active clients") {
		t.Fatal("empty ClientsText failed")
	}
	if !strings.Contains(ClientsShort(nil, plain), "No active clients") {
		t.Fatal("empty ClientsShort failed")
	}
	if !strings.Contains(ProfilesText(nil, plain), "No saved profiles") {
		t.Fatal("nil ProfilesText failed")
	}

	now := time.Date(2026, 5, 1, 12, 30, 0, 0, time.UTC)
	entries := []client.SlowlogEntry{
		{Node: "10.0.0.1:6379", ID: 101, Timestamp: now, DurationUs: 150_000, Args: []string{"AUTH", "supersecretpass"}, ClientName: "api\x1b[31m", ClientAddr: "10.0.0.9:51234"},
		{Node: "10.0.0.1:6379", ID: 102, Timestamp: now, DurationUs: 25_000, Args: []string{"KEYS", "*"}, ClientAddr: "10.0.0.9:51235"},
		{ID: 103, DurationUs: 800, Args: []string{"GET", "k1"}, ClientName: "worker"},
		{ID: 104, DurationUs: 900, Args: nil},
		{ID: 105, DurationUs: 1200, Args: []string{"PING"}},
		{ID: 106, DurationUs: 1500, Args: []string{"INFO"}},
	}
	latency := []client.LatencyEvent{
		{Node: "10.0.0.1:6379", Event: "command\u202e", Timestamp: now, LatestMs: 65, MaxMs: 250},
		{Event: "fork", LatestMs: 12, MaxMs: 40},
		{Event: "aof-fsync", LatestMs: 55, MaxMs: 90},
		{Event: "expire-cycle", LatestMs: 20, MaxMs: 30},
	}

	// Latency-only branch in SlowlogText.
	if got := SlowlogText(nil, latency[:1], plain); !strings.Contains(got, "No slowlog entries") || !strings.Contains(got, "Latency Events (1)") {
		t.Fatalf("unexpected latency-only SlowlogText:\n%s", got)
	}

	for _, tc := range allStyles() {
		out := SlowlogText(entries, latency, tc.st)
		assertNoUnsafeTerminalSequences(t, out)
		stripped := ansi.Strip(out)
		if strings.Contains(stripped, "supersecretpass") {
			t.Fatalf("%s SlowlogText leaked AUTH password", tc.name)
		}
		for _, want := range []string{"Slowlog (6)", "150.0ms", "AUTH [REDACTED]", "Latency Events (4)", "command", "250ms"} {
			if !strings.Contains(stripped, want) {
				t.Errorf("%s SlowlogText missing %q in:\n%s", tc.name, want, stripped)
			}
		}

		short := SlowlogShort(entries, latency, tc.st)
		assertNoUnsafeTerminalSequences(t, short)
		sStripped := ansi.Strip(short)
		if !strings.Contains(sStripped, "slowlog: 6") || !strings.Contains(sStripped, "+1 more") {
			t.Errorf("%s SlowlogShort unexpected:\n%s", tc.name, sStripped)
		}
	}

	conns := []client.ClientConn{
		{ID: "1", Addr: "10.0.0.5:40001\x1b[31m", Name: "web-1\u202e", User: "app", DB: 0, AgeSec: 3600, IdleSec: 12, Flags: "N", Cmd: "get", QBufBytes: 12 << 20, OMemBytes: 16 << 20},
		{ID: "2", Addr: "10.0.0.6:40002", DB: 1, AgeSec: 60, IdleSec: 5, Cmd: "set"},
		{ID: "3", Addr: "10.0.0.7:40003"},
		{ID: "4", Addr: "10.0.0.8:40004"},
		{ID: "5", Addr: "10.0.0.9:40005"},
		{ID: "6", Addr: "10.0.0.10:40006"},
	}
	for _, tc := range allStyles() {
		out := ClientsText(conns, tc.st)
		assertNoUnsafeTerminalSequences(t, out)
		stripped := ansi.Strip(out)
		for _, want := range []string{"Clients (6)", "10.0.0.5:40001", "web-1", "12.0 MB", "16.0 MB"} {
			if !strings.Contains(stripped, want) {
				t.Errorf("%s ClientsText missing %q in:\n%s", tc.name, want, stripped)
			}
		}
		short := ClientsShort(conns, tc.st)
		assertNoUnsafeTerminalSequences(t, short)
		if !strings.Contains(ansi.Strip(short), "+1 more") {
			t.Errorf("%s ClientsShort missing +1 more", tc.name)
		}
	}

	// RESPText across all RESP2/RESP3 kinds.
	respCases := []struct {
		name string
		val  resp.Value
		want string
	}{
		{"null", resp.Value{Kind: resp.KindNull}, "(nil)"},
		{"simple", resp.Value{Kind: resp.KindSimpleString, Str: "OK\x1b[31m"}, "OK"},
		{"error", resp.Value{Kind: resp.KindError, Str: "ERR bad\u202e"}, "(error) ERR bad"},
		{"int", resp.Value{Kind: resp.KindInt, Int: 42}, "(integer) 42"},
		{"double", resp.Value{Kind: resp.KindDouble, Float: 3.14}, "(double) 3.14"},
		{"bool", resp.Value{Kind: resp.KindBool, Bool: true}, "(boolean) true"},
		{"bignum", resp.Value{Kind: resp.KindBigNumber, Str: "99999999999999999999"}, "(big number) 99999999999999999999"},
		{"bulk_utf8", resp.Value{Kind: resp.KindBulkString, Bytes: []byte("hello\x1b[31m")}, `"hello"`},
		{"bulk_bin", resp.Value{Kind: resp.KindBulkString, Bytes: []byte{0xff, 0xfe, 0x00}}, "<binary 3 bytes>"},
		{"verbatim", resp.Value{Kind: resp.KindVerbatimString, Str: "markdown text"}, `"markdown text"`},
		{"empty_arr", resp.Value{Kind: resp.KindArray}, "(empty array)"},
		{"empty_set", resp.Value{Kind: resp.KindSet}, "(empty set)"},
		{"empty_map", resp.Value{Kind: resp.KindMap}, "(empty map)"},
		{
			"nested_arr",
			resp.Value{Kind: resp.KindArray, Elems: []resp.Value{
				{Kind: resp.KindBulkString, Str: "a"},
				{Kind: resp.KindSet, Elems: []resp.Value{{Kind: resp.KindInt, Int: 7}, {Kind: resp.KindInt, Int: 8}}},
			}},
			"2) 1) (integer) 7",
		},
		{
			"map",
			resp.Value{Kind: resp.KindMap, KV: []resp.KeyValue{
				{Key: resp.Value{Kind: resp.KindBulkString, Str: "k1"}, Val: resp.Value{Kind: resp.KindInt, Int: 1}},
				{Key: resp.Value{Kind: resp.KindBulkString, Str: "k2"}, Val: resp.Value{Kind: resp.KindBool, Bool: false}},
			}},
			`1# "k1" => (integer) 1`,
		},
		{"unknown", resp.Value{Kind: resp.Kind(99)}, "(unknown unknown(99))"},
	}
	for _, rc := range respCases {
		for _, tc := range allStyles() {
			got := RESPText(rc.val, tc.st)
			assertNoUnsafeTerminalSequences(t, got)
			if !strings.Contains(ansi.Strip(got), rc.want) {
				t.Errorf("%s/%s RESPText = %q, want substring %q", rc.name, tc.name, ansi.Strip(got), rc.want)
			}
		}
	}

	// Depth guard for deeply nested RESP value.
	deep := resp.Value{Kind: resp.KindInt, Int: 1}
	for range resp.MaxDepth + 3 {
		deep = resp.Value{Kind: resp.KindArray, Elems: []resp.Value{deep}}
	}
	if got := RESPText(deep, plain); !strings.Contains(got, "(max depth reached)") {
		t.Fatalf("expected max depth guard in RESPText, got:\n%s", got)
	}

	// ProfilesText with active profile and secret redaction.
	cfg := &config.File{
		ActiveProfile: "prod",
		Profiles: map[string]config.Profile{
			"prod": {
				URL:         "valkeys://admin:topsecret@prod.example.com:6379/2?token=tok123\x1b[31m",
				Password:    "inline-secret",
				PasswordEnv: "PROD_REDIS_PASS",
				DB:          2,
				TLS:         true,
				Cluster:     true,
				AWSIAM:      true,
			},
			"staging": {
				URL:            "redis://10.0.0.10:6379",
				SentinelMaster: "mymaster\u202e",
				Insecure:       true,
			},
			"local": {
				URL: "redis://127.0.0.1:6379",
			},
		},
	}
	for _, tc := range allStyles() {
		out := ProfilesText(cfg, tc.st)
		assertNoUnsafeTerminalSequences(t, out)
		stripped := ansi.Strip(out)
		for _, secret := range []string{"topsecret", "tok123", "inline-secret"} {
			if strings.Contains(stripped, secret) {
				t.Fatalf("%s ProfilesText leaked secret %q in:\n%s", tc.name, secret, stripped)
			}
		}
		for _, want := range []string{"*", "prod", "[REDACTED]", "cluster", "sentinel:mymaster", "standalone", "tls,aws-iam,pass-env:PROD_REDIS_PASS", "insecure"} {
			if !strings.Contains(stripped, want) {
				t.Errorf("%s ProfilesText missing %q in:\n%s", tc.name, want, stripped)
			}
		}
	}
}

func TestRESPTextMultilineBulkAndNestedIndent(t *testing.T) {
	infoReply := resp.Value{
		Kind:  resp.KindBulkString,
		Bytes: []byte("# Memory\r\nused_memory:1048576\r\nused_memory_human:1.00M\x1b[31m\r\n"),
	}
	for _, tc := range allStyles() {
		got := RESPText(infoReply, tc.st)
		assertNoUnsafeTerminalSequences(t, got)
		stripped := ansi.Strip(got)
		if strings.Contains(stripped, `"# Memory`) {
			t.Fatalf("%s multiline bulk string should not be wrapped in quotes:\n%s", tc.name, stripped)
		}
		lines := strings.Split(strings.TrimSuffix(stripped, "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("%s expected 3 lines for INFO bulk reply, got %d:\n%q", tc.name, len(lines), stripped)
		}
		if lines[0] != "# Memory" || lines[1] != "used_memory:1048576" || lines[2] != "used_memory_human:1.00M" {
			t.Fatalf("%s unexpected multiline bulk lines: %#v", tc.name, lines)
		}
	}

	nested := resp.Value{
		Kind: resp.KindArray,
		Elems: []resp.Value{
			{Kind: resp.KindBulkString, Str: "line1\r\nline2\n"},
			{Kind: resp.KindBulkString, Str: "single"},
		},
	}
	gotNested := ansi.Strip(RESPText(nested, ui.NewStyles(false)))
	wantNested := "1) line1\n   line2\n2) \"single\"\n"
	if gotNested != wantNested {
		t.Fatalf("nested multiline bulk:\ngot:  %q\nwant: %q", gotNested, wantNested)
	}
}

func TestUnknownLagIdleLengthTruncatedClientsShortAndProfileURLDB(t *testing.T) {
	t.Run("streams unknown lag", func(t *testing.T) {
		streams := []client.StreamInfo{
			{
				Node: "127.0.0.1:6379", Key: "events:unknown-lag", Length: 100,
				GroupsCount: 1, TotalPending: 2, MaxLag: 0, MaxLagUnknown: true,
				Groups: []client.StreamGroupInfo{
					{Name: "workers", Consumers: 2, Pending: 2, Lag: 0, LagUnknown: true, LastDeliveredID: "1-0"},
				},
			},
		}
		for _, tc := range allStyles() {
			stText := ansi.Strip(StreamsText(streams, tc.st))
			for _, line := range strings.Split(stText, "\n") {
				if strings.HasPrefix(line, "events:unknown-lag") && !strings.Contains(line, " - ") {
					t.Errorf("%s StreamsText should render '-' for MaxLagUnknown, got: %q", tc.name, line)
				}
				if strings.Contains(line, "workers") && !strings.Contains(line, " - ") {
					t.Errorf("%s StreamsText group should render '-' for LagUnknown, got: %q", tc.name, line)
				}
			}
			stShort := ansi.Strip(StreamsShort(streams, tc.st))
			if !strings.Contains(stShort, "max_lag: -") || !strings.Contains(stShort, "lag=-") {
				t.Errorf("%s StreamsShort should render max_lag: - and lag=-, got:\n%s", tc.name, stShort)
			}
		}
	})

	t.Run("inspect unknown fields and truncation hints", func(t *testing.T) {
		unknownKey := &client.KeyInspection{
			Key: "k:unknown", Exists: true, Type: "string", PTTLMs: -1,
			IdleUnknown: true, LengthUnknown: true,
		}
		txtUnk := ansi.Strip(InspectText(unknownKey, ui.NewStyles(false)))
		if !strings.Contains(txtUnk, "Idle:      -") || !strings.Contains(txtUnk, "Length:    -") {
			t.Fatalf("expected Idle: - and Length: - for unknown flags, got:\n%s", txtUnk)
		}
		shortUnk := ansi.Strip(InspectShort(unknownKey, ui.NewStyles(false)))
		if !strings.Contains(shortUnk, "idle: -") || !strings.Contains(shortUnk, "length: -") {
			t.Fatalf("expected idle: - and length: - in InspectShort, got:\n%s", shortUnk)
		}

		bigStr := &client.KeyInspection{
			Key: "k:bigstr", Exists: true, Type: "string", PTTLMs: -1,
			Length: 8192, Truncated: true, StringPreview: "abc...",
		}
		if got := ansi.Strip(InspectText(bigStr, ui.NewStyles(false))); !strings.Contains(got, "8192 bytes (showing first 4.0 KB)") {
			t.Fatalf("expected string truncation hint, got:\n%s", got)
		}

		bigHash := &client.KeyInspection{
			Key: "k:bighash", Exists: true, Type: "hash", PTTLMs: -1,
			Length: 250, Truncated: true,
			HashFields: []client.HashField{{Field: "a", Value: "1"}, {Field: "b", Value: "2"}},
		}
		if got := ansi.Strip(InspectText(bigHash, ui.NewStyles(false))); !strings.Contains(got, "250 (showing 2; pass --count to adjust)") {
			t.Fatalf("expected collection truncation hint, got:\n%s", got)
		}
	})

	t.Run("clients short keeps closing paren on long names", func(t *testing.T) {
		longConns := []client.ClientConn{
			{ID: "1", Addr: "192.168.100.200:54321", Name: "very-long-microservice-client-name-01", User: "app", DB: 0, Cmd: "get"},
		}
		cShort := ansi.Strip(ClientsShort(longConns, ui.NewStyles(false)))
		if !strings.Contains(cShort, "192.168.100.200:54321 (") || !strings.Contains(cShort, "…)") {
			t.Fatalf("ClientsShort should truncate name inside parentheses keeping ')', got:\n%s", cShort)
		}
	})

	t.Run("profiles derives effective DB from URL path", func(t *testing.T) {
		cfg := &config.File{
			Profiles: map[string]config.Profile{
				"url-db": {URL: "redis://localhost:6379/2", DB: 0},
			},
		}
		profOut := ansi.Strip(ProfilesText(cfg, ui.NewStyles(false)))
		if !strings.Contains(profOut, "redis://localhost:6379/2") || !strings.Contains(profOut, "  2  ") {
			t.Fatalf("ProfilesText should display effective DB 2 from URL path, got:\n%s", profOut)
		}
	})
}

func TestFormatRedactedCommandNeverSlicesRedactedToken(t *testing.T) {
	// Long prefix before AUTH password so maxWidth=64 falls mid-[REDACTED].
	args := []string{"CONFIG", "SET", "very-long-parameter-name-for-testing-requirepass-boundary", "supersecretpass"}
	got := FormatRedactedCommand(args, 64)
	if strings.Contains(got, "supersecretpass") {
		t.Fatalf("secret leaked: %q", got)
	}
	if strings.Contains(got, "[RED") && !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("FormatRedactedCommand sliced [REDACTED] mid-token: %q", got)
	}
	if lipgloss.Width(got) > 64 {
		t.Fatalf("FormatRedactedCommand exceeded maxWidth 64 (%d): %q", lipgloss.Width(got), got)
	}

	// Exact boundary where [REDACTED] would be sliced at char 4.
	args2 := []string{"AUTH", "aaaaaaaaaaaaaaaaaaaaaaaaa", "secretpassword"}
	got2 := FormatRedactedCommand(args2, 34)
	if strings.Contains(got2, "[RED") && !strings.Contains(got2, "[REDACTED]") {
		t.Fatalf("FormatRedactedCommand sliced [REDACTED] mid-token: %q", got2)
	}
}

func TestPrefixesFilteredPatternSummary(t *testing.T) {
	rep := &model.PrefixReport{
		Source:        "live",
		Target:        "valkey://localhost:6379",
		Pattern:       "sess:*",
		Exact:         false,
		TotalDBKeys:   285,
		SampledKeys:   12,
		EstTotalBytes: 7680,
		NoTTLPct:      0,
		Prefixes: []model.PrefixStat{
			{Pattern: "sess:<uuid>", DominantType: "string", EstKeys: 12, EstBytes: 7680, MemorySharePct: 100},
		},
	}
	plain := ui.NewStyles(false)
	txt := PrefixesText(rep, plain)
	if !strings.Contains(txt, "matched: 12 / 285") || !strings.Contains(txt, "filter: sess:*") {
		t.Fatalf("filtered PrefixesText should show matched count and filter:\n%s", txt)
	}
	short := PrefixesShort(rep, plain)
	if !strings.Contains(short, "filter=sess:*") || !strings.Contains(short, "matched=12/285") {
		t.Fatalf("filtered PrefixesShort should show filter and matched/total:\n%s", short)
	}
}

func TestNodesFragWarningRespects64MiBThreshold(t *testing.T) {
	st := ui.NewStylesWithBg(true, true)
	topo := &client.Topology{
		Mode: "standalone",
		Nodes: []client.NodeSnapshot{
			{
				Addr: "127.0.0.1:6379", Role: "primary", LinkState: "connected",
				Info: client.ServerInfo{UsedMemory: 2 << 20, MemFragmentationRatio: 4.39},
			},
		},
	}
	out := NodesText(topo, st)
	if !strings.Contains(ansi.Strip(out), "4.39x") {
		t.Fatalf("NodesText should include x suffix on FRAG:\n%s", ansi.Strip(out))
	}
	if strings.Contains(out, st.Warn.Render("4.39x")) {
		t.Fatalf("NodesText should NOT paint FRAG yellow when UsedMemory < 64 MiB")
	}
}
