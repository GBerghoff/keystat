package tui

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/render"
	"github.com/GBerghoff/keystat/internal/resp"
	"github.com/GBerghoff/keystat/internal/ui"
)

type mockRESPServer struct {
	addr string
	ln   net.Listener

	mu          sync.Mutex
	seenCmds    [][]string
	stringStore map[string]string
}

func startMockRESPServer(t *testing.T) *mockRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock RESP: %v", err)
	}
	srv := &mockRESPServer{
		addr: ln.Addr().String(),
		ln:   ln,
		stringStore: map[string]string{
			"sess:v2:11111111-1111-1111-1111-111111111111": `{"user":"alice","role":"admin"}`,
			"cache:item:42": "cached-value",
		},
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
	})
	return srv
}

func (s *mockRESPServer) recordedCommands() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]string, len(s.seenCmds))
	copy(out, s.seenCmds)
	return out
}

func (s *mockRESPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)

	for {
		val, err := resp.ReadValue(r)
		if err != nil {
			return
		}
		args, ok := val.AsStringSlice()
		if !ok || len(args) == 0 {
			writeSimpleErr(w, "ERR invalid command")
			continue
		}
		s.mu.Lock()
		s.seenCmds = append(s.seenCmds, args)
		s.mu.Unlock()

		s.dispatch(w, args)
		if err := w.Flush(); err != nil {
			return
		}
	}
}

func (s *mockRESPServer) dispatch(w *bufio.Writer, args []string) {
	cmd := strings.ToUpper(args[0])
	switch cmd {
	case "AUTH":
		writeSimpleString(w, "OK")
	case "SELECT":
		writeSimpleString(w, "OK")
	case "PING":
		writeSimpleString(w, "PONG")
	case "READONLY":
		writeSimpleString(w, "OK")
	case "INFO":
		info := strings.Join([]string{
			"# Server",
			"valkey_version:8.0.2",
			"redis_mode:standalone",
			"uptime_in_seconds:3600",
			"# Clients",
			"connected_clients:14",
			"blocked_clients:1",
			"maxclients:10000",
			"# Memory",
			"used_memory:104857600",
			"used_memory_rss:125829120",
			"used_memory_peak:115343360",
			"maxmemory:268435456",
			"maxmemory_policy:allkeys-lru",
			"mem_fragmentation_ratio:1.20",
			"# Stats",
			"instantaneous_ops_per_sec:4200",
			"keyspace_hits:9500",
			"keyspace_misses:500",
			"evicted_keys:0",
			"expired_keys:120",
			"rejected_connections:0",
			"# Persistence",
			"rdb_last_bgsave_status:ok",
			"rdb_changes_since_last_save:10",
			"aof_enabled:0",
			"# Replication",
			"role:master",
			"connected_slaves:0",
			"master_repl_offset:9999",
			"# Keyspace",
			"db0:keys=3,expires=1,avg_ttl=60000",
			"",
		}, "\r\n")
		writeBulkString(w, info)
	case "SLOWLOG":
		// *1 -> [id, ts, durUs, [KEYS, *], clientAddr, clientName]
		_, _ = fmt.Fprintf(w, "*1\r\n*6\r\n:42\r\n:%d\r\n:85000\r\n*2\r\n$4\r\nKEYS\r\n$1\r\n*\r\n$15\r\n127.0.0.1:51234\r\n$7\r\nworker1\r\n", time.Now().Unix())
	case "LATENCY":
		_, _ = fmt.Fprintf(w, "*1\r\n*4\r\n$7\r\ncommand\r\n:%d\r\n:120\r\n:180\r\n", time.Now().Unix())
	case "CLIENT":
		line := "id=10 addr=10.0.0.5:41234 name=api-worker user=default db=0 age=400 idle=2 flags=N cmd=get qbuf=0 omem=41943040 sub=0 psub=0 ssub=0\n"
		writeBulkString(w, line)
	case "CONFIG":
		_, _ = w.WriteString("*2\r\n$16\r\nmaxmemory-policy\r\n$11\r\nallkeys-lru\r\n")
	case "ACL":
		_, _ = w.WriteString("*1\r\n$32\r\nuser default on >secret ~* +@all\r\n")
	case "SCAN":
		isStream := false
		for i := 1; i+1 < len(args); i++ {
			if strings.EqualFold(args[i], "TYPE") && strings.EqualFold(args[i+1], "stream") {
				isStream = true
			}
		}
		if isStream {
			_, _ = w.WriteString("*2\r\n$1\r\n0\r\n*1\r\n$13\r\nevents:orders\r\n")
			return
		}
		_, _ = w.WriteString("*2\r\n$1\r\n0\r\n*2\r\n$44\r\nsess:v2:11111111-1111-1111-1111-111111111111\r\n$13\r\ncache:item:42\r\n")
	case "TYPE":
		key := ""
		if len(args) > 1 {
			key = args[1]
		}
		if key == "events:orders" {
			writeSimpleString(w, "stream")
		} else if _, ok := s.getString(key); ok {
			writeSimpleString(w, "string")
		} else {
			writeSimpleString(w, "none")
		}
	case "PTTL":
		if len(args) > 1 && strings.HasPrefix(args[1], "cache:") {
			writeInt(w, 60000)
		} else {
			writeInt(w, -1)
		}
	case "MEMORY":
		writeInt(w, 2097152) // 2 MiB
	case "OBJECT":
		if len(args) > 1 && strings.EqualFold(args[1], "ENCODING") {
			writeBulkString(w, "embstr")
		} else {
			writeInt(w, 120)
		}
	case "STRLEN":
		val, _ := s.getString(argAt(args, 1))
		writeInt(w, int64(len(val)))
	case "GETRANGE", "GET":
		val, ok := s.getString(argAt(args, 1))
		if !ok {
			_, _ = w.WriteString("$-1\r\n")
		} else {
			writeBulkString(w, val)
		}
	case "SET":
		if len(args) >= 3 {
			s.mu.Lock()
			s.stringStore[args[1]] = args[2]
			s.mu.Unlock()
		}
		writeSimpleString(w, "OK")
	case "DEL":
		if len(args) >= 2 {
			s.mu.Lock()
			delete(s.stringStore, args[1])
			s.mu.Unlock()
		}
		writeInt(w, 1)
	case "XLEN":
		writeInt(w, 42)
	case "XINFO":
		if len(args) > 1 && strings.EqualFold(args[1], "STREAM") {
			_, _ = w.WriteString("*8\r\n$6\r\nlength\r\n:42\r\n$6\r\ngroups\r\n:1\r\n$17\r\nlast-generated-id\r\n$15\r\n1734600000000-0\r\n$11\r\nfirst-entry\r\n*2\r\n$15\r\n1734500000000-0\r\n*2\r\n$2\r\nid\r\n$1\r\n1\r\n")
		} else if len(args) > 1 && strings.EqualFold(args[1], "CONSUMERS") {
			_, _ = w.WriteString("*1\r\n*6\r\n$4\r\nname\r\n$14\r\nworker-dead-03\r\n$7\r\npending\r\n:5\r\n$4\r\nidle\r\n:120000\r\n")
		} else {
			_, _ = w.WriteString("*1\r\n*10\r\n$4\r\nname\r\n$7\r\nworkers\r\n$9\r\nconsumers\r\n:2\r\n$7\r\npending\r\n:5\r\n$3\r\nlag\r\n:3\r\n$17\r\nlast-delivered-id\r\n$15\r\n1734600000000-0\r\n")
		}
	case "XPENDING":
		_, _ = w.WriteString("*4\r\n:5\r\n$15\r\n1734599999000-0\r\n$15\r\n1734600000000-0\r\n*1\r\n*2\r\n$14\r\nworker-dead-03\r\n$1\r\n5\r\n")
	case "XREVRANGE":
		_, _ = w.WriteString("*1\r\n*2\r\n$15\r\n1734600000000-0\r\n*2\r\n$5\r\norder\r\n$4\r\n9001\r\n")
	default:
		writeSimpleString(w, "OK")
	}
}

func (s *mockRESPServer) getString(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.stringStore[key]
	return v, ok
}

func argAt(args []string, idx int) string {
	if idx < len(args) {
		return args[idx]
	}
	return ""
}

func writeSimpleString(w *bufio.Writer, s string) {
	_, _ = fmt.Fprintf(w, "+%s\r\n", s)
}

func writeSimpleErr(w *bufio.Writer, s string) {
	_, _ = fmt.Fprintf(w, "-%s\r\n", s)
}

func writeInt(w *bufio.Writer, n int64) {
	_, _ = fmt.Fprintf(w, ":%d\r\n", n)
}

func writeBulkString(w *bufio.Writer, s string) {
	_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(s), s)
}

func newTestClient(t *testing.T, addr string, allowWrite bool, password string) *client.Client {
	t.Helper()
	c, err := client.New(&config.ResolvedTarget{
		ProfileName: "test-prof",
		Network:     "tcp",
		Addr:        addr,
		DisplayURL:  "valkey://" + addr,
		Password:    password,
		DB:          2,
		AllowWrite:  allowWrite,
		Timeout:     3 * time.Second,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func keyRune(r rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: r, Text: string(r)}
}

func keyCode(c rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: c}
}

func keyCtrl(r rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: r, Mod: tea.ModCtrl}
}

func sendKey(m Model, msg tea.KeyPressMsg) (Model, tea.Cmd) {
	next, cmd := m.Update(msg)
	return next.(Model), cmd
}

func typeString(m Model, s string) Model {
	for _, r := range s {
		m, _ = sendKey(m, keyRune(r))
	}
	return m
}

func runCmdToModel(m Model, cmd tea.Cmd) Model {
	if cmd == nil {
		return m
	}
	msg := cmd()
	if msg == nil {
		return m
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			if sub == nil {
				continue
			}
			subMsg := sub()
			if subMsg == nil {
				continue
			}
			// Skip infinite tick loops or background color probes during synchronous test pumps.
			if _, isTick := subMsg.(tickMsg); isTick {
				continue
			}
			next, _ := m.Update(subMsg)
			m = next.(Model)
		}
		return m
	}
	next, _ := m.Update(msg)
	return next.(Model)
}

func TestInitialSnapshotAndWorkspaces(t *testing.T) {
	srv := startMockRESPServer(t)
	c := newTestClient(t, srv.addr, false, "")
	m := NewModel(c, ui.NewStyles(true), Options{
		ProfileName:        "local-valkey",
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})

	initCmd := m.Init()
	if initCmd == nil {
		t.Fatal("Init returned nil cmd")
	}
	// Execute initial snapshot directly.
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
	if m.errMsg != "" {
		t.Fatalf("unexpected error after snapshot: %s", m.errMsg)
	}
	if m.topo == nil || len(m.topo.Nodes) == 0 {
		t.Fatal("expected discovered topology nodes")
	}
	// Streams are lazily loaded on 4:Streams rather than polled on 1:Triage.
	if len(m.streams) != 0 {
		t.Fatalf("expected streams NOT to be fetched during 1:Triage poll, got %d", len(m.streams))
	}
	if len(m.slowlog) == 0 {
		t.Fatal("expected slowlog entries")
	}
	if len(m.clients) == 0 {
		t.Fatal("expected clients")
	}

	// Switch across all 7 workspaces via 1..7.
	for i, want := range orderedViews {
		var cmd tea.Cmd
		m, cmd = sendKey(m, keyRune(rune('1'+i)))
		if m.activeView != want {
			t.Fatalf("key %d switched to %v, want %v", i+1, m.activeView, want)
		}
		if want == ViewPrefixes {
			// Entering 2:Prefixes auto-triggers the initial 2000-key scan.
			if !m.scanning || cmd == nil {
				t.Fatal("expected initial prefix scan to auto-trigger on entering 2:Prefixes")
			}
			m = runCmdToModel(m, cmd)
			if m.prefixRep == nil || len(m.prefixRep.Prefixes) == 0 {
				t.Fatal("expected populated prefix report after initial scan")
			}
		}
		if want == ViewStreams {
			// Entering 4:Streams auto-triggers lazy stream discovery.
			if cmd == nil {
				t.Fatal("expected lazy streams fetch on entering 4:Streams")
			}
			m = runCmdToModel(m, cmd)
			if len(m.streams) == 0 {
				t.Fatal("expected discovered streams after switching to 4:Streams")
			}
		}
		view := m.View()
		if !view.AltScreen {
			t.Fatal("expected AltScreen=true")
		}
		if view.Content == "" {
			t.Fatalf("empty View() for workspace %v", want)
		}
	}
}

func TestTriagePivotAndBreadcrumbPop(t *testing.T) {
	srv := startMockRESPServer(t)
	c := newTestClient(t, srv.addr, false, "")
	m := NewModel(c, ui.NewStyles(false), Options{
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
	// Deliver a prefixScanMsg with a dominant no-TTL prefix under volatile-lru so doctor.EvaluateSnapshot adds MISSING_TTL_DOMINANT_PREFIX.
	m.cachedConfig = map[string]string{"maxmemory-policy": "volatile-lru"}
	if m.topo != nil && len(m.topo.Nodes) > 0 {
		m.topo.Nodes[0].Info.MaxMemoryPolicy = "volatile-lru"
	}
	m.scanSeq++
	nextM, _ := m.Update(prefixScanMsg{
		scanSeq:    m.scanSeq,
		profileGen: m.profileGen,
		report: &model.PrefixReport{
			SampledKeys:   1000,
			EstTotalBytes: 4 << 20,
			NoTTLPct:      100.0,
			Prefixes: []model.PrefixStat{
				{Pattern: "sess:v2:<uuid>", TopPrefix: "sess:v2:*", DominantType: "string", EstBytes: 4 << 20, MemorySharePct: 80.0, NoTTLPct: 100.0, EstKeys: 1000},
			},
		},
	})
	m = nextM.(Model)

	findings := m.activeFindings()
	hasMissingTTL := false
	for _, f := range findings {
		if f.Code == "MISSING_TTL_DOMINANT_PREFIX" {
			hasMissingTTL = true
		}
	}
	if !hasMissingTTL {
		t.Fatalf("expected MISSING_TTL_DOMINANT_PREFIX evaluated into Triage findings, got %+v", findings)
	}

	// Verify pivot mapping for key doctor codes.
	cases := []struct {
		code string
		want ViewID
	}{
		{"SHARD_SKEW", ViewNodes},
		{"NODE_UNREACHABLE", ViewNodes},
		{"CLUSTER_STATE_FAIL", ViewNodes},
		{"REPLICA_LINK_DOWN", ViewNodes},
		{"MISSING_TTL_DOMINANT_PREFIX", ViewPrefixes},
		{"NOEVICTION_UNBOUNDED_PREFIX", ViewPrefixes},
		{"TTL_EXPIRATION_CLIFF", ViewPrefixes},
		{"DANGEROUS_SLOWLOG_COMMAND", ViewSlowlog},
		{"LATENCY_SPIKE", ViewSlowlog},
		{"CLIENT_OUTPUT_BUFFER_HOG", ViewClients},
	}
	for _, tc := range cases {
		if got := triagePivotView(tc.code); got != tc.want {
			t.Errorf("triagePivotView(%q) = %v, want %v", tc.code, got, tc.want)
		}
	}

	// Select CLIENT_OUTPUT_BUFFER_HOG or first finding, press Enter to pivot, then Esc/Backspace to pop back.
	m.doctorRep = &doctor.Report{
		Findings: []doctor.Finding{
			{Code: "CLIENT_OUTPUT_BUFFER_HOG", Severity: doctor.SeverityWarning, Title: "Hog", Explanation: "Big omem", Fix: "Limit"},
		},
	}
	m.prefixRep = nil
	m.syncTableSelection(ViewTriage)

	m, _ = sendKey(m, keyCode(tea.KeyEnter))
	if m.activeView != ViewClients {
		t.Fatalf("Enter on CLIENT_OUTPUT_BUFFER_HOG pivoted to %v, want ViewClients", m.activeView)
	}
	if len(m.navStack) != 1 {
		t.Fatalf("expected navStack depth 1, got %d", len(m.navStack))
	}

	m, _ = sendKey(m, keyCode(tea.KeyBackspace))
	if m.activeView != ViewTriage {
		t.Fatalf("Backspace popped to %v, want ViewTriage", m.activeView)
	}
	if len(m.navStack) != 0 {
		t.Fatalf("expected empty navStack after pop, got %d", len(m.navStack))
	}
}

func TestFilterNegationAndClear(t *testing.T) {
	m := NewModel(nil, ui.NewStyles(false), Options{DisableOSClipboard: true})
	m.activeView = ViewPrefixes
	m.prefixRep = &model.PrefixReport{
		Prefixes: []model.PrefixStat{
			{Pattern: "sess:v2:<uuid>", DominantType: "string", EstBytes: 5000},
			{Pattern: "sess:temp:<int>", DominantType: "string", EstBytes: 4000},
			{Pattern: "orders:v1:<int>", DominantType: "hash", EstBytes: 3000},
		},
	}

	m, _ = sendKey(m, keyRune('/'))
	if m.overlay != OverlayFilter {
		t.Fatalf("expected OverlayFilter, got %v", m.overlay)
	}
	m = typeString(m, "sess !temp")
	m, _ = sendKey(m, keyCode(tea.KeyEnter))
	if m.overlay != OverlayNone {
		t.Fatalf("expected OverlayNone after Enter, got %v", m.overlay)
	}

	rows, _ := m.getFilteredPrefixes()
	if len(rows) != 1 || rows[0].Pattern != "sess:v2:<uuid>" {
		t.Fatalf("expected only sess:v2:<uuid> after 'sess !temp', got %+v", rows)
	}

	// X clears active filter.
	m, _ = sendKey(m, keyRune('X'))
	if m.filters[ViewPrefixes] != "" {
		t.Fatalf("expected filter cleared on X, got %q", m.filters[ViewPrefixes])
	}
	rows, _ = m.getFilteredPrefixes()
	if len(rows) != 3 {
		t.Fatalf("expected all 3 rows after clearing filter, got %d", len(rows))
	}
}

func TestSplitInspectorZoomWrapAndStreamFetch(t *testing.T) {
	srv := startMockRESPServer(t)
	c := newTestClient(t, srv.addr, false, "")
	m := NewModel(c, ui.NewStyles(true), Options{DisableOSClipboard: true})
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))

	// Switch to 4:Streams (auto-loads streams), then open split inspector with Space.
	var cmd tea.Cmd
	m, cmd = sendKey(m, keyRune('4'))
	if cmd == nil {
		t.Fatal("expected lazy streams fetch cmd on switching to 4:Streams")
	}
	m = runCmdToModel(m, cmd)

	m, cmd = sendKey(m, keyCode(tea.KeySpace))
	if !m.inspectorOpen {
		t.Fatal("expected Space to open split inspector")
	}
	if cmd == nil {
		t.Fatal("expected async InspectKey cmd for stream inspector")
	}
	m = runCmdToModel(m, cmd)

	joined := strings.Join(m.inspectorLines, "\n")
	if !strings.Contains(joined, "workers") || !strings.Contains(joined, "1734600000000-0") || !strings.Contains(joined, "worker-dead-03 (5 pending, idle 2m)") {
		t.Fatalf("expected consumer group, pending consumers, and recent stream entry in inspector, got:\n%s", joined)
	}

	// wrapLines defaults to true; w toggles it off then back on.
	if !m.wrapLines {
		t.Fatal("expected wrapLines to default to true")
	}
	// Tab focuses inspector, z toggles zoom, w toggles wrap.
	m, _ = sendKey(m, keyCode(tea.KeyTab))
	if !m.inspectorFocused {
		t.Fatal("expected Tab to focus inspector")
	}
	m, _ = sendKey(m, keyRune('j'))
	m, _ = sendKey(m, keyRune('z'))
	if !m.inspectorZoom {
		t.Fatal("expected z to toggle inspector zoom")
	}
	m, _ = sendKey(m, keyRune('w'))
	if m.wrapLines {
		t.Fatal("expected w to toggle wrapLines off")
	}
	m, _ = sendKey(m, keyRune('w'))
	if !m.wrapLines {
		t.Fatal("expected second w to toggle wrapLines back on")
	}
	_ = m.View()

	// Esc collapses zoom+focus on first press, then closes inspector on second press.
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	if m.inspectorZoom || m.inspectorFocused {
		t.Fatalf("expected first Esc to exit both zoom and focus, got zoom=%v focused=%v", m.inspectorZoom, m.inspectorFocused)
	}
	if !m.inspectorOpen {
		t.Fatal("expected inspector to stay open after first Esc")
	}
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	if m.inspectorOpen {
		t.Fatal("expected second Esc to close inspector")
	}
}

func TestWorkbenchROBlockRWConfirmQuoteParserAndHistory(t *testing.T) {
	// Quote parser tests.
	args, err := parseCommandArgs(`SET "my key" 'hello world' "escaped \"quote\""`)
	if err != nil {
		t.Fatalf("parseCommandArgs valid: %v", err)
	}
	if len(args) != 4 || args[1] != "my key" || args[2] != "hello world" || args[3] != `escaped "quote"` {
		t.Fatalf("unexpected parsed args: %#v", args)
	}
	if _, err := parseCommandArgs(`SET "unterminated`); err == nil {
		t.Fatal("expected error for unterminated quote")
	}

	srv := startMockRESPServer(t)
	histPath := filepath.Join(t.TempDir(), "history.jsonl")

	// [RO] mode blocks mutating command without sending over wire.
	roClient := newTestClient(t, srv.addr, false, "")
	m := NewModel(roClient, ui.NewStyles(false), Options{
		HistoryPath:        histPath,
		DisableOSClipboard: true,
	})
	m, _ = sendKey(m, keyRune('7'))
	m, _ = sendKey(m, keyRune('i'))
	m = typeString(m, "DEL cache:item:42")
	var cmd tea.Cmd
	m, cmd = sendKey(m, keyCode(tea.KeyEnter))
	if cmd != nil {
		t.Fatal("expected nil cmd when blocked in [RO] mode")
	}
	if !strings.Contains(m.wbLastErr, "blocked in [RO] mode") {
		t.Fatalf("expected [RO] block message, got %q", m.wbLastErr)
	}
	for _, seen := range srv.recordedCommands() {
		if strings.EqualFold(seen[0], "DEL") {
			t.Fatal("DEL command must NOT be sent over wire in [RO] mode")
		}
	}

	// [RW] mode pops OverlayConfirmWrite, executes on y, and persists redacted history.
	rwClient := newTestClient(t, srv.addr, true, "")
	mRW := NewModel(rwClient, ui.NewStyles(true), Options{
		HistoryPath:        histPath,
		DisableOSClipboard: true,
	})
	if mRW.readOnly {
		t.Fatal("expected readOnly=false when client has AllowWrite=true")
	}
	mRW, _ = sendKey(mRW, keyRune('7'))
	mRW, _ = sendKey(mRW, keyRune('i'))
	mRW = typeString(mRW, `SET "test:k" "hello"`)
	mRW, cmd = sendKey(mRW, keyCode(tea.KeyEnter))
	if mRW.overlay != OverlayConfirmWrite {
		t.Fatalf("expected OverlayConfirmWrite in [RW] mode, got %v", mRW.overlay)
	}
	if cmd != nil {
		t.Fatal("expected no wire execution before confirmation")
	}
	mRW, cmd = sendKey(mRW, keyRune('y'))
	if mRW.overlay != OverlayNone || cmd == nil {
		t.Fatal("expected confirmation 'y' to close overlay and execute write")
	}
	mRW = runCmdToModel(mRW, cmd)
	if mRW.wbLastErr != "" {
		t.Fatalf("unexpected workbench write error: %s", mRW.wbLastErr)
	}

	// Verify redacted history persistence & 0600 permissions (non-Windows).
	mRW.appendWorkbenchHistory(WorkbenchCMD, render.FormatRedactedCommand([]string{"AUTH", "supersecretpw"}, 0))
	rawHist, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatalf("read history file: %v", err)
	}
	if strings.Contains(string(rawHist), "supersecretpw") {
		t.Fatal("raw password leaked into history file!")
	}
	if !strings.Contains(string(rawHist), "[REDACTED]") {
		t.Fatalf("expected redacted AUTH in history, got: %s", string(rawHist))
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(histPath)
		if err != nil {
			t.Fatalf("stat history file: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on history file, got %o", fi.Mode().Perm())
		}
	}

	// Verify CMD history recall via Up stays scoped to CMD mode.
	mRW, _ = sendKey(mRW, keyRune('i'))
	mRW, _ = sendKey(mRW, keyCode(tea.KeyUp))
	if !strings.Contains(mRW.wbInput.Text(), "AUTH [REDACTED]") {
		t.Fatalf("expected Up arrow in CMD mode to recall redacted AUTH command, got %q", mRW.wbInput.Text())
	}
	mRW, _ = sendKey(mRW, keyCode(tea.KeyEscape))

	// Test INSPECT mode ('m') + separate history + JSON toggle ('J').
	mRW, _ = sendKey(mRW, keyRune('m'))
	if mRW.wbMode != WorkbenchInspect {
		t.Fatalf("expected WorkbenchInspect mode after 'm', got %v", mRW.wbMode)
	}
	mRW, _ = sendKey(mRW, keyRune('i'))
	mRW, _ = sendKey(mRW, keyCode(tea.KeyUp))
	if mRW.wbInput.Text() != "" {
		t.Fatalf("expected Up arrow in INSPECT mode with no INSPECT history not to recall CMD entry, got %q", mRW.wbInput.Text())
	}
	mRW.wbInput.SetText("cache:item:42")
	mRW, cmd = sendKey(mRW, keyCode(tea.KeyEnter))
	mRW = runCmdToModel(mRW, cmd)
	if mRW.wbLastInspect == nil || !mRW.wbLastInspect.Exists {
		t.Fatalf("expected InspectKey result for cache:item:42, err=%q", mRW.wbLastErr)
	}
	// Now Up in INSPECT mode recalls the inspected key, not CMD history.
	mRW, _ = sendKey(mRW, keyRune('i'))
	mRW.wbInput.Clear()
	mRW, _ = sendKey(mRW, keyCode(tea.KeyUp))
	if mRW.wbInput.Text() != "cache:item:42" {
		t.Fatalf("expected Up in INSPECT mode to recall 'cache:item:42', got %q", mRW.wbInput.Text())
	}
	mRW, _ = sendKey(mRW, keyCode(tea.KeyEscape))
	mRW, _ = sendKey(mRW, keyRune('J'))
	if !mRW.wbJSONView {
		t.Fatal("expected J to enable JSON view")
	}
	_ = mRW.View()
}

func TestProfileSwitchResetsReadOnly(t *testing.T) {
	srv := startMockRESPServer(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := &config.File{
		ActiveProfile: "staging",
		Profiles: map[string]config.Profile{
			"staging": {URL: "valkey://" + srv.addr, DB: 1},
			"prod":    {URL: "valkey://" + srv.addr, DB: 0},
		},
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// Start in [RW] mode.
	c := newTestClient(t, srv.addr, true, "")
	m := NewModel(c, ui.NewStyles(true), Options{
		ConfigPath:         cfgPath,
		ProfileName:        "staging",
		HistoryPath:        filepath.Join(dir, "history.jsonl"),
		DisableOSClipboard: true,
	})
	if m.readOnly {
		t.Fatal("expected initial [RW] mode")
	}
	genBefore := m.profileGen

	// Press P to open profiles overlay, navigate to prod, press Enter.
	m, _ = sendKey(m, keyRune('P'))
	if m.overlay != OverlayProfiles {
		t.Fatalf("expected OverlayProfiles on P, got %v", m.overlay)
	}
	// Sorted profiles: [0]="prod", [1]="staging". Move up to prod.
	m, _ = sendKey(m, keyRune('k'))
	var cmd tea.Cmd
	m, cmd = sendKey(m, keyCode(tea.KeyEnter))
	if m.overlay != OverlayNone {
		t.Fatalf("expected OverlayNone after switching profile, got %v", m.overlay)
	}
	if !m.readOnly {
		t.Fatal("profile switch MUST reset readOnly to true ([RO])")
	}
	if m.profileName != "prod" {
		t.Fatalf("expected active profile 'prod', got %q", m.profileName)
	}
	if m.profileGen != genBefore+1 {
		t.Fatalf("expected profileGen incremented from %d to %d, got %d", genBefore, genBefore+1, m.profileGen)
	}
	if cmd == nil {
		t.Fatal("expected immediate refresh cmd after profile switch")
	}
	t.Cleanup(func() {
		if m.client != nil {
			_ = m.client.Close()
		}
	})
}

func TestYankNoPasswordLeakageAndCommandPalette(t *testing.T) {
	srv := startMockRESPServer(t)
	secret := "TopSecretProdPassword999!"
	c := newTestClient(t, srv.addr, true, secret)
	m := NewModel(c, ui.NewStyles(false), Options{
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))

	// Switch to 3:Nodes, open Yank menu (y), press '3' for CLI command.
	m, _ = sendKey(m, keyRune('3'))
	m, _ = sendKey(m, keyRune('y'))
	if m.overlay != OverlayYank {
		t.Fatalf("expected OverlayYank, got %v", m.overlay)
	}
	m, _ = sendKey(m, keyRune('3'))
	if m.overlay != OverlayNone {
		t.Fatalf("expected OverlayNone after yank, got %v", m.overlay)
	}
	if !strings.HasPrefix(m.lastYanked, "keystat nodes -u valkey://127.0.0.1:") || !strings.Contains(m.lastYanked, "-n 2") {
		t.Fatalf("unexpected CLI yank command: %q", m.lastYanked)
	}
	if strings.Contains(m.lastYanked, secret) || strings.Contains(m.lastYanked, "-a ") {
		t.Fatalf("password leaked in yanked CLI command: %q", m.lastYanked)
	}

	// Yank option 2 (JSON) and option 1 (primary).
	m, _ = sendKey(m, keyRune('y'))
	m, _ = sendKey(m, keyRune('2'))
	if strings.Contains(m.lastYanked, secret) {
		t.Fatal("password leaked in yanked JSON")
	}
	m, _ = sendKey(m, keyRune('y'))
	m, _ = sendKey(m, keyRune('1'))
	if m.lastYanked != srv.addr {
		t.Fatalf("expected primary node addr %q, got %q", srv.addr, m.lastYanked)
	}

	// Test ':' command palette (:ro drops [RW] -> [RO], :pause toggles pause, :help opens help).
	if m.readOnly {
		t.Fatal("expected [RW] before :ro")
	}
	m, _ = sendKey(m, keyRune(':'))
	if m.overlay != OverlayCommand {
		t.Fatalf("expected OverlayCommand, got %v", m.overlay)
	}
	m = typeString(m, "ro")
	m, _ = sendKey(m, keyCode(tea.KeyEnter))
	if !m.readOnly {
		t.Fatal("expected :ro to drop session back to [RO]")
	}

	// Test 'p' pause toggle blocks tick refresh.
	m.loading = false
	m, _ = sendKey(m, keyRune('p'))
	if !m.pollingPaused {
		t.Fatal("expected p to toggle pollingPaused=true")
	}
	if !strings.Contains(m.View().Content, "[PAUSED]") {
		t.Fatal("expected [PAUSED] badge in masthead when paused")
	}
	next, _ := m.Update(tickMsg{})
	m = next.(Model)
	if m.loading {
		t.Fatal("expected tickMsg not to trigger fetch while paused")
	}

	// Test '?' help overlay and 's' sort overlay + 'S' reverse.
	m, _ = sendKey(m, keyRune('?'))
	if m.overlay != OverlayHelp {
		t.Fatalf("expected OverlayHelp on ?, got %v", m.overlay)
	}
	m, _ = sendKey(m, keyRune('j'))
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	if m.overlay != OverlayNone {
		t.Fatalf("expected Esc to close OverlayHelp")
	}

	m, _ = sendKey(m, keyRune('s'))
	if m.overlay != OverlaySort {
		t.Fatalf("expected OverlaySort on s, got %v", m.overlay)
	}
	m, _ = sendKey(m, keyRune('5')) // sort nodes by Keys
	if m.overlay != OverlayNone {
		t.Fatalf("expected OverlayNone after selecting sort column")
	}
	descBefore := m.tableStates[ViewNodes].SortDesc
	m, _ = sendKey(m, keyRune('S'))
	if m.tableStates[ViewNodes].SortDesc == descBefore {
		t.Fatal("expected S to reverse sort direction")
	}

	// Test Prefix Enter jump to Workbench with SCAN 0 MATCH ... COUNT 20.
	m.prefixRep = &model.PrefixReport{
		Prefixes: []model.PrefixStat{
			{Pattern: "sess:v2:<uuid>", TopPrefix: "sess:v2:*", DominantType: "string", EstBytes: 1024},
		},
	}
	m, _ = sendKey(m, keyRune('2'))
	m, _ = sendKey(m, keyCode(tea.KeyEnter))
	if m.activeView != ViewWorkbench {
		t.Fatalf("expected Enter on prefix to jump to ViewWorkbench, got %v", m.activeView)
	}
	if !strings.Contains(m.wbInput.Text(), "SCAN 0 MATCH sess:v2:* COUNT 20") {
		t.Fatalf("unexpected Workbench SCAN template: %q", m.wbInput.Text())
	}

	// Test PasteMsg into Workbench.
	pasted, _ := m.Update(tea.PasteMsg{Content: " EXTRA"})
	m = pasted.(Model)
	if !strings.HasSuffix(m.wbInput.Text(), " EXTRA") {
		t.Fatalf("expected PasteMsg text appended, got %q", m.wbInput.Text())
	}
}

func TestCommandPaletteAllCommands(t *testing.T) {
	srv := startMockRESPServer(t)
	c := newTestClient(t, srv.addr, false, "")
	m := NewModel(c, ui.NewStyles(false), Options{
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})

	runPal := func(cmdText string) tea.Cmd {
		m, _ = sendKey(m, keyRune(':'))
		m = typeString(m, cmdText)
		var outCmd tea.Cmd
		m, outCmd = sendKey(m, keyCode(tea.KeyEnter))
		return outCmd
	}

	runPal("3")
	if m.activeView != ViewNodes {
		t.Fatalf(":3 -> %v", m.activeView)
	}
	runPal("streams")
	if m.activeView != ViewStreams {
		t.Fatalf(":streams -> %v", m.activeView)
	}
	runPal("slowlog")
	if m.activeView != ViewSlowlog {
		t.Fatalf(":slowlog -> %v", m.activeView)
	}
	runPal("clients")
	if m.activeView != ViewClients {
		t.Fatalf(":clients -> %v", m.activeView)
	}
	runPal("pause")
	if !m.pollingPaused {
		t.Fatal(":pause should pause")
	}
	scanCmd := runPal("scan 500")
	if m.activeView != ViewPrefixes || m.scanSampleSize != 500 || scanCmd == nil {
		t.Fatalf(":scan 500 unexpected state: view=%v size=%d", m.activeView, m.scanSampleSize)
	}
	runPal("inspect cache:item:42")
	if m.activeView != ViewWorkbench || m.wbMode != WorkbenchInspect {
		t.Fatalf(":inspect failed: view=%v mode=%v", m.activeView, m.wbMode)
	}
	runPal("cmd")
	if m.wbMode != WorkbenchCMD {
		t.Fatalf(":cmd failed: mode=%v", m.wbMode)
	}
	// Exit Workbench edit mode before opening the command palette again.
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	runPal("help")
	if m.overlay != OverlayHelp {
		t.Fatal(":help should open OverlayHelp")
	}
	m.overlay = OverlayNone
	qCmd := runPal("q")
	if qCmd == nil {
		t.Fatal(":q should return tea.Quit cmd")
	}
	// Verify F deep scan on Prefixes.
	m.activeView = ViewPrefixes
	var fCmd tea.Cmd
	m, fCmd = sendKey(m, keyRune('F'))
	if m.scanSampleSize != deepScanSampleSize || fCmd == nil {
		t.Fatalf("F should trigger %d-key scan, got %d", deepScanSampleSize, m.scanSampleSize)
	}
	// Verify R rescan on Prefixes.
	var rCmd tea.Cmd
	m, rCmd = sendKey(m, keyRune('R'))
	if m.scanSampleSize != defaultScanSampleSize || rCmd == nil {
		t.Fatalf("R should trigger %d-key scan, got %d", defaultScanSampleSize, m.scanSampleSize)
	}
	_ = strconv.Itoa(len(m.wbHistory))
}

func TestLineEditorNavigationAndEditing(t *testing.T) {
	ed := NewLineEditor("hello world foo")
	ed.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft, Mod: tea.ModCtrl}) // before "foo"
	ed.HandleKey(keyCtrl('w'))                                         // delete "world "
	if ed.Text() != "hello foo" {
		t.Fatalf("after ctrl+left + ctrl+w: got %q, want %q", ed.Text(), "hello foo")
	}
	ed.HandleKey(keyCode(tea.KeyHome))
	ed.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight, Mod: tea.ModCtrl}) // after "hello "
	ed.HandleKey(keyCode(tea.KeyRight))
	ed.HandleKey(keyCode(tea.KeyLeft))
	ed.HandleKey(keyCode(tea.KeyDelete)) // delete 'f'
	ed.HandleKey(keyCode(tea.KeyEnd))
	ed.HandleKey(keyCode(tea.KeyBackspace)) // delete 'o'
	ed.HandleKey(keyCtrl('a'))
	ed.HandleKey(keyCtrl('k'))
	if ed.Text() != "" {
		t.Fatalf("after ctrl+a + ctrl+k: got %q, want empty", ed.Text())
	}
	ed.SetText("abcdefghijklmnopqrstuvwxyz")
	ed.HandleKey(keyCode(tea.KeyLeft))
	_ = ed.Render(10, ui.NewStyles(true), true)
	_ = ed.Render(10, ui.NewStyles(false), true)
	_ = ed.Render(10, ui.NewStyles(false), false)
	ed.HandleKey(keyCtrl('u'))
	if ed.Text() != "" {
		t.Fatalf("after ctrl+u: got %q, want empty", ed.Text())
	}
}

func TestYankMenuSortOverlayAndNavigation(t *testing.T) {
	m := seedPopulatedModel(ui.NewStyles(true), true)
	// Test WindowSizeMsg and Init without color.
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 28})
	m = next.(Model)
	if m.width != 100 || m.height != 28 {
		t.Fatalf("WindowSizeMsg did not update size: %dx%d", m.width, m.height)
	}
	mPlain := NewModel(nil, ui.NewStyles(false), Options{DisableOSClipboard: true})
	if mPlain.Init() == nil {
		t.Fatal("Init with Color=false returned nil")
	}

	// Exercise Yank and Sort across all 7 workspaces.
	for _, v := range orderedViews {
		m.activeView = v
		m.syncTableSelection(v)
		// Open Yank, move j/k, press Enter.
		m, _ = sendKey(m, keyRune('y'))
		m, _ = sendKey(m, keyRune('j'))
		m, _ = sendKey(m, keyRune('k'))
		m, _ = sendKey(m, keyCode(tea.KeyEnter))
		if m.overlay != OverlayNone {
			t.Fatalf("yank Enter did not close on view %v", v)
		}
		// Open Sort if available, move j/k, select each sort option.
		opts := m.buildSortOptions()
		for _, opt := range opts {
			m = m.applySortOption(opt)
			_ = m.View()
		}
		if len(opts) > 0 {
			m, _ = sendKey(m, keyRune('s'))
			m, _ = sendKey(m, keyRune('j'))
			m, _ = sendKey(m, keyRune('k'))
			m, _ = sendKey(m, keyRune('S'))
			if m.overlay != OverlayNone {
				t.Fatalf("sort S did not close on view %v", v)
			}
		}
	}

	// Exercise OverlayHelp scrolling + close.
	m, _ = sendKey(m, keyRune('?'))
	m, _ = sendKey(m, keyCode(tea.KeyPgDown))
	m, _ = sendKey(m, keyCode(tea.KeyPgUp))
	m, _ = sendKey(m, keyRune('G'))
	m, _ = sendKey(m, keyRune('g'))
	m, _ = sendKey(m, keyRune('k'))
	m, _ = sendKey(m, keyRune('?'))
	if m.overlay != OverlayNone {
		t.Fatal("? should close OverlayHelp")
	}

	// Exercise OverlayFilter Esc revert + PasteMsg.
	m.activeView = ViewNodes
	m.filters[ViewNodes] = "keepme"
	m, _ = sendKey(m, keyRune('/'))
	next, _ = m.Update(tea.PasteMsg{Content: " extra"})
	m = next.(Model)
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	if m.filters[ViewNodes] != "keepme" {
		t.Fatalf("Esc in filter should revert to 'keepme', got %q", m.filters[ViewNodes])
	}
	// Esc in normal mode clears active filter when no inspector/breadcrumb.
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	if m.filters[ViewNodes] != "" {
		t.Fatalf("Esc in normal mode should clear filter, got %q", m.filters[ViewNodes])
	}

	// Exercise OverlayCommand Tab completion, Up/Down, PasteMsg, and unknown command.
	m, _ = sendKey(m, keyRune(':'))
	next, _ = m.Update(tea.PasteMsg{Content: "nod"})
	m = next.(Model)
	m, _ = sendKey(m, keyCode(tea.KeyDown))
	m, _ = sendKey(m, keyCode(tea.KeyUp))
	m, _ = sendKey(m, keyCode(tea.KeyTab))
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	m, _ = sendKey(m, keyRune(':'))
	m = typeString(m, "boguscmd")
	m, _ = sendKey(m, keyCode(tea.KeyEnter))
	if !strings.Contains(m.errMsg, "Unknown command") {
		t.Fatalf("expected unknown command error, got %q", m.errMsg)
	}

	// Exercise OverlayConfirmWrite cancel via 'n'.
	m.activeView = ViewWorkbench
	m.wbMode = WorkbenchCMD
	m.readOnly = false
	m.wbInput.SetText("FLUSHDB")
	m, _ = sendKey(m, keyCtrl('r'))
	if m.overlay != OverlayConfirmWrite {
		t.Fatalf("expected OverlayConfirmWrite for FLUSHDB, got %v", m.overlay)
	}
	m, _ = sendKey(m, keyRune('n'))
	if m.overlay != OverlayNone || len(m.pendingWriteArgs) != 0 {
		t.Fatal("expected 'n' to cancel pending write")
	}

	// Exercise Workbench scrolling and wrap keys.
	m, _ = sendKey(m, keyRune('j'))
	m, _ = sendKey(m, keyRune('k'))
	m, _ = sendKey(m, keyCode(tea.KeyPgDown))
	m, _ = sendKey(m, keyCode(tea.KeyPgUp))
	m, _ = sendKey(m, keyRune('G'))
	m, _ = sendKey(m, keyRune('g'))
	m, _ = sendKey(m, keyRune('w'))

	// Exercise table navigation keys (g/G/PgUp/PgDn), r refresh, tickMsg, focused inspector keys, and empty inspector.
	m.activeView = ViewSlowlog
	m, _ = sendKey(m, keyRune('g'))
	m, _ = sendKey(m, keyRune('G'))
	m, _ = sendKey(m, keyCode(tea.KeyPgDown))
	m, _ = sendKey(m, keyCode(tea.KeyPgUp))
	m, _ = sendKey(m, keyCode(tea.KeySpace))
	m, _ = sendKey(m, keyCode(tea.KeyTab))
	m, _ = sendKey(m, keyCode(tea.KeyPgDown))
	m, _ = sendKey(m, keyCode(tea.KeyPgUp))
	m, _ = sendKey(m, keyRune('G'))
	m, _ = sendKey(m, keyRune('g'))
	m, _ = sendKey(m, keyRune('k'))
	m, _ = sendKey(m, keyCode(tea.KeySpace)) // closes inspector when focused

	// Empty inspector state across empty views.
	mEmpty := NewModel(nil, ui.NewStyles(false), Options{DisableOSClipboard: true})
	mEmpty.inspectorOpen = true
	for _, v := range orderedViews[:6] {
		mEmpty.activeView = v
		_ = mEmpty.syncInspectorForSelection(false)
		_ = mEmpty.View()
	}

	// Manual refresh (r), unpaused tickMsg, and q / Ctrl+C quit.
	m.loading = false
	m.pollingPaused = false
	m, refreshCmd := sendKey(m, keyRune('r'))
	if refreshCmd == nil {
		t.Fatal("r should trigger refresh cmd")
	}
	m.loading = false
	_, tickCmd := m.Update(tickMsg{})
	if tickCmd == nil {
		t.Fatal("tickMsg should schedule next tick")
	}
	_, qCmd := sendKey(m, keyRune('q'))
	if qCmd == nil {
		t.Fatal("q should quit")
	}
	_, ccCmd := sendKey(m, keyCtrl('c'))
	if ccCmd == nil {
		t.Fatal("ctrl+c should quit")
	}
}

func TestWorkbenchRedactionROClientGuardAndUTF8EngineTag(t *testing.T) {
	srv := startMockRESPServer(t)
	secretTok := "sk-1234567890abcdef1234567890"
	srv.mu.Lock()
	srv.stringStore["secret:token"] = "bearer " + secretTok
	srv.mu.Unlock()

	c := newTestClient(t, srv.addr, true, "")
	m := NewModel(c, ui.NewStyles(true), Options{
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})
	m.activeView = ViewWorkbench

	t.Run("cmd reply redaction", func(t *testing.T) {
		m.wbMode = WorkbenchCMD
		m.wbInput.SetText("GET secret:token")
		var cmd tea.Cmd
		m, cmd = sendKey(m, keyCtrl('r'))
		if cmd == nil {
			t.Fatal("expected cmd for GET secret:token")
		}
		m = runCmdToModel(m, cmd)
		outJoined := strings.Join(m.wbOutputLines, "\n")
		if strings.Contains(outJoined, secretTok) || strings.Contains(m.wbRawJSON, secretTok) {
			t.Fatalf("Workbench reply leaked secret token:\nout=%q\njson=%q", outJoined, m.wbRawJSON)
		}
		if !strings.Contains(outJoined, "[REDACTED]") {
			t.Fatalf("expected [REDACTED] in Workbench output, got: %q", outJoined)
		}
	})

	t.Run("inspect header redacts embedded tokens", func(t *testing.T) {
		m.setWorkbenchMode(WorkbenchInspect)
		keyWithTok := "sess:" + secretTok
		m.wbInput.SetText(keyWithTok)
		var cmd tea.Cmd
		m, cmd = sendKey(m, keyCtrl('r'))
		if strings.Contains(m.wbLastHeader, secretTok) {
			t.Fatalf("INSPECT loading header leaked secret token: %q", m.wbLastHeader)
		}
		m = runCmdToModel(m, cmd)
		if strings.Contains(m.wbLastHeader, secretTok) {
			t.Fatalf("INSPECT result header leaked secret token: %q", m.wbLastHeader)
		}
		if !strings.Contains(m.wbLastHeader, "[REDACTED]") {
			t.Fatalf("expected [REDACTED] in INSPECT header, got: %q", m.wbLastHeader)
		}
	})

	t.Run("ro command disables client writes", func(t *testing.T) {
		if !c.Target().AllowWrite {
			t.Fatal("expected AllowWrite=true before :ro")
		}
		m, _ = sendKey(m, keyRune(':'))
		m = typeString(m, "ro")
		m, _ = sendKey(m, keyCode(tea.KeyEnter))
		if !m.readOnly {
			t.Fatal("expected m.readOnly=true after :ro")
		}
		if c.Target().AllowWrite {
			t.Fatal("expected client.Target().AllowWrite=false after :ro (DisableWrite)")
		}
	})

	t.Run("utf8 engine capitalization", func(t *testing.T) {
		m.doctorRep = &doctor.Report{
			Summary: doctor.Summary{Engine: "éclair", Version: "1.0", Mode: "standalone"},
		}
		if got := m.engineVersionModeTag(); got != "Éclair 1.0 standalone" {
			t.Fatalf("engineVersionModeTag() = %q, want %q", got, "Éclair 1.0 standalone")
		}
	})
}

func TestWorkbenchYankShellQuotingAndRenderedOutput(t *testing.T) {
	m := seedPopulatedModel(ui.NewStyles(true), false)
	m.activeView = ViewWorkbench

	// CMD mode: shell metacharacters and passwords must be redacted & safely quoted.
	m.wbMode = WorkbenchCMD
	m.wbInput.SetText(`GET "foo $(whoami); rm -rf / | id"`)
	m, _ = sendKey(m, keyRune('y'))
	m, _ = sendKey(m, keyRune('3'))
	if !strings.Contains(m.lastYanked, `'foo $(whoami); rm -rf / | id'`) {
		t.Fatalf("expected shell-quoted argument in yanked CLI command, got: %q", m.lastYanked)
	}

	m.wbInput.SetText("AUTH supersecretpassword")
	m, _ = sendKey(m, keyRune('y'))
	m, _ = sendKey(m, keyRune('3'))
	if strings.Contains(m.lastYanked, "supersecretpassword") || !strings.Contains(m.lastYanked, "'[REDACTED]'") {
		t.Fatalf("expected redacted & quoted AUTH arg, got: %q", m.lastYanked)
	}

	// INSPECT mode: key with embedded token & shell metacharacters redacted and quoted.
	secretTok := "sk-1234567890abcdef1234567890"
	m.setWorkbenchMode(WorkbenchInspect)
	m.wbInput.SetText("key $(id):" + secretTok)
	m, _ = sendKey(m, keyRune('y'))
	m, _ = sendKey(m, keyRune('3'))
	if strings.Contains(m.lastYanked, secretTok) {
		t.Fatalf("INSPECT CLI yank leaked token: %q", m.lastYanked)
	}
	if !strings.Contains(m.lastYanked, "keystat inspect 'key $(id):[REDACTED]'") {
		t.Fatalf("expected quoted redacted keystat inspect command, got: %q", m.lastYanked)
	}

	// Option 4: Copy rendered output (ANSI stripped).
	m.wbOutputLines = []string{
		" " + m.styles.Key.Render("line1"),
		" " + m.styles.Pass.Render("line2"),
	}
	m, _ = sendKey(m, keyRune('y'))
	m, _ = sendKey(m, keyRune('4'))
	if strings.Contains(m.lastYanked, "\x1b[") {
		t.Fatalf("rendered output yank retained ANSI escapes: %q", m.lastYanked)
	}
	if !strings.Contains(m.lastYanked, "line1") || !strings.Contains(m.lastYanked, "line2") {
		t.Fatalf("unexpected rendered output yank: %q", m.lastYanked)
	}
}

func TestScrollClampingWorkbenchInspectorAndHelp(t *testing.T) {
	m := seedPopulatedModel(ui.NewStyles(false), false)
	m.width = 100
	m.height = 20

	lines := make([]string, 40)
	for i := range lines {
		lines[i] = fmt.Sprintf(" output line %02d", i+1)
	}

	t.Run("workbench output scroll clamping", func(t *testing.T) {
		mWB := m
		mWB.activeView = ViewWorkbench
		mWB.wbOutputLines = lines
		wantMaxWB := mWB.wbMaxScroll()
		if wantMaxWB <= 0 || wantMaxWB >= len(lines) {
			t.Fatalf("unexpected wbMaxScroll=%d for %d lines", wantMaxWB, len(lines))
		}

		mWB, _ = sendKey(mWB, keyRune('G'))
		if mWB.wbScroll != wantMaxWB {
			t.Fatalf("after G: wbScroll=%d, want %d", mWB.wbScroll, wantMaxWB)
		}
		mWB, _ = sendKey(mWB, keyRune('j'))
		mWB, _ = sendKey(mWB, keyCode(tea.KeyPgDown))
		mWB, _ = sendKey(mWB, keyCtrl('d'))
		mWB, _ = sendKey(mWB, keyRune(']'))
		if mWB.wbScroll != wantMaxWB {
			t.Fatalf("after down keys at bottom: wbScroll=%d, want %d", mWB.wbScroll, wantMaxWB)
		}
		mWB, _ = sendKey(mWB, keyRune('k'))
		if mWB.wbScroll != wantMaxWB-1 {
			t.Fatalf("single k after G: wbScroll=%d, want %d", mWB.wbScroll, wantMaxWB-1)
		}
	})

	t.Run("focused split inspector scroll clamping", func(t *testing.T) {
		mInsp := m
		mInsp.activeView = ViewTriage
		mInsp.inspectorOpen = true
		mInsp.inspectorFocused = true
		mInsp.inspectorLines = lines
		wantMaxInsp := mInsp.inspectorMaxScroll()
		mInsp, _ = sendKey(mInsp, keyRune('G'))
		if mInsp.inspectorScroll != wantMaxInsp {
			t.Fatalf("inspector G: scroll=%d, want %d", mInsp.inspectorScroll, wantMaxInsp)
		}
		mInsp, _ = sendKey(mInsp, keyRune('j'))
		mInsp, _ = sendKey(mInsp, keyRune(']'))
		if mInsp.inspectorScroll != wantMaxInsp {
			t.Fatalf("inspector down at bottom: scroll=%d, want %d", mInsp.inspectorScroll, wantMaxInsp)
		}
		mInsp, _ = sendKey(mInsp, keyRune('k'))
		if mInsp.inspectorScroll != wantMaxInsp-1 {
			t.Fatalf("inspector single k after G: scroll=%d, want %d", mInsp.inspectorScroll, wantMaxInsp-1)
		}
	})

	t.Run("help overlay scroll clamping", func(t *testing.T) {
		mHelp := m
		mHelp.inspectorOpen = false
		mHelp.inspectorFocused = false
		mHelp, _ = sendKey(mHelp, keyRune('?'))
		wantMaxHelp := mHelp.helpMaxScroll()
		mHelp, _ = sendKey(mHelp, keyRune('G'))
		if mHelp.helpScroll != wantMaxHelp {
			t.Fatalf("help G: scroll=%d, want %d", mHelp.helpScroll, wantMaxHelp)
		}
		mHelp, _ = sendKey(mHelp, keyRune('j'))
		mHelp, _ = sendKey(mHelp, keyRune(']'))
		if mHelp.helpScroll != wantMaxHelp {
			t.Fatalf("help down at bottom: scroll=%d, want %d", mHelp.helpScroll, wantMaxHelp)
		}
		if wantMaxHelp > 0 {
			mHelp, _ = sendKey(mHelp, keyRune('k'))
			if mHelp.helpScroll != wantMaxHelp-1 {
				t.Fatalf("help single k after G: scroll=%d, want %d", mHelp.helpScroll, wantMaxHelp-1)
			}
		}
	})
}

func TestWorkbenchModeBuffersEditBadgeScrollPosAndOverlays(t *testing.T) {
	m := seedPopulatedModel(ui.NewStyles(false), false)
	m.width = 90
	m.height = 20
	m.activeView = ViewWorkbench

	// Separate CMD vs INSPECT saved inputs across mode toggles.
	m.wbMode = WorkbenchCMD
	m.wbInput.SetText("SCAN 0 MATCH * COUNT 20")
	m, _ = sendKey(m, keyRune('m'))
	if m.wbMode != WorkbenchInspect || m.wbInput.Text() != "" {
		t.Fatalf("toggling CMD->INSPECT left stale text: mode=%v text=%q", m.wbMode, m.wbInput.Text())
	}
	m.wbInput.SetText("cache:item:42")
	m, _ = sendKey(m, keyRune('m'))
	if m.wbMode != WorkbenchCMD || m.wbInput.Text() != "SCAN 0 MATCH * COUNT 20" {
		t.Fatalf("toggling INSPECT->CMD lost CMD text: mode=%v text=%q", m.wbMode, m.wbInput.Text())
	}
	m, _ = sendKey(m, keyRune('m'))
	if m.wbMode != WorkbenchInspect || m.wbInput.Text() != "cache:item:42" {
		t.Fatalf("toggling CMD->INSPECT lost INSPECT text: mode=%v text=%q", m.wbMode, m.wbInput.Text())
	}

	// [EDIT] badge when focused + scroll range on OUTPUT band.
	lines := make([]string, 30)
	for i := range lines {
		lines[i] = fmt.Sprintf(" row %d", i+1)
	}
	m.wbOutputLines = lines
	m.wbEditing = true
	rendered := m.View().Content
	if !strings.Contains(rendered, "[EDIT]") {
		t.Fatalf("expected [EDIT] badge when editing Workbench input:\n%s", rendered)
	}
	if !strings.Contains(rendered, "1-14/30") {
		t.Fatalf("expected scroll range 1-14/30 in OUTPUT band:\n%s", rendered)
	}
	m.wbEditing = false

	// Backspace closes OverlayHelp, OverlayProfiles, OverlayYank, OverlaySort.
	for _, ov := range []OverlayID{OverlayHelp, OverlayProfiles, OverlayYank, OverlaySort} {
		m.activeView = ViewNodes
		m.overlay = ov
		m, _ = sendKey(m, keyCode(tea.KeyBackspace))
		if m.overlay != OverlayNone {
			t.Fatalf("Backspace failed to close overlay %v", ov)
		}
	}

	// OverlaySort: r/R do NOT reverse or close; S reverses and closes.
	m.activeView = ViewNodes
	descBefore := m.tableStates[ViewNodes].SortDesc
	m, _ = sendKey(m, keyRune('s'))
	m, _ = sendKey(m, keyRune('r'))
	if m.overlay != OverlaySort || m.tableStates[ViewNodes].SortDesc != descBefore {
		t.Fatal("r inside OverlaySort should not reverse or close")
	}
	m, _ = sendKey(m, keyRune('R'))
	if m.overlay != OverlaySort || m.tableStates[ViewNodes].SortDesc != descBefore {
		t.Fatal("R inside OverlaySort should not reverse or close")
	}
	m, _ = sendKey(m, keyRune('S'))
	if m.overlay != OverlayNone || m.tableStates[ViewNodes].SortDesc == descBefore {
		t.Fatal("S inside OverlaySort should reverse direction and close")
	}
}

func TestZoomAutoFocusSortPreselectToastHygieneAndProfileClearInput(t *testing.T) {
	srv := startMockRESPServer(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := &config.File{
		ActiveProfile: "staging",
		Profiles: map[string]config.Profile{
			"staging": {URL: "valkey://" + srv.addr + "/2"},
			"prod":    {URL: "valkey://" + srv.addr},
		},
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	c := newTestClient(t, srv.addr, true, "")
	m := NewModel(c, ui.NewStyles(true), Options{
		ConfigPath:         cfgPath,
		ProfileName:        "staging",
		HistoryPath:        filepath.Join(dir, "history.jsonl"),
		DisableOSClipboard: true,
	})
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
	m.height = 18
	m.width = 80

	t.Run("zoom auto-focuses and restores inspector focus", func(t *testing.T) {
		m.activeView = ViewNodes
		m, _ = sendKey(m, keyCode(tea.KeySpace))
		if !m.inspectorOpen || m.inspectorFocused {
			t.Fatalf("expected open unfocused inspector, got open=%v focused=%v", m.inspectorOpen, m.inspectorFocused)
		}
		longLines := make([]string, 40)
		for i := range longLines {
			longLines[i] = fmt.Sprintf(" line %02d", i+1)
		}
		m.inspectorLines = longLines
		m, _ = sendKey(m, keyRune('z'))
		if !m.inspectorZoom || !m.inspectorFocused {
			t.Fatalf("expected z zoom to auto-focus inspector, got zoom=%v focused=%v", m.inspectorZoom, m.inspectorFocused)
		}
		m, _ = sendKey(m, keyRune('j'))
		if m.inspectorScroll != 1 {
			t.Fatalf("expected j to scroll zoomed inspector immediately, got scroll=%d", m.inspectorScroll)
		}
		m, _ = sendKey(m, keyRune('z'))
		if m.inspectorZoom || m.inspectorFocused {
			t.Fatalf("expected unzooming z to restore focus=false, got zoom=%v focused=%v", m.inspectorZoom, m.inspectorFocused)
		}
		m.closeInspector()
	})

	t.Run("sort overlay pre-selects active column", func(t *testing.T) {
		m.activeView = ViewClients
		m.tableStates[ViewClients] = TableState{SortCol: 9, SortDesc: true} // OMem is index 4 in buildSortOptions
		m, _ = sendKey(m, keyRune('s'))
		if m.overlay != OverlaySort || m.popupSel != 4 {
			t.Fatalf("expected OverlaySort to pre-select active OMem index 4, got overlay=%v popupSel=%d", m.overlay, m.popupSel)
		}
		m, _ = sendKey(m, keyCode(tea.KeyEscape))
	})

	t.Run("transient toast clears on workspace switch and write confirm", func(t *testing.T) {
		m.setTimedStatus("Temporary toast", 10*time.Second)
		m, _ = sendKey(m, keyRune('7'))
		if m.statusMsg != "" {
			t.Fatalf("expected switching workspace to clear transient statusMsg, got %q", m.statusMsg)
		}
		m.wbInput.SetText("SET tmp:k v1")
		m, _ = sendKey(m, keyCtrl('r'))
		if m.overlay != OverlayConfirmWrite {
			t.Fatalf("expected OverlayConfirmWrite, got %v", m.overlay)
		}
		m, _ = sendKey(m, keyRune('n'))
		if !strings.Contains(m.statusMsg, "cancelled") {
			t.Fatalf("expected cancelled toast, got %q", m.statusMsg)
		}
		m, _ = sendKey(m, keyCtrl('r'))
		var cmd tea.Cmd
		m, cmd = sendKey(m, keyRune('y'))
		if m.statusMsg != "" {
			t.Fatalf("expected confirming write with 'y' to clear previous cancelled toast, got %q", m.statusMsg)
		}
		if cmd != nil {
			m = runCmdToModel(m, cmd)
		}
	})

	t.Run("profile switch clears workbench input buffer", func(t *testing.T) {
		m.wbInput.SetText("STALE COMMAND")
		m, _ = sendKey(m, keyRune('P'))
		m, _ = sendKey(m, keyRune('k')) // select "prod"
		m, _ = sendKey(m, keyCode(tea.KeyEnter))
		if m.wbInput.Text() != "" {
			t.Fatalf("expected profile switch to clear Workbench input buffer, got %q", m.wbInput.Text())
		}
	})
	t.Cleanup(func() {
		if m.client != nil {
			_ = m.client.Close()
		}
	})
}

func TestPrefixInspectorTTLBucketsAndLargestKeys(t *testing.T) {
	m := NewModel(nil, ui.NewStyles(false), Options{DisableOSClipboard: true})
	m.activeView = ViewPrefixes
	m.prefixRep = &model.PrefixReport{
		Source:        "live",
		TotalDBKeys:   1200,
		SampledKeys:   1200,
		EstTotalBytes: 64 << 20,
		TTLBuckets: model.TTLBuckets{
			NoTTL:    200,
			Under5m:  600,
			Under1h:  150,
			Under24h: 100,
			Under7d:  100,
			Over7d:   50,
		},
		Prefixes: []model.PrefixStat{
			{Pattern: "sess:<uuid>", TopPrefix: "sess:*", DominantType: "string", EstBytes: 40 << 20, EstKeys: 800, SampledKeys: 800, SampledBytes: 40 << 20},
			{Pattern: "cold:<int>", TopPrefix: "cold:*", DominantType: "hash", EstBytes: 24 << 20, EstKeys: 400, SampledKeys: 400, SampledBytes: 24 << 20},
		},
		TopKeys: []model.BigKey{
			{Key: "sess:11111111-1111-1111-1111-111111111111\x1b[31m\u202e", Pattern: "sess:<uuid>", Type: "string", EstBytes: 12 << 20, PTTLMs: 120_000},
			{Key: "sess:22222222-2222-2222-2222-222222222222", Pattern: "sess:<uuid>", Type: "string", EstBytes: 8 << 20, PTTLMs: -1},
			{Key: "other:blob:1", Pattern: "other:blob:<int>", Type: "list", EstBytes: 4 << 20, PTTLMs: 3600_000},
		},
	}

	// Open inspector on first prefix ("sess:<uuid>") -> shows TTL Buckets + Largest Keys in Prefix.
	m.syncTableSelection(ViewPrefixes)
	m, _ = sendKey(m, keyCode(tea.KeySpace))
	if !m.inspectorOpen {
		t.Fatal("expected Space to open prefix inspector")
	}
	joined := strings.Join(m.inspectorLines, "\n")
	if strings.Contains(joined, "\x1b[") || strings.Contains(joined, "\u202e") {
		t.Fatalf("unsafe terminal escape leaked into prefix inspector lines: %q", joined)
	}
	for _, want := range []string{
		"TTL Buckets",
		"no-ttl 200",
		"<5m 600",
		"5m-1h 150",
		"1h-24h 100",
		"1d-7d 100",
		">7d 50",
		"Largest Keys in Prefix",
		"sess:11111111-1111-1111-1111-111111111111",
		"12.0 MB",
		"ttl=2m",
		"ttl=no-ttl",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("prefix inspector missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "other:blob:1") {
		t.Fatalf("prefix inspector should filter Largest Keys to selected prefix, got:\n%s", joined)
	}

	// Verify 80x24 and 132x38 viewport clamping with split and zoomed inspector.
	for _, sz := range [][2]int{{80, 24}, {132, 38}} {
		assertStrictViewport(t, "prefix-insp-split", m, sz[0], sz[1], true)
		m.inspectorZoom = true
		assertStrictViewport(t, "prefix-insp-zoom", m, sz[0], sz[1], true)
		m.inspectorZoom = false
	}

	// Move to second prefix ("cold:<int>") which has no matching TopKeys -> falls back to Largest Keys (Global).
	m, _ = sendKey(m, keyRune('j'))
	joinedGlobal := strings.Join(m.inspectorLines, "\n")
	for _, want := range []string{"TTL Buckets", "Largest Keys (Global)", "other:blob:1", "4.0 MB", "list", "ttl=1.0h"} {
		if !strings.Contains(joinedGlobal, want) {
			t.Fatalf("global fallback prefix inspector missing %q in:\n%s", want, joinedGlobal)
		}
	}
}

func TestLiveWindowDeltasAndHotKeysView(t *testing.T) {
	srv := startMockRESPServer(t)
	c := newTestClient(t, srv.addr, false, "")
	m := NewModel(c, ui.NewStyles(false), Options{
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})

	t.Run("config and acl metadata cached across polls", func(t *testing.T) {
		m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
		cmdsAfterFirst := srv.recordedCommands()
		cfgCalls1 := 0
		for _, cmd := range cmdsAfterFirst {
			if len(cmd) >= 2 && strings.EqualFold(cmd[0], "CONFIG") && strings.EqualFold(cmd[1], "GET") {
				cfgCalls1++
			}
		}
		if cfgCalls1 != 1 {
			t.Fatalf("expected 1 CONFIG GET on first poll, got %d", cfgCalls1)
		}
		m.fetchSeq++
		m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
		cfgCalls2 := 0
		for _, cmd := range srv.recordedCommands() {
			if len(cmd) >= 2 && strings.EqualFold(cmd[0], "CONFIG") && strings.EqualFold(cmd[1], "GET") {
				cfgCalls2++
			}
		}
		if cfgCalls2 != cfgCalls1 {
			t.Fatalf("expected CONFIG GET cached for 60s on second poll, got %d total calls", cfgCalls2)
		}
	})

	t.Run("live tick-over-tick deltas and primary-scoped clusterSummary", func(t *testing.T) {
		t0 := time.Now().Add(-2 * time.Second)
		t1 := time.Now()
		topo1 := &client.Topology{
			Mode: "cluster",
			Nodes: []client.NodeSnapshot{
				{
					Addr: "rep:6379", Role: "replica", TotalKeys: 500,
					Info: client.ServerInfo{
						UsedMemory: 100 << 20, InstantaneousOpsPerSec: 900, EvictedKeys: 30,
						TotalCommandsProcessed: 100, KeyspaceHits: 1000, KeyspaceMisses: 1000,
					},
				},
				{
					Addr: "pri:6379", Role: "primary", TotalKeys: 500,
					Info: client.ServerInfo{
						UsedMemory: 100 << 20, InstantaneousOpsPerSec: 1200, EvictedKeys: 5,
						TotalCommandsProcessed: 1000, KeyspaceHits: 5000, KeyspaceMisses: 500,
					},
				},
			},
		}
		m.doctorRep = nil
		m.topo = topo1
		sum := m.clusterSummary()
		if sum.TotalKeys != 500 || sum.UsedMemory != 100<<20 {
			t.Fatalf("clusterSummary double-counted replica before primary: keys=%d mem=%d", sum.TotalKeys, sum.UsedMemory)
		}
		if sum.OpsPerSec != 1200 || sum.EvictedKeys != 5 {
			t.Fatalf("clusterSummary should sum ops/evicted on primary only, got ops=%d evicted=%d", sum.OpsPerSec, sum.EvictedKeys)
		}
		// Hits/misses span all reachable nodes: (1000+5000)/(1000+1000+5000+500) = 6000/7500 = 80.0%.
		if sum.HitRatePct < 79.9 || sum.HitRatePct > 80.1 {
			t.Fatalf("clusterSummary hit rate should include all reachable nodes (80.0%%), got %.2f%%", sum.HitRatePct)
		}

		// Replica-only fallback when 0 primaries exist.
		m.topo = &client.Topology{
			Mode:  "standalone",
			Nodes: []client.NodeSnapshot{topo1.Nodes[0]},
		}
		repSum := m.clusterSummary()
		if repSum.OpsPerSec != 900 || repSum.EvictedKeys != 30 || repSum.TotalKeys != 500 {
			t.Fatalf("replica-only clusterSummary fallback mismatch: %+v", repSum)
		}

		m.topo = topo1
		m.prevPoll = pollDeltaBaseline{}
		m.liveStats = liveDeltaStats{}
		m.updateLiveDeltaStats(topo1, t0)
		topo2 := &client.Topology{
			Mode: "cluster",
			Nodes: []client.NodeSnapshot{
				{Addr: "rep:6379", Role: "replica", TotalKeys: 500, Info: client.ServerInfo{UsedMemory: 100 << 20, TotalCommandsProcessed: 200, KeyspaceHits: 1000, KeyspaceMisses: 1000}},
				{Addr: "pri:6379", Role: "primary", TotalKeys: 500, Info: client.ServerInfo{UsedMemory: 100 << 20, TotalCommandsProcessed: 3000, KeyspaceHits: 5900, KeyspaceMisses: 600}},
			},
		}
		m.updateLiveDeltaStats(topo2, t1)
		if !m.liveStats.valid || !m.liveStats.hitKnown {
			t.Fatalf("expected valid live window delta stats, got %+v", m.liveStats)
		}
		if m.liveStats.opsPerSec < 900 || m.liveStats.opsPerSec > 1100 {
			t.Fatalf("expected ~1000 ops/s window delta, got %d", m.liveStats.opsPerSec)
		}
		if m.liveStats.hitRatePct < 89.5 || m.liveStats.hitRatePct > 90.5 {
			t.Fatalf("expected ~90.0%% win-hit rate, got %.2f%%", m.liveStats.hitRatePct)
		}
		m.topo = topo2
		m.activeView = ViewTriage
		triageOut := m.View().Content
		if !strings.Contains(triageOut, "WIN-HIT: 90.0%") {
			t.Fatalf("expected WIN-HIT: 90.0%% in Triage view:\n%s", triageOut)
		}
	})

	t.Run("direct key inspection from prefix top keys", func(t *testing.T) {
		m.activeView = ViewPrefixes
		m.prefixRep = &model.PrefixReport{
			Source: "live",
			Prefixes: []model.PrefixStat{
				{Pattern: "cache:item:<int>", TopPrefix: "cache:item:*", DominantType: "string", EstBytes: 2048},
			},
			TopKeys: []model.BigKey{
				{Key: "cache:item:42", Pattern: "cache:item:<int>", Type: "string", EstBytes: 2048, PTTLMs: 60000},
			},
		}
		m.syncTableSelection(ViewPrefixes)
		var cmd tea.Cmd
		m, cmd = sendKey(m, keyCode(tea.KeyEnter))
		if m.activeView != ViewWorkbench || m.wbMode != WorkbenchInspect || cmd == nil {
			t.Fatalf("Enter on prefix with matching TopKey should immediately inspect in Workbench: view=%v mode=%v cmd=%v", m.activeView, m.wbMode, cmd != nil)
		}
		m = runCmdToModel(m, cmd)
		if m.wbLastInspect == nil || !m.wbLastInspect.Exists || m.wbLastInspect.Key != "cache:item:42" {
			t.Fatalf("expected direct key inspection result for cache:item:42, got %+v err=%q", m.wbLastInspect, m.wbLastErr)
		}
	})

	t.Run("preloaded command executes on first enter", func(t *testing.T) {
		m.setWorkbenchMode(WorkbenchCMD)
		m.wbEditing = false
		m.wbLastHeader = ""
		m.wbLastRESP = nil
		m.wbInput.SetText("PING")
		var cmd tea.Cmd
		m, cmd = sendKey(m, keyCode(tea.KeyEnter))
		if cmd == nil || m.wbEditing {
			t.Fatalf("first Enter on unexecuted preloaded command should run immediately: cmd=%v editing=%v", cmd != nil, m.wbEditing)
		}
		m = runCmdToModel(m, cmd)
		if m.wbLastRESP == nil {
			t.Fatalf("expected PING reply after first Enter, err=%q", m.wbLastErr)
		}
	})

	t.Run("hotkeys toggle and enter inspect", func(t *testing.T) {
		m, _ = sendKey(m, keyRune('2'))
		var cmd tea.Cmd
		m, cmd = sendKey(m, keyRune('H'))
		if !m.hotKeysMode || cmd == nil {
			t.Fatalf("expected H in 2:Prefixes to toggle hotKeysMode and run ProfileHotKeys, mode=%v cmd=%v", m.hotKeysMode, cmd != nil)
		}
		m = runCmdToModel(m, cmd)
		if m.hotKeysRep == nil || len(m.hotKeysRep.Keys) == 0 {
			t.Fatalf("expected hotKeysRep populated, err=%q", m.errMsg)
		}
		hkView := m.View().Content
		if !strings.Contains(hkView, "HOT KEYS") || !strings.Contains(hkView, "H prefixes") {
			t.Fatalf("expected Hot Keys view rendering:\n%s", hkView)
		}
		m, cmd = sendKey(m, keyCode(tea.KeyEnter))
		if m.activeView != ViewWorkbench || m.wbMode != WorkbenchInspect || cmd == nil {
			t.Fatalf("Enter on Hot Key should inspect in Workbench: view=%v mode=%v", m.activeView, m.wbMode)
		}
		m = runCmdToModel(m, cmd)
		if m.wbLastInspect == nil {
			t.Fatalf("expected Hot Key inspection result, err=%q", m.wbLastErr)
		}
	})

	t.Run("quit cancels poll context", func(t *testing.T) {
		pollCtx := m.pollCtx
		_, _ = sendKey(m, keyRune('q'))
		if pollCtx.Err() == nil {
			t.Fatal("expected q to cancel pollCtx")
		}
	})
}

func TestBackgroundClientsPollingThrottling(t *testing.T) {
	srv := startMockRESPServer(t)
	c := newTestClient(t, srv.addr, false, "")
	m := NewModel(c, ui.NewStyles(false), Options{
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})

	countClientList := func() int {
		n := 0
		for _, cmd := range srv.recordedCommands() {
			if len(cmd) >= 2 && strings.EqualFold(cmd[0], "CLIENT") && strings.EqualFold(cmd[1], "LIST") {
				n++
			}
		}
		return n
	}

	// Initial load fetches CLIENT LIST once.
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
	if got := countClientList(); got != 1 {
		t.Fatalf("expected 1 CLIENT LIST on initial load, got %d", got)
	}
	if m.clientsFetchedAt.IsZero() || len(m.clients) == 0 {
		t.Fatalf("expected clients cached with non-zero timestamp")
	}

	// Second background poll within 30s on 1:Triage skips CLIENT LIST and reuses cached clients.
	m.fetchSeq++
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
	if got := countClientList(); got != 1 {
		t.Fatalf("expected background poll on 1:Triage within 30s to skip CLIENT LIST, got %d calls", got)
	}
	if len(m.clients) == 0 {
		t.Fatal("expected cached clients preserved across throttled poll")
	}

	// Manual 'r' refresh forces CLIENT LIST even within 30s.
	var cmd tea.Cmd
	m, cmd = sendKey(m, keyRune('r'))
	m = runCmdToModel(m, cmd)
	if got := countClientList(); got != 2 {
		t.Fatalf("expected manual 'r' refresh to run CLIENT LIST, got %d calls", got)
	}

	// Switching to 6:Clients with fresh (<5s) cache does not trigger extra fetch.
	m, cmd = sendKey(m, keyRune('6'))
	if cmd != nil {
		t.Fatal("expected no extra CLIENT LIST fetch when switching to 6:Clients with fresh cache")
	}

	// On 6:Clients, every background poll refreshes CLIENT LIST.
	m.fetchSeq++
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
	if got := countClientList(); got != 3 {
		t.Fatalf("expected 6:Clients tick to refresh CLIENT LIST, got %d calls", got)
	}

	// Switching back to 1:Triage, aging cache > 5s, then switching to 6:Clients triggers fetchClientsCmd.
	m, _ = sendKey(m, keyRune('1'))
	m.clientsFetchedAt = time.Now().Add(-6 * time.Second)
	m, cmd = sendKey(m, keyRune('6'))
	if cmd == nil {
		t.Fatal("expected switching to 6:Clients with >5s stale cache to trigger fresh clients fetch")
	}
	m = runCmdToModel(m, cmd)
	if got := countClientList(); got != 4 {
		t.Fatalf("expected stale switch to 6:Clients to run CLIENT LIST, got %d calls", got)
	}

	// On 1:Triage, once cache is >= 30s old, background poll refreshes CLIENT LIST again.
	m, _ = sendKey(m, keyRune('1'))
	m.clientsFetchedAt = time.Now().Add(-31 * time.Second)
	m.fetchSeq++
	m = runCmdToModel(m, m.fetchClusterCmd(m.fetchSeq))
	if got := countClientList(); got != 5 {
		t.Fatalf("expected background poll after 30s to refresh CLIENT LIST, got %d calls", got)
	}
}

func TestSaveWorkbenchHistoryPreservesSymlink(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real-history.jsonl")
	linkPath := filepath.Join(dir, "history-link.jsonl")
	if err := os.WriteFile(realPath, nil, 0o600); err != nil {
		t.Fatalf("write target file: %v", err)
	}
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("symlink creation unavailable in this environment: %v", err)
	}

	entries := []wbHistoryEntry{{Mode: "CMD", Command: "PING"}}
	if err := saveWorkbenchHistory(linkPath, entries); err != nil {
		t.Fatalf("saveWorkbenchHistory through symlink: %v", err)
	}

	fi, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatalf("lstat symlink: %v", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("saveWorkbenchHistory replaced symlink instead of preserving it")
	}
	data, err := os.ReadFile(realPath)
	if err != nil {
		t.Fatalf("read symlink target: %v", err)
	}
	if !strings.Contains(string(data), `"command":"PING"`) {
		t.Fatalf("unexpected history content in symlink target: %q", string(data))
	}
}

func TestProfileSwitchEnvIsolationFilterResetAndPollCancellation(t *testing.T) {
	srvA := startMockRESPServer(t)
	srvB := startMockRESPServer(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	err := config.Save(cfgPath, &config.File{
		ActiveProfile: "staging",
		Profiles: map[string]config.Profile{
			"staging": {
				URL: "valkey://" + srvA.addr,
			},
			"prod": {
				URL:         "valkey://" + srvB.addr,
				PasswordEnv: "PROD_PROFILE_PASS",
			},
			"redispass": {
				URL:         "valkey://" + srvB.addr,
				PasswordEnv: "REDIS_PASSWORD",
			},
		},
	})
	if err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// Ambient URL and password env vars must NOT hijack profile switch target or leak wrong password.
	t.Setenv("REDIS_URL", "redis://127.0.0.1:1")
	t.Setenv("VALKEY_URL", "valkey://127.0.0.1:2")
	t.Setenv("KEYSTAT_URL", "valkey://127.0.0.1:3")
	t.Setenv("REDISCLI_AUTH", "ambient-wrong-auth")
	t.Setenv("KEYSTAT_PASSWORD", "ambient-wrong-ks")
	t.Setenv("VALKEY_PASSWORD", "ambient-wrong-vk")
	t.Setenv("REDIS_PASSWORD", "ambient-redis-pw")
	t.Setenv("PROD_PROFILE_PASS", "real-prod-secret")

	c := newTestClient(t, srvA.addr, true, "")
	m := NewModel(c, ui.NewStyles(false), Options{
		ConfigPath:         cfgPath,
		ProfileName:        "staging",
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})
	m.filters[ViewPrefixes] = "stale-prefix-filter"
	m.filters[ViewClients] = "stale-client-filter"
	oldPollCtx := m.pollCtx

	m, cmd := m.switchToProfile("prod")
	if cmd == nil {
		t.Fatal("expected refresh command after profile switch")
	}
	if m.errMsg != "" {
		t.Fatalf("unexpected profile switch error: %s", m.errMsg)
	}
	if m.client == nil || m.client.Target() == nil {
		t.Fatal("expected resolved client after profile switch")
	}
	if m.client.Target().Addr != srvB.addr {
		t.Fatalf("ambient *_URL hijacked profile switch: got addr %q, want %q", m.client.Target().Addr, srvB.addr)
	}
	if m.client.Target().Password != "real-prod-secret" {
		t.Fatalf("ambient password env hijacked profile password: got %q, want %q", m.client.Target().Password, "real-prod-secret")
	}
	if len(m.filters) != 0 {
		t.Fatalf("expected per-view filters cleared on profile switch, got %+v", m.filters)
	}
	select {
	case <-oldPollCtx.Done():
	default:
		t.Fatal("expected previous profile poll context to be cancelled on profile switch")
	}
	if m.pollCtx == nil || m.pollCtx.Err() != nil {
		t.Fatal("expected fresh active poll context after profile switch")
	}

	// Profile whose password_env explicitly references REDIS_PASSWORD still receives it.
	m, _ = m.switchToProfile("redispass")
	if m.errMsg != "" || m.client == nil || m.client.Target() == nil {
		t.Fatalf("switchToProfile(redispass) failed: %q", m.errMsg)
	}
	if m.client.Target().Addr != srvB.addr {
		t.Fatalf("redispass target addr = %q, want %q", m.client.Target().Addr, srvB.addr)
	}
	if m.client.Target().Password != "ambient-redis-pw" {
		t.Fatalf("expected explicit password_env=REDIS_PASSWORD to resolve, got %q", m.client.Target().Password)
	}
}
