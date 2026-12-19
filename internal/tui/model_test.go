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
		_, _ = w.WriteString("*2\r\n$16\r\nmaxmemory-policy\r\n$10\r\nallkeys-lru\r\n")
	case "ACL":
		_, _ = w.WriteString("*1\r\n$28\r\nuser default on >secret ~* +@all\r\n")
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
	if len(m.streams) == 0 {
		t.Fatal("expected discovered streams")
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
	// Add a dominant no-TTL prefix so MISSING_TTL_DOMINANT_PREFIX merges into Triage.
	m.prefixRep = &model.PrefixReport{
		Prefixes: []model.PrefixStat{
			{Pattern: "sess:v2:<uuid>", TopPrefix: "sess:v2:*", DominantType: "string", EstBytes: 4 << 20, NoTTLPct: 100.0, EstKeys: 1000},
		},
	}

	findings := m.activeFindings()
	hasMissingTTL := false
	for _, f := range findings {
		if f.Code == "MISSING_TTL_DOMINANT_PREFIX" {
			hasMissingTTL = true
		}
	}
	if !hasMissingTTL {
		t.Fatalf("expected MISSING_TTL_DOMINANT_PREFIX merged into Triage findings, got %+v", findings)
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

	// Switch to 4:Streams and open split inspector with Space.
	m, _ = sendKey(m, keyRune('4'))
	var cmd tea.Cmd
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
	if !m.wrapLines {
		t.Fatal("expected w to toggle wrapLines")
	}
	_ = m.View()

	// Esc steps out of zoom -> focus -> closed.
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	if m.inspectorZoom {
		t.Fatal("expected first Esc to exit zoom")
	}
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	if m.inspectorFocused {
		t.Fatal("expected second Esc to unfocus inspector")
	}
	m, _ = sendKey(m, keyCode(tea.KeyEscape))
	if m.inspectorOpen {
		t.Fatal("expected third Esc to close inspector")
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

	// 1) [RO] mode blocks mutating command without sending over wire.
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

	// 2) [RW] mode pops OverlayConfirmWrite, executes on y, and persists redacted history.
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
	mRW.appendWorkbenchHistory(WorkbenchCMD, formatRedactedCommand([]string{"AUTH", "supersecretpw"}))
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

	// Test INSPECT mode ('m') + JSON toggle ('J') + Up/Down history navigation.
	mRW, _ = sendKey(mRW, keyRune('m'))
	if mRW.wbMode != WorkbenchInspect {
		t.Fatalf("expected WorkbenchInspect mode after 'm', got %v", mRW.wbMode)
	}
	mRW, _ = sendKey(mRW, keyRune('i'))
	mRW, _ = sendKey(mRW, keyCode(tea.KeyUp))
	if mRW.wbInput.Text() == "" {
		t.Fatal("expected Up arrow to recall previous history entry")
	}
	mRW.wbInput.SetText("cache:item:42")
	mRW, cmd = sendKey(mRW, keyCode(tea.KeyEnter))
	mRW = runCmdToModel(mRW, cmd)
	if mRW.wbLastInspect == nil || !mRW.wbLastInspect.Exists {
		t.Fatalf("expected InspectKey result for cache:item:42, err=%q", mRW.wbLastErr)
	}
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
	if !strings.Contains(m.lastYanked, "-h 127.0.0.1") || !strings.Contains(m.lastYanked, "-n 2") {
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

func TestYankSortOverlaysAndNavigationCoverage(t *testing.T) {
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

	// 1) CMD reply redaction via client.RedactReply before RESPText & JSON.
	m.wbMode = WorkbenchCMD
	m.wbInput.SetText("GET secret:token")
	m, cmd := sendKey(m, keyCtrl('r'))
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

	// 2) INSPECT header & result command redact embedded tokens in key names.
	m.setWorkbenchMode(WorkbenchInspect)
	keyWithTok := "sess:" + secretTok
	m.wbInput.SetText(keyWithTok)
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

	// 3) :ro calls client.DisableWrite() in addition to setting m.readOnly.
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

	// 4) UTF-8 safe rune decoding in engineVersionModeTag.
	m.doctorRep = &doctor.Report{
		Summary: doctor.Summary{Engine: "éclair", Version: "1.0", Mode: "standalone"},
	}
	if got := m.engineVersionModeTag(); got != "Éclair 1.0 standalone" {
		t.Fatalf("engineVersionModeTag() = %q, want %q", got, "Éclair 1.0 standalone")
	}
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
	if !strings.Contains(m.lastYanked, "TYPE 'key $(id):[REDACTED]'") {
		t.Fatalf("expected quoted redacted TYPE command, got: %q", m.lastYanked)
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

	// 1) Workbench output scroll clamping.
	m.activeView = ViewWorkbench
	lines := make([]string, 40)
	for i := range lines {
		lines[i] = fmt.Sprintf(" output line %02d", i+1)
	}
	m.wbOutputLines = lines
	wantMaxWB := m.wbMaxScroll()
	if wantMaxWB <= 0 || wantMaxWB >= len(lines) {
		t.Fatalf("unexpected wbMaxScroll=%d for %d lines", wantMaxWB, len(lines))
	}

	m, _ = sendKey(m, keyRune('G'))
	if m.wbScroll != wantMaxWB {
		t.Fatalf("after G: wbScroll=%d, want %d", m.wbScroll, wantMaxWB)
	}
	// Further down presses stay clamped.
	m, _ = sendKey(m, keyRune('j'))
	m, _ = sendKey(m, keyCode(tea.KeyPgDown))
	m, _ = sendKey(m, keyCtrl('d'))
	m, _ = sendKey(m, keyRune(']'))
	if m.wbScroll != wantMaxWB {
		t.Fatalf("after down keys at bottom: wbScroll=%d, want %d", m.wbScroll, wantMaxWB)
	}
	// A single k immediately scrolls up 1 line.
	m, _ = sendKey(m, keyRune('k'))
	if m.wbScroll != wantMaxWB-1 {
		t.Fatalf("single k after G: wbScroll=%d, want %d", m.wbScroll, wantMaxWB-1)
	}

	// 2) Focused Split Inspector scroll clamping.
	m.activeView = ViewTriage
	m.inspectorOpen = true
	m.inspectorFocused = true
	m.inspectorLines = lines
	wantMaxInsp := m.inspectorMaxScroll()
	m, _ = sendKey(m, keyRune('G'))
	if m.inspectorScroll != wantMaxInsp {
		t.Fatalf("inspector G: scroll=%d, want %d", m.inspectorScroll, wantMaxInsp)
	}
	m, _ = sendKey(m, keyRune('j'))
	m, _ = sendKey(m, keyRune(']'))
	if m.inspectorScroll != wantMaxInsp {
		t.Fatalf("inspector down at bottom: scroll=%d, want %d", m.inspectorScroll, wantMaxInsp)
	}
	m, _ = sendKey(m, keyRune('k'))
	if m.inspectorScroll != wantMaxInsp-1 {
		t.Fatalf("inspector single k after G: scroll=%d, want %d", m.inspectorScroll, wantMaxInsp-1)
	}

	// 3) Help overlay scroll clamping.
	m.inspectorOpen = false
	m.inspectorFocused = false
	m, _ = sendKey(m, keyRune('?'))
	wantMaxHelp := m.helpMaxScroll()
	m, _ = sendKey(m, keyRune('G'))
	if m.helpScroll != wantMaxHelp {
		t.Fatalf("help G: scroll=%d, want %d", m.helpScroll, wantMaxHelp)
	}
	m, _ = sendKey(m, keyRune('j'))
	m, _ = sendKey(m, keyRune(']'))
	if m.helpScroll != wantMaxHelp {
		t.Fatalf("help down at bottom: scroll=%d, want %d", m.helpScroll, wantMaxHelp)
	}
	if wantMaxHelp > 0 {
		m, _ = sendKey(m, keyRune('k'))
		if m.helpScroll != wantMaxHelp-1 {
			t.Fatalf("help single k after G: scroll=%d, want %d", m.helpScroll, wantMaxHelp-1)
		}
	}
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
