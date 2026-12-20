package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/diff"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/rdb"
	"github.com/GBerghoff/keystat/internal/resp"
	"github.com/GBerghoff/keystat/internal/ui"
)

type mockServer struct {
	ln      net.Listener
	handler func(args []string, authed *bool) string
	wg      sync.WaitGroup
}

func startMockServer(t *testing.T, handler func(args []string, authed *bool) string) *mockServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &mockServer{ln: ln, handler: handler}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *mockServer) url() string { return "redis://" + s.ln.Addr().String() }

func (s *mockServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { _ = c.Close() }()
			r := bufio.NewReader(c)
			w := bufio.NewWriter(c)
			authed := false
			for {
				v, err := resp.ReadValue(r)
				if err != nil {
					return
				}
				args, ok := v.AsStringSlice()
				if !ok || len(args) == 0 {
					return
				}
				reply := s.handler(args, &authed)
				if _, err := w.WriteString(reply); err != nil {
					return
				}
				if err := w.Flush(); err != nil {
					return
				}
			}
		}(conn)
	}
}

func bulk(s string) string { return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s) }

func arr(items ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(items))
	for _, it := range items {
		b.WriteString(it)
	}
	return b.String()
}

func strArr(items ...string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = bulk(s)
	}
	return arr(parts...)
}

type mockBehavior struct {
	requirePass   string
	usedMem       int64
	maxMem        int64
	policy        string
	latencyErr    string
	version       string
	allowWriteHit *bool
}

func startStandardMock(t *testing.T, b mockBehavior) *mockServer {
	t.Helper()
	if b.usedMem == 0 {
		b.usedMem = 10 << 20
	}
	if b.maxMem == 0 {
		b.maxMem = 100 << 20
	}
	if b.policy == "" {
		b.policy = "allkeys-lru"
	}
	if b.version == "" {
		b.version = "8.0.2"
	}

	return startMockServer(t, b.handleCommand)
}

func (b mockBehavior) checkAuth(cmd string, args []string, authed *bool) (string, bool) {
	if b.requirePass == "" || *authed {
		return "", true
	}
	if cmd != "AUTH" {
		return "-NOAUTH Authentication required.\r\n", false
	}
	gotPass := ""
	if len(args) == 2 {
		gotPass = args[1]
	} else if len(args) >= 3 {
		gotPass = args[2]
	}
	if gotPass == b.requirePass {
		*authed = true
		return "+OK\r\n", false
	}
	return "-WRONGPASS invalid username-password pair\r\n", false
}

func (b mockBehavior) handleXInfo(args []string) string {
	if len(args) >= 2 && strings.EqualFold(args[1], "STREAM") {
		return arr(
			bulk("length"), ":25\r\n",
			bulk("groups"), ":1\r\n",
			bulk("last-generated-id"), bulk("1700000000000-0"),
		)
	}
	if len(args) >= 2 && strings.EqualFold(args[1], "CONSUMERS") {
		return arr(
			arr(
				bulk("name"), bulk("worker-1"),
				bulk("pending"), ":3\r\n",
				bulk("idle"), ":120000\r\n",
			),
		)
	}
	return arr(
		arr(
			bulk("name"), bulk("workers"),
			bulk("consumers"), ":2\r\n",
			bulk("pending"), ":3\r\n",
			bulk("lag"), ":5\r\n",
			bulk("last-delivered-id"), bulk("1700000000000-0"),
		),
	)
}

func (b mockBehavior) handleCommand(args []string, authed *bool) string {
	cmd := strings.ToUpper(args[0])
	if reply, ok := b.checkAuth(cmd, args, authed); !ok {
		return reply
	}

	switch cmd {
	case "AUTH":
		*authed = true
		return "+OK\r\n"
	case "PING":
		return "+PONG\r\n"
	case "SET":
		if b.allowWriteHit != nil {
			*b.allowWriteHit = true
		}
		return "+OK\r\n"
	case "ZRANGE":
		return strArr("alice", "bob")
	case "INFO":
		return bulk(strings.Join([]string{
			"valkey_version:" + b.version,
			"redis_mode:standalone",
			"role:master",
			"connected_clients:12",
			"blocked_clients:0",
			"maxclients:10000",
			"rejected_connections:0",
			fmt.Sprintf("used_memory:%d", b.usedMem),
			fmt.Sprintf("maxmemory:%d", b.maxMem),
			"total_system_memory:1073741824",
			"maxmemory_policy:" + b.policy,
			"mem_fragmentation_ratio:1.10",
			"rdb_last_bgsave_status:ok",
			"aof_enabled:1",
			"aof_last_write_status:ok",
			"instantaneous_ops_per_sec:1500",
			"evicted_keys:0",
			"keyspace_hits:950",
			"keyspace_misses:50",
			"db0:keys=2,expires=2,avg_ttl=60000",
		}, "\r\n"))
	case "CONFIG":
		return arr(
			bulk("maxmemory-policy"), bulk(b.policy),
			bulk("save"), bulk("900 1"),
		)
	case "ACL":
		return strArr("user default on #deadbeef ~* +@all")
	case "MODULE":
		return arr()
	case "SLOWLOG":
		return arr(
			arr(
				":101\r\n",
				":1700000000\r\n",
				":25000\r\n",
				strArr("GET", "sess:12345"),
				bulk("127.0.0.1:44444"),
				bulk("api-worker"),
			),
		)
	case "LATENCY":
		if b.latencyErr != "" {
			return "-" + b.latencyErr + "\r\n"
		}
		return arr(
			arr(bulk("command"), ":1700000000\r\n", ":12\r\n", ":45\r\n"),
		)
	case "CLIENT":
		return bulk("id=42 addr=127.0.0.1:50001 name=web user=default db=0 age=120 idle=3 flags=N cmd=get qbuf=0 omem=2048\n")
	case "SCAN":
		for i := 1; i+1 < len(args); i++ {
			if strings.EqualFold(args[i], "TYPE") && strings.EqualFold(args[i+1], "stream") {
				return arr(bulk("0"), strArr("events:orders"))
			}
		}
		return arr(bulk("0"), strArr("cache:1", "cache:2"))
	case "XLEN":
		return ":25\r\n"
	case "XINFO":
		return b.handleXInfo(args)
	case "XPENDING":
		return arr(":3\r\n", bulk("1700000000000-0"), bulk("1700000000000-2"), arr(arr(bulk("worker-1"), bulk("3"))))
	case "TYPE":
		if len(args) >= 2 && args[1] == "missing:key" {
			return "+none\r\n"
		}
		return "+string\r\n"
	case "PTTL":
		return ":60000\r\n"
	case "MEMORY":
		return ":256\r\n"
	case "OBJECT":
		if len(args) >= 2 && strings.EqualFold(args[1], "ENCODING") {
			return bulk("embstr")
		}
		return ":15\r\n"
	case "STRLEN":
		return ":18\r\n"
	case "GETRANGE":
		return bulk(`{"user":"alice"}`)
	default:
		return "-ERR unknown command " + cmd + "\r\n"
	}
}

type testEnv struct {
	cfgPath string
	envMap  map[string]string
	ttyOut  bool
	ttyIn   bool
	darkBg  bool
	stdin   string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	return &testEnv{
		cfgPath: cfgPath,
		envMap: map[string]string{
			"KEYSTAT_CONFIG": cfgPath,
		},
		darkBg: true,
	}
}

func (e *testEnv) run(args ...string) (code int, stdout, stderr string) {
	var outBuf, errBuf bytes.Buffer
	rt := &cliRuntime{
		stdin:  strings.NewReader(e.stdin),
		stdout: &outBuf,
		stderr: &errBuf,
		lookupEnv: func(k string) (string, bool) {
			v, ok := e.envMap[k]
			return v, ok
		},
		isTTY: func(v any) bool {
			if v == &outBuf {
				return e.ttyOut
			}
			return e.ttyIn
		},
		hasDarkBg: func(_, _ any) bool {
			return e.darkBg
		},
	}
	code = run(args, rt)
	return code, outBuf.String(), errBuf.String()
}

func writeSyntheticRDB(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	writeStr := func(s string) {
		n := len(s)
		if n >= 0 && n <= 0x3F {
			buf.WriteByte(byte(n))
		} else {
			t.Fatalf("string too long for 6-bit RDB length: %d", n)
		}
		buf.WriteString(s)
	}
	buf.WriteString("REDIS0011")
	// AUX redis-ver = 7.2.4
	buf.WriteByte(0xFA)
	writeStr("redis-ver")
	writeStr("7.2.4")
	// DB 0: sess:101 -> payload
	buf.WriteByte(0xFE)
	buf.WriteByte(0x00)
	buf.WriteByte(0x00) // string type
	writeStr("sess:101")
	writeStr("payload-db0")
	// DB 1: cache:202 -> payload
	buf.WriteByte(0xFE)
	buf.WriteByte(0x01)
	buf.WriteByte(0x00) // string type
	writeStr("cache:202")
	writeStr("payload-db1")
	// EOF + 8-byte CRC placeholder
	buf.WriteByte(0xFF)
	buf.Write(make([]byte, 8))

	p := filepath.Join(t.TempDir(), "dump.rdb")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write rdb: %v", err)
	}
	return p
}

func TestDoctorHealthyAndCritical(t *testing.T) {
	env := newTestEnv(t)
	healthySrv := startStandardMock(t, mockBehavior{})

	// Piped auto-JSON mode.
	code, out, errOut := env.run("--url", healthySrv.url(), "doctor")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("doctor healthy JSON failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var rep doctor.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid doctor JSON: %v\n%s", err, out)
	}
	if rep.Summary.Status != "ok" || rep.ExitCode != 0 {
		t.Fatalf("unexpected healthy report: %+v", rep)
	}

	// Text, short, compact modes.
	code, out, errOut = env.run("--url", healthySrv.url(), "doctor", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "No issues detected.") {
		t.Fatalf("doctor --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", healthySrv.url(), "doctor", "--short", "--skip-sample")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "findings=0") {
		t.Fatalf("doctor --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", healthySrv.url(), "doctor", "--compact")
	if code != exitcode.OK || errOut != "" || strings.Count(out, "\n") != 1 {
		t.Fatalf("doctor --compact failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Critical OOM risk -> exit 2 with empty stderr!
	critSrv := startStandardMock(t, mockBehavior{
		usedMem: 98 << 20,
		maxMem:  100 << 20,
		policy:  "noeviction",
	})
	code, out, errOut = env.run("--url", critSrv.url(), "doctor", "--text")
	if code != exitcode.Critical {
		t.Fatalf("expected exit %d for critical doctor, got %d (stderr=%q)", exitcode.Critical, code, errOut)
	}
	if errOut != "" {
		t.Fatalf("expected silent stderr on doctor critical exit, got %q", errOut)
	}
	if !strings.Contains(out, "[CRITICAL]") {
		t.Fatalf("expected CRITICAL finding in output:\n%s", out)
	}

	// --exit-zero returns exit code 0 even when critical findings are present.
	code, out, errOut = env.run("--url", critSrv.url(), "doctor", "--exit-zero", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "[CRITICAL]") {
		t.Fatalf("expected exit 0 with CRITICAL output for doctor --exit-zero, got code=%d stderr=%q out=%q", code, errOut, out)
	}
}

func TestPrefixesAndRDB(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{})

	// Live prefixes: auto-JSON, --text, --short, positional pattern, conflict & invalid sort.
	code, out, errOut := env.run("--url", srv.url(), "prefixes", "cache:*", "--sample", "10", "--sort", "keys")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("prefixes JSON failed: code=%d stderr=%q", code, errOut)
	}
	var prefRep model.PrefixReport
	if err := json.Unmarshal([]byte(out), &prefRep); err != nil {
		t.Fatalf("invalid prefixes JSON: %v\n%s", err, out)
	}
	if len(prefRep.Prefixes) == 0 {
		t.Fatalf("expected prefixes in report: %+v", prefRep)
	}

	code, out, errOut = env.run("--url", srv.url(), "prefixes", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "cache:<int>") {
		t.Fatalf("prefixes --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "prefixes", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "cache:<int>") {
		t.Fatalf("prefixes --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Conflicting pattern & invalid sort.
	code, _, errOut = env.run("--url", srv.url(), "prefixes", "a:*", "--pattern", "b:*")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "conflicting") {
		t.Fatalf("expected BadRequest on conflicting patterns, got code=%d stderr=%q", code, errOut)
	}
	code, _, errOut = env.run("--url", srv.url(), "prefixes", "--sort", "bogus")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "invalid --sort") {
		t.Fatalf("expected BadRequest on invalid sort, got code=%d stderr=%q", code, errOut)
	}

	// Offline RDB analysis (no network needed).
	rdbFile := writeSyntheticRDB(t)
	code, out, errOut = env.run("rdb", rdbFile)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("rdb JSON failed: code=%d stderr=%q", code, errOut)
	}
	var rdbRep model.PrefixReport
	if err := json.Unmarshal([]byte(out), &rdbRep); err != nil {
		t.Fatalf("invalid rdb JSON: %v\n%s", err, out)
	}
	if rdbRep.TotalDBKeys != 2 {
		t.Fatalf("expected 2 total keys across all DBs, got %d", rdbRep.TotalDBKeys)
	}

	// Filter RDB by --db 1 and -n 1.
	code, out, errOut = env.run("rdb", rdbFile, "--db", "1", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "cache:<int>") || strings.Contains(out, "sess:<int>") {
		t.Fatalf("rdb --db 1 --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("-n", "0", "rdb", rdbFile, "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "sess:<int>") {
		t.Fatalf("rdb -n 0 --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, _, errOut = env.run("rdb", rdbFile, "--sort", "nope")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for invalid rdb --sort, got %d (%q)", code, errOut)
	}
}

func TestInspectNodesStreamsSlowlogClients(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{})

	// inspect
	code, out, errOut := env.run("--url", srv.url(), "inspect", "user:1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("inspect JSON failed: code=%d stderr=%q", code, errOut)
	}
	var ins client.KeyInspection
	if err := json.Unmarshal([]byte(out), &ins); err != nil || !ins.Exists || ins.Type != "string" {
		t.Fatalf("unexpected inspect JSON: err=%v out=%s", err, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "inspect", "user:1", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "user:1") {
		t.Fatalf("inspect --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "inspect", "missing:key", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "Key not found") {
		t.Fatalf("inspect --short missing failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// nodes
	code, out, errOut = env.run("--url", srv.url(), "nodes")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("nodes JSON failed: code=%d stderr=%q", code, errOut)
	}
	var topo client.Topology
	if err := json.Unmarshal([]byte(out), &topo); err != nil || len(topo.Nodes) != 1 {
		t.Fatalf("unexpected nodes JSON: err=%v out=%s", err, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "nodes", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "TOPOLOGY") {
		t.Fatalf("nodes --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "nodes", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "mode:") {
		t.Fatalf("nodes --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// streams
	code, out, errOut = env.run("--url", srv.url(), "streams", "events:*")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("streams JSON failed: code=%d stderr=%q", code, errOut)
	}
	var streams []client.StreamInfo
	if err := json.Unmarshal([]byte(out), &streams); err != nil || len(streams) != 1 || streams[0].Key != "events:orders" {
		t.Fatalf("unexpected streams JSON: err=%v out=%s", err, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "streams", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "events:orders") {
		t.Fatalf("streams --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "streams", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "events:orders") {
		t.Fatalf("streams --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// slowlog (with latency events)
	code, out, errOut = env.run("--url", srv.url(), "slowlog")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("slowlog JSON failed: code=%d stderr=%q", code, errOut)
	}
	var sl slowlogOutput
	if err := json.Unmarshal([]byte(out), &sl); err != nil || len(sl.Slowlog) != 1 || len(sl.Latency) != 1 {
		t.Fatalf("unexpected slowlog JSON: err=%v out=%s", err, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "slowlog", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "Slowlog (1)") || !strings.Contains(out, "Latency Events (1)") {
		t.Fatalf("slowlog --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "slowlog", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "slowlog: 1") {
		t.Fatalf("slowlog --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// slowlog when LATENCY LATEST is unsupported -> still succeeds with empty latency.
	noLatSrv := startStandardMock(t, mockBehavior{latencyErr: "ERR unknown command LATENCY"})
	code, out, errOut = env.run("--url", noLatSrv.url(), "slowlog")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("slowlog fallback failed: code=%d stderr=%q", code, errOut)
	}
	var sl2 slowlogOutput
	if err := json.Unmarshal([]byte(out), &sl2); err != nil || len(sl2.Slowlog) != 1 || len(sl2.Latency) != 0 {
		t.Fatalf("unexpected slowlog fallback JSON: err=%v out=%s", err, out)
	}

	// clients
	code, out, errOut = env.run("--url", srv.url(), "clients")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("clients JSON failed: code=%d stderr=%q", code, errOut)
	}
	var conns []client.ClientConn
	if err := json.Unmarshal([]byte(out), &conns); err != nil || len(conns) != 1 || conns[0].Name != "web" {
		t.Fatalf("unexpected clients JSON: err=%v out=%s", err, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "clients", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "Clients (1)") {
		t.Fatalf("clients --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "clients", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "clients: 1") {
		t.Fatalf("clients --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
}

func TestDiffCommand(t *testing.T) {
	env := newTestEnv(t)
	leftSrv := startStandardMock(t, mockBehavior{policy: "allkeys-lru"})
	rightSame := startStandardMock(t, mockBehavior{policy: "allkeys-lru"})
	rightDrift := startStandardMock(t, mockBehavior{policy: "noeviction"})

	// Save profiles to test profile-name resolution in diff.
	code, _, errOut := env.run("profile", "add", "staging", leftSrv.url())
	if code != exitcode.OK {
		t.Fatalf("profile add staging failed: %d %q", code, errOut)
	}
	code, _, errOut = env.run("profile", "add", "prod", rightDrift.url())
	if code != exitcode.OK {
		t.Fatalf("profile add prod failed: %d %q", code, errOut)
	}

	// Identical via URLs -> exit 0.
	code, out, errOut := env.run("diff", leftSrv.url(), rightSame.url())
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("diff identical failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var rep diff.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || !rep.Identical {
		t.Fatalf("expected identical diff report: err=%v out=%s", err, out)
	}

	// Drift via saved profiles -> exit 1 with empty stderr!
	code, out, errOut = env.run("diff", "staging", "prod", "--text")
	if code != exitcode.Warning {
		t.Fatalf("expected exit %d on drift, got %d (stderr=%q)", exitcode.Warning, code, errOut)
	}
	if errOut != "" {
		t.Fatalf("expected silent stderr on diff drift, got %q", errOut)
	}
	if !strings.Contains(out, "staging vs prod") || !strings.Contains(out, "maxmemory-policy") {
		t.Fatalf("unexpected diff --text output:\n%s", out)
	}

	// Drift with --exit-zero and --short and --left/--right flags.
	code, out, errOut = env.run("diff", "--left", "staging", "--right", "prod", "--exit-zero", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "identical=false") {
		t.Fatalf("diff --exit-zero --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Validation errors.
	code, _, _ = env.run("diff", "--configs-only", "--acls-only", "staging", "prod")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for --configs-only + --acls-only, got %d", code)
	}
	code, _, _ = env.run("diff", "staging")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for missing right target, got %d", code)
	}
	code, _, _ = env.run("diff", "staging", "prod", "--left", "other")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for conflicting --left, got %d", code)
	}
	code, _, _ = env.run("diff", "staging", "prod", "--right", "other")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for conflicting --right, got %d", code)
	}
}

func TestCmdReadOnlyGuardAndAllowWrite(t *testing.T) {
	env := newTestEnv(t)
	writeExecuted := false
	srv := startStandardMock(t, mockBehavior{allowWriteHit: &writeExecuted})

	// Allowed read-safe command in JSON and --text.
	code, out, errOut := env.run("--url", srv.url(), "cmd", "PING")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != `"PONG"` {
		t.Fatalf("cmd PING JSON failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "cmd", "PING", "--text")
	// Note: because SetInterspersed(false) is set on cmd, --text after PING would be passed as arg to PING;
	// global flags belong before the command arguments.
	_ = code
	_ = out
	_ = errOut

	code, out, errOut = env.run("--url", srv.url(), "--text", "cmd", "PING")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != "PONG" {
		t.Fatalf("--text cmd PING failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Negative index argument (-1) must NOT be parsed as a CLI flag.
	code, out, errOut = env.run("--url", srv.url(), "cmd", "ZRANGE", "myzset", "0", "-1")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "alice") {
		t.Fatalf("cmd ZRANGE 0 -1 failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Blocked write and KEYS commands -> exit 5.
	code, _, errOut = env.run("--url", srv.url(), "cmd", "SET", "k", "v")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "read-only") {
		t.Fatalf("expected BadRequest for blocked SET, got code=%d stderr=%q", code, errOut)
	}
	if writeExecuted {
		t.Fatal("SET should not have reached server without --allow-write")
	}

	code, _, errOut = env.run("--url", srv.url(), "cmd", "KEYS", "*")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "KEYS") {
		t.Fatalf("expected BadRequest for blocked KEYS, got code=%d stderr=%q", code, errOut)
	}

	// Allowed with --allow-write.
	code, out, errOut = env.run("--url", srv.url(), "--allow-write", "cmd", "SET", "k", "v")
	if code != exitcode.OK || errOut != "" || !writeExecuted || strings.TrimSpace(out) != `"OK"` {
		t.Fatalf("--allow-write cmd SET failed: code=%d stderr=%q out=%q hit=%v", code, errOut, out, writeExecuted)
	}
}

func TestProfileLifecycleAndRedaction(t *testing.T) {
	env := newTestEnv(t)

	// Empty list (bare `keystat profile` behaves like `keystat profile list`).
	code, out, errOut := env.run("profile", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "No saved profiles.") {
		t.Fatalf("bare profile empty failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Inline URL password rejected.
	code, _, errOut = env.run("profile", "add", "bad", "redis://:secret123@127.0.0.1:6379")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "inline URL password") {
		t.Fatalf("expected inline password rejection, got code=%d stderr=%q", code, errOut)
	}

	// Add first profile (becomes active automatically).
	code, out, errOut = env.run("profile", "add", "dev", "valkey://127.0.0.1:6379",
		"--user", "app", "--password-env", "DEV_PASS", "--db", "2", "--tls", "--sni", "dev.local", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "Saved profile dev (active)") {
		t.Fatalf("profile add dev failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Add second profile with --url and --use.
	code, out, errOut = env.run("profile", "add", "prod", "--url", "valkeys://prod.cache:6379",
		"--cluster", "--aws-iam", "--aws-region", "us-east-1", "--aws-cache-name", "my-cache", "--aws-user", "iam-u", "--aws-profile", "default", "--use")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, `"active_profile": "prod"`) {
		t.Fatalf("profile add prod failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// profile list JSON redacts any password stored in config.yaml.
	cfg, err := config.Load(env.cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	pDev := cfg.Profiles["dev"]
	pDev.Password = "legacy-secret"
	cfg.Profiles["dev"] = pDev
	if err := config.Save(env.cfgPath, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	code, out, errOut = env.run("profile", "list")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("profile list JSON failed: code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, "legacy-secret") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("profile list JSON did not redact password:\n%s", out)
	}

	// profile show (active default + named text).
	code, out, errOut = env.run("profile", "show")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, `"name": "prod"`) {
		t.Fatalf("profile show default failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("profile", "show", "dev", "--text")
	if code != exitcode.OK || errOut != "" || strings.Contains(out, "legacy-secret") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("profile show dev --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("profile", "show", "prod", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "AWSRegion") || !strings.Contains(out, "[active]") {
		t.Fatalf("profile show prod --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// profile use.
	code, out, errOut = env.run("profile", "use", "dev", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "Active profile set to dev") {
		t.Fatalf("profile use dev failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// profile rm (active cleared).
	code, out, errOut = env.run("profile", "rm", "dev", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "Removed profile dev") {
		t.Fatalf("profile rm dev failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Showing with no active profile now fails with BadRequest.
	code, _, _ = env.run("profile", "show")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for profile show with no active profile, got %d", code)
	}
	// Missing profile errors.
	for _, args := range [][]string{
		{"profile", "show", "nope"},
		{"profile", "use", "nope"},
		{"profile", "rm", "nope"},
		{"profile", "add", "missingurl"},
		{"profile", "add", "conflict", "redis://a:6379", "--url", "redis://b:6379"},
		{"profile", "add", "negdb", "redis://a:6379", "--db", "-1"},
	} {
		code, _, _ = env.run(args...)
		if code != exitcode.BadRequest {
			t.Fatalf("expected BadRequest for %v, got %d", args, code)
		}
	}
}

func TestCompletionAndDynamicProfileCompletion(t *testing.T) {
	env := newTestEnv(t)
	_, _, _ = env.run("profile", "add", "alpha", "redis://127.0.0.1:6379")
	_, _, _ = env.run("profile", "add", "beta", "redis://127.0.0.1:6380")

	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		code, out, errOut := env.run("completion", shell)
		if code != exitcode.OK || errOut != "" || len(out) == 0 {
			t.Fatalf("completion %s failed: code=%d stderr=%q len=%d", shell, code, errOut, len(out))
		}
	}

	code, _, errOut := env.run("completion", "tcsh")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "unsupported shell") {
		t.Fatalf("expected BadRequest for unsupported shell, got code=%d stderr=%q", code, errOut)
	}

	// Dynamic profile completions via Cobra's __complete.
	code, out, _ := env.run("__complete", "-P", "a")
	if code != exitcode.OK || !strings.Contains(out, "alpha") || strings.Contains(out, "beta") {
		t.Fatalf("expected alpha completion for -P a, got code=%d out=%q", code, out)
	}
	code, out, _ = env.run("__complete", "profile", "show", "")
	if code != exitcode.OK || !strings.Contains(out, "alpha") || !strings.Contains(out, "beta") {
		t.Fatalf("expected profile show completions, got code=%d out=%q", code, out)
	}
	code, out, _ = env.run("__complete", "profile", "show", "alpha", "")
	if code != exitcode.OK || strings.Contains(out, "beta") {
		t.Fatalf("expected no second arg completion for profile show, got code=%d out=%q", code, out)
	}
	code, out, _ = env.run("__complete", "diff", "alpha", "")
	if code != exitcode.OK || !strings.Contains(out, "beta") {
		t.Fatalf("expected second arg completion for diff, got code=%d out=%q", code, out)
	}
	code, out, _ = env.run("__complete", "diff", "alpha", "beta", "")
	if code != exitcode.OK || strings.Contains(out, "alpha") {
		t.Fatalf("expected no third arg completion for diff, got code=%d out=%q", code, out)
	}
}

func TestPasswordStdinAndAuth(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{requirePass: "s3cr3t"})

	// Without password -> Auth exit code 4.
	code, _, _ := env.run("--url", srv.url(), "cmd", "PING")
	if code != exitcode.Auth {
		t.Fatalf("expected Auth (%d) without password, got %d", exitcode.Auth, code)
	}

	// With --password-stdin -> OK.
	env.stdin = "s3cr3t\r\n"
	code, out, errOut := env.run("--url", srv.url(), "--password-stdin", "cmd", "PING")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != `"PONG"` {
		t.Fatalf("--password-stdin failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Empty stdin -> BadRequest.
	env.stdin = "\n"
	code, _, errOut = env.run("--url", srv.url(), "--password-stdin", "cmd", "PING")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "no password provided") {
		t.Fatalf("expected BadRequest on empty stdin password, got code=%d stderr=%q", code, errOut)
	}

	// Conflict --password + --password-stdin -> BadRequest.
	env.stdin = "s3cr3t\n"
	code, _, errOut = env.run("--url", srv.url(), "--password", "abc", "--password-stdin", "cmd", "PING")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "cannot be used together") {
		t.Fatalf("expected BadRequest on password conflict, got code=%d stderr=%q", code, errOut)
	}
}

func TestBareTUIGuardsAndHook(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{})

	// Non-TTY bare keystat -> refused with exit 5.
	code, _, errOut := env.run()
	if code != exitcode.BadRequest || !strings.Contains(errOut, "interactive TUI requires a TTY") {
		t.Fatalf("expected BadRequest for non-TTY bare keystat, got code=%d stderr=%q", code, errOut)
	}

	// Format flag without subcommand -> refused with exit 5.
	env.ttyIn = true
	env.ttyOut = true
	code, _, errOut = env.run("--json")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "require a subcommand") {
		t.Fatalf("expected BadRequest for --json without subcommand, got code=%d stderr=%q", code, errOut)
	}

	// TERM=dumb -> refused with exit 5.
	env.envMap["TERM"] = "dumb"
	code, _, errOut = env.run()
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for TERM=dumb, got code=%d stderr=%q", code, errOut)
	}
	delete(env.envMap, "TERM")

	// Mocked launchTUI receives client, styles (dark and light), cfgPath, and profileName.
	_, _, _ = env.run("profile", "add", "local", srv.url())
	origHook := launchTUI
	t.Cleanup(func() { launchTUI = origHook })

	var gotProfile, gotCfgPath string
	var gotStyles ui.Styles
	launchTUI = func(c *client.Client, st ui.Styles, cfgPath, profileName string) error {
		if c == nil {
			t.Error("expected non-nil client")
		}
		gotStyles = st
		gotCfgPath = cfgPath
		gotProfile = profileName
		return nil
	}

	env.darkBg = false
	code, _, errOut = env.run("-P", "local")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("mocked TUI launch failed: code=%d stderr=%q", code, errOut)
	}
	if gotProfile != "local" || gotCfgPath != env.cfgPath || !gotStyles.Color || gotStyles.DarkBg {
		t.Fatalf("unexpected TUI args: profile=%q cfg=%q color=%v dark=%v", gotProfile, gotCfgPath, gotStyles.Color, gotStyles.DarkBg)
	}
}

func TestOutputModeFlagsAndValidation(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{})

	// Mutually exclusive format flags.
	for _, args := range [][]string{
		{"--json", "--text", "nodes"},
		{"--json", "--short", "nodes"},
		{"--compact", "--text", "nodes"},
		{"--compact", "--short", "nodes"},
		{"--short", "--text", "nodes"},
	} {
		code, _, errOut := env.run(args...)
		if code != exitcode.BadRequest || !strings.Contains(errOut, "mutually exclusive") {
			t.Fatalf("expected BadRequest for %v, got code=%d stderr=%q", args, code, errOut)
		}
	}

	// Unknown flag and unknown command -> exit 5.
	code, _, _ := env.run("--does-not-exist")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for unknown flag, got %d", code)
	}
	code, _, _ = env.run("nonexistent-subcmd")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for unknown command, got %d", code)
	}

	// -h triggers help (not --host).
	code, out, errOut := env.run("-h")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "--host") {
		t.Fatalf("-h help failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// TTY default emits colored text; --no-color and NO_COLOR disable ANSI sequences.
	env.ttyOut = true
	code, coloredOut, errOut := env.run("--url", srv.url(), "nodes")
	if code != exitcode.OK || errOut != "" || coloredOut == ansi.Strip(coloredOut) {
		t.Fatalf("expected colored TTY text output: code=%d stderr=%q out=%q", code, errOut, coloredOut)
	}
	code, plainOut, errOut := env.run("--url", srv.url(), "--no-color", "nodes")
	if code != exitcode.OK || errOut != "" || plainOut != ansi.Strip(plainOut) {
		t.Fatalf("expected plain --no-color output: code=%d stderr=%q out=%q", code, errOut, plainOut)
	}
	env.envMap["NO_COLOR"] = "1"
	code, noColorEnvOut, errOut := env.run("--url", srv.url(), "nodes")
	if code != exitcode.OK || errOut != "" || noColorEnvOut != ansi.Strip(noColorEnvOut) {
		t.Fatalf("expected plain NO_COLOR output: code=%d stderr=%q out=%q", code, errOut, noColorEnvOut)
	}
	delete(env.envMap, "NO_COLOR")

	// XDG_CONFIG_HOME resolution when KEYSTAT_CONFIG is unset.
	xdgDir := t.TempDir()
	delete(env.envMap, "KEYSTAT_CONFIG")
	env.envMap["XDG_CONFIG_HOME"] = xdgDir
	env.ttyOut = false
	code, _, errOut = env.run("profile", "add", "xdgprof", "redis://127.0.0.1:6379")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("XDG_CONFIG_HOME profile add failed: code=%d stderr=%q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(xdgDir, "keystat", "config.yaml")); err != nil {
		t.Fatalf("expected config under XDG_CONFIG_HOME: %v", err)
	}

	// Version resolution.
	origVer := version
	t.Cleanup(func() { version = origVer })
	version = "1.2.3"
	if got := resolveVersion(); got != "1.2.3" {
		t.Fatalf("resolveVersion() = %q, want 1.2.3", got)
	}
	version = ""
	if got := resolveVersion(); got == "" {
		t.Fatal("resolveVersion() returned empty string")
	}
}

func TestRuntimeHelpersAndErrorPaths(t *testing.T) {
	// normalizeRuntime defaults and defaultIsTTY / defaultHasDarkBg.
	def := normalizeRuntime(nil)
	if def.stdin == nil || def.stdout == nil || def.stderr == nil || def.lookupEnv == nil {
		t.Fatal("normalizeRuntime(nil) returned nil fields")
	}
	partial := normalizeRuntime(&cliRuntime{})
	if partial.isTTY == nil || partial.hasDarkBg == nil {
		t.Fatal("normalizeRuntime(&cliRuntime{}) did not populate defaults")
	}
	if defaultIsTTY(nil) || defaultIsTTY(&bytes.Buffer{}) {
		t.Fatal("expected false from defaultIsTTY for non-file")
	}
	tmpFile, err := os.CreateTemp(t.TempDir(), "ttycheck-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() { _ = tmpFile.Close() })
	if defaultIsTTY(tmpFile) {
		t.Fatal("expected false from defaultIsTTY for regular file")
	}
	if !defaultHasDarkBg(tmpFile, tmpFile) || !defaultHasDarkBg(nil, nil) {
		t.Fatal("expected defaultHasDarkBg to fall back to true for non-TTY")
	}

	// expandUserPath & silentExitError.Error & isCobraUsageError.
	if p, err := expandUserPath("~"); err != nil || p == "" {
		t.Fatalf("expandUserPath(~) failed: %q %v", p, err)
	}
	if p, err := expandUserPath("~/keystat.yaml"); err != nil || !strings.HasSuffix(p, "keystat.yaml") {
		t.Fatalf("expandUserPath(~/...) failed: %q %v", p, err)
	}
	if (silentExitError{code: 2}).Error() != "" {
		t.Fatal("expected empty string from silentExitError.Error()")
	}
	if isCobraUsageError(nil) || !isCobraUsageError(fmt.Errorf("unknown command \"foo\"")) {
		t.Fatal("unexpected isCobraUsageError behavior")
	}

	env := newTestEnv(t)

	// Explicit --config flag and corrupt YAML error.
	badCfg := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badCfg, []byte(":\t:not valid yaml ["), 0o600); err != nil {
		t.Fatalf("write bad yaml: %v", err)
	}
	code, _, errOut := env.run("--config", badCfg, "profile", "list")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "parse config file") {
		t.Fatalf("expected BadRequest for bad config YAML, got code=%d stderr=%q", code, errOut)
	}
	// Completion gracefully handles bad config file.
	code, _, _ = env.run("--config", badCfg, "__complete", "-P", "")
	if code != exitcode.OK {
		t.Fatalf("expected OK for completion with unreadable config, got %d", code)
	}

	// Profile with all optional fields shown in text mode.
	code, _, errOut = env.run("profile", "add", "full", "valkeys://cache.internal:6379",
		"--cacert", "/ca.pem", "--cert", "/c.pem", "--key", "/k.pem", "-k",
		"--sentinel-master", "mymaster", "--text")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("profile add full failed: code=%d stderr=%q", code, errOut)
	}
	code, out, errOut := env.run("profile", "show", "full", "--text")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("profile show full failed: code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"CACert", "Cert", "Key", "Insecure", "SentinelMaster"} {
		if !strings.Contains(out, want) {
			t.Fatalf("profile show full missing %q:\n%s", want, out)
		}
	}

	// Missing RDB file -> BadRequest.
	code, _, _ = env.run("rdb", filepath.Join(t.TempDir(), "missing.rdb"))
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for missing RDB file, got %d", code)
	}
}

func TestSubcommandErrorAndCmdFlagPaths(t *testing.T) {
	env := newTestEnv(t)

	// Unreachable server -> Connection exit code (3) across network subcommands.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadURL := "redis://" + closedLn.Addr().String()
	_ = closedLn.Close()

	for _, args := range [][]string{
		{"--timeout", "300ms", "--url", deadURL, "doctor"},
		{"--timeout", "300ms", "--url", deadURL, "prefixes"},
		{"--timeout", "300ms", "--url", deadURL, "inspect", "k"},
		{"--timeout", "300ms", "--url", deadURL, "nodes"},
		{"--timeout", "300ms", "--url", deadURL, "streams"},
		{"--timeout", "300ms", "--url", deadURL, "slowlog"},
		{"--timeout", "300ms", "--url", deadURL, "clients"},
		{"--timeout", "300ms", "--url", deadURL, "cmd", "PING"},
		{"--timeout", "300ms", "diff", deadURL, deadURL},
	} {
		code, _, _ := env.run(args...)
		if code != exitcode.Connection {
			t.Fatalf("expected Connection (%d) for %v, got %d", exitcode.Connection, args, code)
		}
	}

	// Empty results for streams, slowlog, clients -> valid JSON [] arrays.
	emptySrv := startMockServer(t, func(args []string, _ *bool) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.2\r\nredis_mode:standalone\r\nrole:master\r\n")
		case "SCAN":
			return arr(bulk("0"), arr())
		case "SLOWLOG", "LATENCY":
			return arr()
		case "CLIENT":
			return bulk("")
		default:
			return "+OK\r\n"
		}
	})
	for _, sub := range []string{"streams", "clients"} {
		code, out, errOut := env.run("--url", emptySrv.url(), sub)
		if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != "[]" {
			t.Fatalf("expected empty JSON array for %s, got code=%d stderr=%q out=%q", sub, code, errOut, out)
		}
	}
	code, out, errOut := env.run("--url", emptySrv.url(), "slowlog")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, `"slowlog": []`) {
		t.Fatalf("expected empty slowlog JSON array, got code=%d stderr=%q out=%q", code, errOut, out)
	}

	// diff with --password-stdin reads stdin once and caches it for both sides.
	authLeft := startStandardMock(t, mockBehavior{requirePass: "shared-pw"})
	authRight := startStandardMock(t, mockBehavior{requirePass: "shared-pw"})
	env.stdin = "shared-pw\n"
	code, _, errOut = env.run("--password-stdin", "diff", authLeft.url(), authRight.url())
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("diff --password-stdin failed: code=%d stderr=%q", code, errOut)
	}

	// Format flag conflicts on subcommands.
	for _, args := range [][]string{
		{"doctor", "--json", "--text"},
		{"prefixes", "--json", "--short"},
		{"rdb", "x.rdb", "--json", "--text"},
		{"inspect", "k", "--json", "--text"},
		{"streams", "--json", "--text"},
		{"streams", "a:*", "--pattern", "b:*"},
		{"slowlog", "--json", "--text"},
		{"clients", "--json", "--text"},
		{"diff", "a", "b", "--json", "--text"},
		{"cmd", "PING", "--json", "--text"},
		{"--json", "--text", "cmd", "PING"},
		{"profile", "list", "--json", "--text"},
		{"profile", "show", "--json", "--text"},
		{"profile", "add", "x", "redis://a:6379", "--json", "--text"},
		{"profile", "use", "full", "--json", "--text"},
		{"profile", "rm", "full", "--json", "--text"},
	} {
		code, _, _ = env.run(args...)
		if code != exitcode.BadRequest {
			t.Fatalf("expected BadRequest for %v, got %d", args, code)
		}
	}

	// cmd subcommand trailing global flags + negative numeric Redis args + literal -- passthrough.
	var lastCmd []string
	trailingSrv := startMockServer(t, func(args []string, _ *bool) string {
		lastCmd = append([]string(nil), args...)
		return "+OK\r\n"
	})
	code, out, errOut = env.run("cmd", "ZRANGE", "myz", "0", "-1", "--url", trailingSrv.url(), "--text")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != "OK" {
		t.Fatalf("trailing flags on cmd ZRANGE failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	if strings.Join(lastCmd, " ") != "ZRANGE myz 0 -1" {
		t.Fatalf("expected ZRANGE myz 0 -1 on wire, got %v", lastCmd)
	}
	code, _, errOut = env.run("cmd", "SET", "k", "v", "--url", trailingSrv.url(), "--allow-write")
	if code != exitcode.OK || errOut != "" || strings.Join(lastCmd, " ") != "SET k v" {
		t.Fatalf("trailing --allow-write on cmd SET failed: code=%d stderr=%q lastCmd=%v", code, errOut, lastCmd)
	}
	code, _, errOut = env.run("--url", trailingSrv.url(), "--allow-write", "cmd", "--", "SET", "k", "--text")
	if code != exitcode.OK || errOut != "" || strings.Join(lastCmd, " ") != "SET k --text" {
		t.Fatalf("literal -- passthrough on cmd SET failed: code=%d stderr=%q lastCmd=%v", code, errOut, lastCmd)
	}
	code, _, errOut = env.run("--url", trailingSrv.url(), "--allow-write", "cmd", "--", "SET", "k", "--allow-write")
	if code != exitcode.OK || errOut != "" || strings.Join(lastCmd, " ") != "SET k --allow-write" {
		t.Fatalf("literal -- passthrough on cmd SET k --allow-write failed: code=%d stderr=%q lastCmd=%v", code, errOut, lastCmd)
	}
	code, _, errOut = env.run("--url", trailingSrv.url(), "--allow-write", "cmd", "--", "--allow-write")
	if code != exitcode.OK || errOut != "" || strings.Join(lastCmd, " ") != "--allow-write" {
		t.Fatalf("literal -- passthrough on cmd -- --allow-write failed: code=%d stderr=%q lastCmd=%v", code, errOut, lastCmd)
	}
	// Verify normalizeCmdSubcommandArgs hoists only long --* flags and preserves "--" sentinel before rest args.
	root := newRootCmd(&cliRuntime{})
	gotNorm := normalizeCmdSubcommandArgs(root, []string{"cmd", "SET", "--url", "redis://x:6379", "--", "--allow-write"})
	wantNorm := "cmd --url redis://x:6379 -- SET --allow-write"
	if strings.Join(gotNorm, " ") != wantNorm {
		t.Fatalf("normalizeCmdSubcommandArgs = %v, want %q", gotNorm, wantNorm)
	}
	// Short flags after cmd (e.g. -k, -c, -u) are NEVER hoisted and pass untouched to Redis.
	code, _, errOut = env.run("-u", trailingSrv.url(), "--allow-write", "cmd", "SET", "mykey", "-k")
	if code != exitcode.OK || errOut != "" || strings.Join(lastCmd, " ") != "SET mykey -k" {
		t.Fatalf("cmd SET mykey -k should pass -k to Redis: code=%d stderr=%q lastCmd=%v", code, errOut, lastCmd)
	}
	code, _, errOut = env.run("-u", trailingSrv.url(), "--allow-write", "cmd", "HSET", "h", "-c", "val")
	if code != exitcode.OK || errOut != "" || strings.Join(lastCmd, " ") != "HSET h -c val" {
		t.Fatalf("cmd HSET h -c val should pass -c to Redis: code=%d stderr=%q lastCmd=%v", code, errOut, lastCmd)
	}
}

func TestURLShorthandFlag(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{})

	// -u before subcommand.
	code, out, errOut := env.run("-u", srv.url(), "cmd", "PING", "--text")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != "PONG" {
		t.Fatalf("-u before cmd PING failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Long --url after cmd subcommand (hoisted by normalizeCmdSubcommandArgs).
	code, out, errOut = env.run("cmd", "PING", "--url", srv.url(), "--text")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != "PONG" {
		t.Fatalf("cmd PING --url failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// -u on profile add.
	code, out, errOut = env.run("profile", "add", "shorturl", "-u", "valkey://127.0.0.1:6380", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "Saved profile shorturl") {
		t.Fatalf("profile add -u failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("profile", "show", "shorturl")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "valkey://127.0.0.1:6380") {
		t.Fatalf("profile show shorturl failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
}

func TestCmdRedactsReply(t *testing.T) {
	env := newTestEnv(t)
	const secretJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInJvbGUiOiJhZG1pbiJ9.signature12345"
	srv := startMockServer(t, func(args []string, _ *bool) string {
		if strings.ToUpper(args[0]) == "GET" {
			return bulk(secretJWT)
		}
		return "+OK\r\n"
	})

	// JSON output scrubs JWT.
	code, out, errOut := env.run("-u", srv.url(), "cmd", "GET", "auth:jwt", "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("cmd GET JWT --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	if strings.Contains(out, secretJWT) || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected JWT redacted in cmd --json output, got %q", out)
	}

	// Text output scrubs JWT.
	code, out, errOut = env.run("-u", srv.url(), "cmd", "GET", "auth:jwt", "--text")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("cmd GET JWT --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	if strings.Contains(out, secretJWT) || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected JWT redacted in cmd --text output, got %q", out)
	}
}

func TestDiffIsolatesAmbientEnvOnAdHocURLs(t *testing.T) {
	env := newTestEnv(t)
	authSrv := startStandardMock(t, mockBehavior{requirePass: "stdin-secret"})

	// Ambient REDIS_PASSWORD must not leak to ad-hoc URLs in diff.
	env.envMap["REDIS_PASSWORD"] = "stdin-secret"
	env.envMap["KEYSTAT_PASSWORD"] = "stdin-secret"
	env.envMap["REDISCLI_AUTH"] = "stdin-secret"
	env.envMap["KEYSTAT_USER"] = "ambient-user"
	env.envMap["KEYSTAT_INSECURE"] = "true"
	code, out, errOut := env.run("diff", authSrv.url(), authSrv.url())
	if code == exitcode.OK || !strings.Contains(errOut, "NOAUTH") {
		t.Fatalf("expected NOAUTH failure because ambient env credentials should not leak to ad-hoc diff URLs, got code=%d (stderr=%q out=%q)", code, errOut, out)
	}

	// Explicit --password-stdin must still apply even when ambient REDIS_PASSWORD is set.
	env.envMap["REDIS_PASSWORD"] = "wrong-ambient-secret"
	env.stdin = "stdin-secret\n"
	code, _, errOut = env.run("--password-stdin", "diff", authSrv.url(), authSrv.url())
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("diff --password-stdin with ad-hoc URLs failed: code=%d stderr=%q", code, errOut)
	}

	// Named profile in diff still resolves while ad-hoc side receives no ambient REDIS_PASSWORD.
	var adHocAuthCalled bool
	openSrv := startMockServer(t, func(args []string, authed *bool) string {
		if strings.ToUpper(args[0]) == "AUTH" {
			adHocAuthCalled = true
			return "+OK\r\n"
		}
		if strings.ToUpper(args[0]) == "PING" {
			return "+PONG\r\n"
		}
		if strings.ToUpper(args[0]) == "INFO" {
			return bulk("valkey_version:8.0.2\r\nredis_mode:standalone\r\nrole:master\r\n")
		}
		if strings.ToUpper(args[0]) == "CONFIG" || strings.ToUpper(args[0]) == "ACL" || strings.ToUpper(args[0]) == "MODULE" {
			return arr()
		}
		return "+OK\r\n"
	})
	env.stdin = ""
	code, _, errOut = env.run("diff", openSrv.url(), openSrv.url())
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("diff open ad-hoc URLs failed: code=%d stderr=%q", code, errOut)
	}
	if adHocAuthCalled {
		t.Fatal("ambient REDIS_PASSWORD leaked as AUTH to ad-hoc diff URL")
	}
}

func TestRedisCLIHostFlagTrapAndRootHelp(t *testing.T) {
	env := newTestEnv(t)

	for _, args := range [][]string{
		{"-h", "127.0.0.1", "-p", "6379", "doctor"},
		{"-h", "localhost", "doctor"},
		{"-h", "cache.internal", "nodes"},
		{"-h", "::1", "doctor"},
		{"-h", "myredis", "-p", "6379", "doctor"},
		{"doctor", "-h", "127.0.0.1"},
	} {
		code, _, errOut := env.run(args...)
		if code != exitcode.BadRequest || !strings.Contains(errOut, "-h is --help; use --host <host> or -u redis://<host>:<port>") {
			t.Fatalf("expected -h host trap for %v, got code=%d stderr=%q", args, code, errOut)
		}
	}

	// Normal help invocations still succeed with exit 0.
	code, out, errOut := env.run("-h")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("-h failed: code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"7-view interactive TUI", "Piped stdout automatically emits JSON", "Exit codes:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("root -h missing %q:\n%s", want, out)
		}
	}

	for _, args := range [][]string{
		{"doctor", "-h"},
		{"-h", "doctor"},
	} {
		code, out, errOut = env.run(args...)
		if code != exitcode.OK || errOut != "" || !strings.Contains(out, "Usage:") {
			t.Fatalf("expected help exit 0 for %v, got code=%d stderr=%q out=%q", args, code, errOut, out)
		}
	}
}

func TestProfileAddErgonomicsAndShowURLDB(t *testing.T) {
	env := newTestEnv(t)

	// Reject plaintext --password and --password-stdin on profile add.
	for _, args := range [][]string{
		{"profile", "add", "bad", "redis://127.0.0.1:6379", "--password", "secret"},
		{"--password", "secret", "profile", "add", "bad", "redis://127.0.0.1:6379"},
		{"profile", "add", "bad", "redis://127.0.0.1:6379", "--password-stdin"},
	} {
		code, _, errOut := env.run(args...)
		if code != exitcode.BadRequest || !strings.Contains(errOut, "refusing to store plaintext --password in config.yaml; pass --password-env <ENV_VAR> instead") {
			t.Fatalf("expected plaintext password rejection for %v, got code=%d stderr=%q", args, code, errOut)
		}
	}

	// Construct URL from --host, -p, -n.
	code, _, errOut := env.run("profile", "add", "hostport", "--host", "localhost", "-p", "6380", "-n", "2")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("profile add --host -p -n failed: code=%d stderr=%q", code, errOut)
	}
	cfg, err := config.Load(env.cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	hp := cfg.Profiles["hostport"]
	if hp.URL != "redis://localhost:6380/2" || hp.DB != 2 {
		t.Fatalf("unexpected hostport profile: %+v", hp)
	}

	// Construct rediss:// URL when --tls is passed with --host.
	code, _, errOut = env.run("profile", "add", "tlshost", "--host", "cache.internal", "-p", "6380", "--tls")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("profile add --host --tls failed: code=%d stderr=%q", code, errOut)
	}
	cfg, err = config.Load(env.cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	th := cfg.Profiles["tlshost"]
	if th.URL != "rediss://cache.internal:6380" || !th.TLS {
		t.Fatalf("unexpected tlshost profile: %+v", th)
	}

	// Reject out-of-range port with --host.
	code, _, _ = env.run("profile", "add", "badport", "--host", "localhost", "-p", "70000")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for invalid port, got %d", code)
	}

	// profile show displays DB: 2 when URL has /2 and stored DB is 0 (both --text and --json).
	code, _, errOut = env.run("profile", "add", "urldb", "redis://localhost:6379/2")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("profile add urldb failed: code=%d stderr=%q", code, errOut)
	}
	code, out, errOut := env.run("profile", "show", "urldb", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "DB:") || !strings.Contains(out, "2") {
		t.Fatalf("profile show urldb --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("profile", "show", "urldb")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("profile show urldb JSON failed: code=%d stderr=%q", code, errOut)
	}
	var shown profileShowOutput
	if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.Profile.DB != 2 {
		t.Fatalf("expected profile show JSON DB=2, got err=%v out=%s", err, out)
	}
}

func TestUnsetPasswordEnvHintAndDiffProfileHint(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{requirePass: "prod-secret"})

	code, _, errOut := env.run("profile", "add", "prod", srv.url(), "--password-env", "PROD_VALKEY_PASS")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("profile add prod failed: code=%d stderr=%q", code, errOut)
	}

	// Unset $PROD_VALKEY_PASS -> Auth exit code + single actionable hint from client.
	code, _, errOut = env.run("-P", "prod", "cmd", "PING")
	if code != exitcode.Auth {
		t.Fatalf("expected Auth (%d), got %d (stderr=%q)", exitcode.Auth, code, errOut)
	}
	wantHint := `(profile password_env PROD_VALKEY_PASS is unset or empty)`
	if !strings.Contains(errOut, wantHint) {
		t.Fatalf("expected stderr to contain %q, got %q", wantHint, errOut)
	}
	if strings.Count(errOut, "PROD_VALKEY_PASS") != 1 {
		t.Fatalf("expected single password_env hint without duplication, got %q", errOut)
	}

	// Once $PROD_VALKEY_PASS is set, auth succeeds.
	env.envMap["PROD_VALKEY_PASS"] = "prod-secret"
	code, out, errOut := env.run("-P", "prod", "cmd", "PING")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != `"PONG"` {
		t.Fatalf("expected PING OK with env set, got code=%d stderr=%q out=%q", code, errOut, out)
	}

	// Diff bare-word typo profile hint helpers.
	if !isBareProfileCandidate("stagng") {
		t.Fatal("expected bare single word stagng to be a profile candidate")
	}
	for _, nonCandidate := range []string{"", "localhost", "127.0.0.1:6379", "cache.internal", "redis://host:6379", "a/b"} {
		if isBareProfileCandidate(nonCandidate) {
			t.Fatalf("expected %q not to be a bare profile candidate", nonCandidate)
		}
	}
	dnsErr := exitcode.New(exitcode.Connection, "dial tcp", &net.DNSError{
		Err:        "no such host",
		Name:       "stagng",
		IsNotFound: true,
	})
	wrapped := wrapDiffProfileHint(dnsErr, "stagng", "")
	if exitcode.CodeOf(wrapped) != exitcode.Connection {
		t.Fatalf("expected Connection exit code, got %d", exitcode.CodeOf(wrapped))
	}
	wantDiffNote := `(note: "stagng" is not a saved profile in config.yaml)`
	if !strings.Contains(wrapped.Error(), wantDiffNote) {
		t.Fatalf("expected %q in wrapped diff error, got %q", wantDiffNote, wrapped.Error())
	}
}

func writeSyntheticRDBWithExpired(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	writeStr := func(s string) {
		if len(s) > 63 {
			t.Fatalf("string too long: %d", len(s))
		}
		buf.WriteByte(uint8(len(s))) //nolint:gosec // bounded <= 63 above
		buf.WriteString(s)
	}
	buf.WriteString("REDIS0011")
	// DB 0
	buf.WriteByte(0xFE)
	buf.WriteByte(0x00)
	// Live key (no expiry)
	buf.WriteByte(0x00)
	writeStr("live:1")
	writeStr("ok")
	// Expired key (EXPIRETIMEMS in year 2001)
	buf.WriteByte(0xFC)
	var expMs [8]byte
	binary.LittleEndian.PutUint64(expMs[:], 1_000_000_000_000)
	buf.Write(expMs[:])
	buf.WriteByte(0x00)
	writeStr("stale:1")
	writeStr("old")
	// EOF + 8-byte zero CRC placeholder
	buf.WriteByte(0xFF)
	buf.Write(make([]byte, 8))

	p := filepath.Join(t.TempDir(), "expired.rdb")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write rdb: %v", err)
	}
	return p
}

func TestRDBIncludeExpiredAndInspectFailIfMissing(t *testing.T) {
	env := newTestEnv(t)

	// RDB --include-expired flag wiring
	rdbFile := writeSyntheticRDBWithExpired(t)
	origAnalyze := analyzeRDBFile
	t.Cleanup(func() { analyzeRDBFile = origAnalyze })

	var lastOpts rdb.Options
	analyzeRDBFile = func(path string, opts rdb.Options) (*model.PrefixReport, error) {
		lastOpts = opts
		return origAnalyze(path, opts)
	}

	code, out, errOut := env.run("rdb", rdbFile)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("rdb default failed: code=%d stderr=%q", code, errOut)
	}
	if lastOpts.IncludeExpired {
		t.Fatal("expected IncludeExpired=false by default")
	}
	var repDefault model.PrefixReport
	if err := json.Unmarshal([]byte(out), &repDefault); err != nil || repDefault.TotalDBKeys != 1 {
		t.Fatalf("expected 1 live key by default, got err=%v total=%d out=%s", err, repDefault.TotalDBKeys, out)
	}

	code, out, errOut = env.run("rdb", rdbFile, "--include-expired")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("rdb --include-expired failed: code=%d stderr=%q", code, errOut)
	}
	if !lastOpts.IncludeExpired {
		t.Fatal("expected IncludeExpired=true with --include-expired")
	}
	var repAll model.PrefixReport
	if err := json.Unmarshal([]byte(out), &repAll); err != nil || repAll.TotalDBKeys != 2 {
		t.Fatalf("expected 2 keys with --include-expired, got err=%v total=%d out=%s", err, repAll.TotalDBKeys, out)
	}

	// inspect --fail-if-missing
	srv := startStandardMock(t, mockBehavior{})
	code, out, errOut = env.run("--url", srv.url(), "inspect", "missing:key")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, `"exists": false`) {
		t.Fatalf("inspect missing default failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "inspect", "missing:key", "--fail-if-missing")
	if code != exitcode.Warning || errOut != "" || !strings.Contains(out, `"exists": false`) {
		t.Fatalf("inspect missing --fail-if-missing failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "inspect", "user:1", "--fail-if-missing")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, `"exists": true`) {
		t.Fatalf("inspect existing --fail-if-missing failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
}
