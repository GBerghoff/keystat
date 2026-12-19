package diff

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/resp"
)

type mockRESPServer struct {
	ln      net.Listener
	handler func(args []string) string
	wg      sync.WaitGroup
}

func startMockServer(t *testing.T, handler func(args []string) string) *mockRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &mockRESPServer{ln: ln, handler: handler}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *mockRESPServer) addr() string { return s.ln.Addr().String() }

func (s *mockRESPServer) serve() {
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
			for {
				v, err := resp.ReadValue(r)
				if err != nil {
					return
				}
				args, ok := v.AsStringSlice()
				if !ok || len(args) == 0 {
					return
				}
				if _, err := w.WriteString(s.handler(args)); err != nil {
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

func findDiff(diffs []ItemDiff, category, key string) (ItemDiff, bool) {
	for _, d := range diffs {
		if d.Category == category && d.Key == key {
			return d, true
		}
	}
	return ItemDiff{}, false
}

func TestCompareIdenticalWithIgnoredHostConfigsAndACLNormalization(t *testing.T) {
	mkEnv := func(port, dir, supervisedKey string, acls []string) *mockRESPServer {
		return startMockServer(t, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.0.2\r\nredis_mode:standalone\r\nrole:master\r\ndb0:keys=10,expires=5,avg_ttl=60000\r\n")
			case "CONFIG":
				return arr(
					bulk("port"), bulk(port),
					bulk("bind"), bulk("127.0.0.1"),
					bulk("dir"), bulk(dir),
					bulk("logfile"), bulk("/var/log/valkey.log"),
					bulk("pidfile"), bulk("/var/run/valkey.pid"),
					bulk("dbfilename"), bulk("dump-"+port+".rdb"),
					bulk("cluster-config-file"), bulk("nodes-"+port+".conf"),
					bulk("unixsocket"), bulk("/tmp/valkey-"+port+".sock"),
					bulk(supervisedKey), bulk("systemd"),
					bulk("maxmemory-policy"), bulk("allkeys-lru"),
					bulk("appendonly"), bulk("yes"),
				)
			case "ACL":
				return strArr(acls...)
			case "MODULE":
				return arr(arr(bulk("name"), bulk("ReJSON"), bulk("ver"), ":20600\r\n"))
			default:
				return "+OK\r\n"
			}
		})
	}

	leftSrv := mkEnv("6379", "/data/a", "Supervised", []string{
		"user default on #hash1 #hash2 ~* &* +@all",
		"user reader on >secretpass ~app:* +@read -@write",
	})
	rightSrv := mkEnv("6380", "/data/b", "supervised", []string{
		"user default on #differenthash ~* &* +@all",
		"user reader on #hashedpass ~app:* +@read -@write",
	})

	lc, _ := client.New(&config.ResolvedTarget{Addr: leftSrv.addr(), DisplayURL: "redis://left", Timeout: 2 * time.Second})
	rc, _ := client.New(&config.ResolvedTarget{Addr: rightSrv.addr(), DisplayURL: "redis://right", Timeout: 2 * time.Second})
	defer func() { _ = lc.Close() }()
	defer func() { _ = rc.Close() }()

	rep, err := Compare(context.Background(), lc, rc, "staging", "prod", Options{})
	if err != nil {
		t.Fatalf("Compare identical: %v", err)
	}
	if !rep.Identical || rep.ExitCode != exitcode.OK || len(rep.Diffs) != 0 {
		t.Fatalf("expected identical report, got identical=%v exit=%d diffs=%+v", rep.Identical, rep.ExitCode, rep.Diffs)
	}
	if rep.UnchangedConfigs != 2 {
		t.Fatalf("UnchangedConfigs=%d want 2", rep.UnchangedConfigs)
	}
}

func TestCompareFullDriftAndPrefixes(t *testing.T) {
	leftSrv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.1\r\nredis_mode:standalone\r\nrole:master\r\ndb0:keys=20,expires=20,avg_ttl=60000\r\n")
		case "CONFIG":
			return arr(
				bulk("maxmemory-policy"), bulk("allkeys-lru"),
				bulk("cluster-enabled"), bulk("no"),
				bulk("appendonly"), bulk("yes"),
				bulk("save"), bulk("900 1"),
				bulk("maxmemory"), bulk("1073741824"),
				bulk("databases"), bulk("16"),
				bulk("timeout"), bulk("300"),
				bulk("activedefrag"), bulk("yes"),
				bulk("lazyfree-lazy-eviction"), bulk("yes"),
				bulk("notify-keyspace-events"), bulk("Ex"),
				bulk("repl-backlog-size"), bulk("67108864"),
				bulk("client-output-buffer-limit"), bulk("normal 0 0 0"),
				bulk("requirepass"), bulk("secret"),
				bulk("list-max-listpack-size"), bulk("-2"),
			)
		case "ACL":
			return strArr(
				"user default on #abc ~* +@all",
				"user worker on #xyz ~jobs:* +@read +@write",
				"user disabled on #111 ~* +@read",
				"user leftonly on #222 ~* +@read",
			)
		case "MODULE":
			return arr(
				arr(bulk("name"), bulk("search"), bulk("ver"), ":20800\r\n"),
				arr(bulk("name"), bulk("bf"), bulk("ver"), ":20400\r\n"),
			)
		case "SCAN":
			return arr(bulk("0"), strArr("sess:1", "sess:2", "profile:1", "leftonly:1"))
		case "TYPE":
			if strings.HasPrefix(args[1], "profile:") {
				return "+hash\r\n"
			}
			return "+string\r\n"
		case "PTTL":
			return ":60000\r\n"
		case "MEMORY":
			return ":1024\r\n"
		case "OBJECT":
			return ":10\r\n"
		default:
			return "+OK\r\n"
		}
	})

	rightSrv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("redis_version:7.2.4\r\nredis_mode:cluster\r\ncluster_enabled:1\r\nrole:master\r\ndb0:keys=20,expires=0,avg_ttl=0\r\n")
		case "CLUSTER":
			switch strings.ToUpper(args[1]) {
			case "INFO":
				return bulk("cluster_state:ok\r\ncluster_size:1\r\n")
			case "SHARDS", "SLOTS":
				return arr()
			case "NODES":
				return bulk("")
			}
		case "CONFIG":
			return arr(
				bulk("maxmemory-policy"), bulk("noeviction"),
				bulk("cluster-enabled"), bulk("yes"),
				bulk("appendonly"), bulk("no"),
				bulk("save"), bulk(""),
				bulk("maxmemory"), bulk("2147483648"),
				bulk("databases"), bulk("1"),
				bulk("timeout"), bulk("0"),
				bulk("activedefrag"), bulk("no"),
				bulk("lazyfree-lazy-eviction"), bulk("no"),
				bulk("notify-keyspace-events"), bulk(""),
				bulk("repl-backlog-size"), bulk("1048576"),
				bulk("client-output-buffer-limit"), bulk("normal 100 50 10"),
				bulk("requirepass"), bulk(""),
				bulk("list-max-listpack-size"), bulk("-1"),
			)
		case "ACL":
			return strArr(
				"user default on nopass ~* +@all",
				"user worker on #xyz ~jobs:* +@read",
				"user disabled off #111 ~* +@read",
				"user rightonly on #333 ~* +@read",
			)
		case "MODULE":
			return arr(
				arr(bulk("name"), bulk("search"), bulk("ver"), ":21000\r\n"),
				arr(bulk("name"), bulk("timeseries"), bulk("ver"), ":11000\r\n"),
			)
		case "SCAN":
			return arr(bulk("0"), strArr("sess:1", "sess:2", "profile:1", "rightonly:1"))
		case "TYPE":
			return "+string\r\n" // profile:<int> changed hash -> string
		case "PTTL":
			return ":-1\r\n" // sess:<int> missing TTL in right (100% vs 0%)
		case "MEMORY":
			return ":1024\r\n"
		case "OBJECT":
			return ":10\r\n"
		default:
			return "+OK\r\n"
		}
		return "+OK\r\n"
	})

	lc, _ := client.New(&config.ResolvedTarget{Addr: leftSrv.addr(), Timeout: 2 * time.Second})
	rc, _ := client.New(&config.ResolvedTarget{Addr: rightSrv.addr(), Timeout: 2 * time.Second})
	defer func() { _ = lc.Close() }()
	defer func() { _ = rc.Close() }()

	rep, err := Compare(context.Background(), lc, rc, "staging", "prod", Options{
		IncludePrefixes: true,
		SampleSize:      100,
	})
	if err != nil {
		t.Fatalf("Compare drift: %v", err)
	}
	if rep.Identical || rep.ExitCode != exitcode.Warning {
		t.Fatalf("expected non-identical Warning exit, got identical=%v exit=%d", rep.Identical, rep.ExitCode)
	}
	if rep.Summary.Breaking == 0 || rep.Summary.Warning == 0 || rep.Summary.Info == 0 {
		t.Fatalf("expected breaking, warning, and info diffs, got summary=%+v", rep.Summary)
	}

	mustHave := []struct {
		cat string
		key string
		sev Severity
	}{
		{"topology", "mode", SeverityBreaking},
		{"topology", "engine", SeverityWarning},
		{"topology", "version", SeverityWarning},
		{"config", "maxmemory-policy", SeverityBreaking},
		{"config", "cluster-enabled", SeverityBreaking},
		{"config", "requirepass", SeverityBreaking},
		{"config", "appendonly", SeverityWarning},
		{"config", "lazyfree-lazy-eviction", SeverityWarning},
		{"config", "list-max-listpack-size", SeverityInfo},
		{"acl", "default", SeverityBreaking},
		{"acl", "disabled", SeverityBreaking},
		{"acl", "leftonly", SeverityBreaking},
		{"acl", "rightonly", SeverityBreaking},
		{"acl", "worker", SeverityWarning},
		{"module", "bf", SeverityBreaking},
		{"module", "timeseries", SeverityBreaking},
		{"module", "search", SeverityWarning},
		{"prefix", "profile:<int> (type)", SeverityBreaking},
		{"prefix", "sess:<int> (ttl)", SeverityWarning},
		{"prefix", "leftonly:<int>", SeverityInfo},
		{"prefix", "rightonly:<int>", SeverityInfo},
	}
	for _, tc := range mustHave {
		d, ok := findDiff(rep.Diffs, tc.cat, tc.key)
		if !ok {
			t.Errorf("missing diff %s/%s", tc.cat, tc.key)
			continue
		}
		if d.Severity != tc.sev {
			t.Errorf("diff %s/%s severity=%s want %s", tc.cat, tc.key, d.Severity, tc.sev)
		}
	}

	// Verify ExitZero overrides non-zero exit code
	repZero, err := Compare(context.Background(), lc, rc, "", "", Options{
		ConfigsOnly: true,
		ExitZero:    true,
	})
	if err != nil {
		t.Fatalf("Compare ConfigsOnly: %v", err)
	}
	if repZero.ExitCode != exitcode.OK {
		t.Fatalf("expected ExitCode=0 with ExitZero, got %d", repZero.ExitCode)
	}
	for _, d := range repZero.Diffs {
		if d.Category != "config" {
			t.Fatalf("ConfigsOnly included non-config diff: %+v", d)
		}
	}

	// Verify ACLsOnly scope
	repACL, err := Compare(context.Background(), lc, rc, "L", "R", Options{ACLsOnly: true})
	if err != nil {
		t.Fatalf("Compare ACLsOnly: %v", err)
	}
	for _, d := range repACL.Diffs {
		if d.Category != "acl" {
			t.Fatalf("ACLsOnly included non-acl diff: %+v", d)
		}
	}
}

func TestCompareRestrictedWarningsAndValidation(t *testing.T) {
	if _, err := Compare(context.Background(), nil, nil, "a", "b", Options{}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for nil clients, got %v", err)
	}

	mkRestricted := func() *mockRESPServer {
		return startMockServer(t, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.0.1\r\nrole:master\r\n")
			case "CONFIG", "ACL", "MODULE":
				return "-NOPERM restricted\r\n"
			default:
				return "+OK\r\n"
			}
		})
	}
	s1 := mkRestricted()
	s2 := mkRestricted()
	c1, _ := client.New(&config.ResolvedTarget{Addr: s1.addr(), Timeout: 2 * time.Second})
	c2, _ := client.New(&config.ResolvedTarget{Addr: s2.addr(), Timeout: 2 * time.Second})
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()

	rep, err := Compare(context.Background(), c1, c2, "left", "right", Options{})
	if err != nil {
		t.Fatalf("Compare restricted: %v", err)
	}
	if !rep.Identical || len(rep.Warnings) < 4 {
		t.Fatalf("expected identical with >=4 warnings, got identical=%v warnings=%v", rep.Identical, rep.Warnings)
	}

	// Verify maxmemory-policy warning when neither side is noeviction
	sev, _ := classifyConfigDiff("maxmemory-policy", "allkeys-lru", "volatile-lru")
	if sev != SeverityWarning {
		t.Fatalf("non-noeviction policy mismatch severity=%s want warning", sev)
	}

	// Verify topology replica asymmetry & patch version drift
	tDiffs := diffTopology(
		EndpointSummary{Mode: "standalone", Engine: "valkey", Version: "8.0.1", Primaries: 1, Replicas: 1},
		EndpointSummary{Mode: "standalone", Engine: "valkey", Version: "8.0.2", Primaries: 2, Replicas: 0},
	)
	if d, ok := findDiff(tDiffs, "topology", "version"); !ok || d.Severity != SeverityInfo {
		t.Fatalf("patch version drift should be info, got %+v", d)
	}
	if d, ok := findDiff(tDiffs, "topology", "replicas"); !ok || d.Severity != SeverityWarning {
		t.Fatalf("1 vs 0 replicas should be warning, got %+v", d)
	}
	if d, ok := findDiff(tDiffs, "topology", "primaries"); !ok || d.Severity != SeverityWarning {
		t.Fatalf("primary count drift should be warning, got %+v", d)
	}
}
