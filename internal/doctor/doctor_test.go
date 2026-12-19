package doctor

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
	"github.com/GBerghoff/keystat/internal/model"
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

func hasFinding(findings []Finding, code string, sev Severity) bool {
	for _, f := range findings {
		if f.Code == code && (sev == "" || f.Severity == sev) {
			return true
		}
	}
	return false
}

func TestRunHealthyStandalone(t *testing.T) {
	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk(strings.Join([]string{
				"valkey_version:8.0.2",
				"redis_mode:standalone",
				"role:master",
				"connected_clients:20",
				"blocked_clients:0",
				"maxclients:10000",
				"rejected_connections:0",
				"used_memory:10485760",
				"maxmemory:104857600",
				"total_system_memory:1073741824",
				"maxmemory_policy:allkeys-lru",
				"mem_fragmentation_ratio:1.10",
				"rdb_last_bgsave_status:ok",
				"aof_enabled:1",
				"aof_last_write_status:ok",
				"instantaneous_ops_per_sec:1200",
				"evicted_keys:0",
				"keyspace_hits:950",
				"keyspace_misses:50",
				"db0:keys=10,expires=10,avg_ttl=60000",
			}, "\r\n"))
		case "SLOWLOG":
			return arr()
		case "LATENCY":
			return arr()
		case "CLIENT":
			return bulk("id=1 addr=127.0.0.1:50000 omem=1024 qbuf=0 cmd=ping\n")
		case "CONFIG":
			return arr(bulk("maxmemory-policy"), bulk("allkeys-lru"), bulk("save"), bulk("900 1"))
		case "ACL":
			return strArr("user default on #deadbeef ~* +@all")
		case "SCAN":
			return arr(bulk("0"), strArr("cache:1", "cache:2"))
		case "TYPE":
			return "+string\r\n"
		case "PTTL":
			return ":60000\r\n"
		case "MEMORY":
			return ":128\r\n"
		case "OBJECT":
			return ":5\r\n"
		default:
			return "+OK\r\n"
		}
	})

	c, err := client.New(&config.ResolvedTarget{Addr: srv.addr(), DisplayURL: "redis://" + srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := Run(context.Background(), c, Options{})
	if err != nil {
		t.Fatalf("Run healthy: %v", err)
	}
	if rep.Summary.Status != "ok" || rep.ExitCode != exitcode.OK || len(rep.Findings) != 0 {
		t.Fatalf("expected healthy ok report, got status=%q exit=%d findings=%+v", rep.Summary.Status, rep.ExitCode, rep.Findings)
	}
	if rep.Summary.Engine != "valkey" || rep.Summary.HitRatePct != 95.0 || rep.Summary.MaxMemPct != 10.0 {
		t.Fatalf("unexpected summary metrics: %+v", rep.Summary)
	}
}

func TestRunUnhealthyStandaloneEndToEnd(t *testing.T) {
	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk(strings.Join([]string{
				"redis_version:7.2.5",
				"redis_mode:standalone",
				"role:master",
				"connected_clients:950",
				"blocked_clients:5",
				"maxclients:1000",
				"rejected_connections:12",
				"used_memory:96468992",          // 92 MiB
				"maxmemory:104857600",           // 100 MiB (92%)
				"total_system_memory:134217728", // 128 MiB (>55%)
				"maxmemory_policy:noeviction",
				"mem_fragmentation_ratio:0.75",
				"rdb_last_bgsave_status:err",
				"aof_enabled:1",
				"aof_last_write_status:err",
				"instantaneous_ops_per_sec:3000",
				"evicted_keys:42",
				"db0:keys=500,expires=0,avg_ttl=0",
			}, "\r\n"))
		case "SLOWLOG":
			return arr(
				arr(":1\r\n", ":1700000000\r\n", ":15000\r\n", strArr("KEYS", "*")),
				arr(":2\r\n", ":1700000001\r\n", ":85000\r\n", strArr("HGETALL", "big:hash")),
			)
		case "LATENCY":
			return arr(arr(bulk("fork"), ":1700000002\r\n", ":250\r\n", ":300\r\n"))
		case "CLIENT":
			return bulk(fmt.Sprintf("id=7 addr=10.0.0.5:44321 omem=%d qbuf=0 cmd=subscribe\n", 40*mib))
		case "CONFIG":
			return arr(bulk("maxmemory-policy"), bulk("noeviction"), bulk("save"), bulk("900 1"))
		case "ACL":
			return strArr("user default on nopass ~* +@all")
		case "SCAN":
			if args[1] == "0" {
				return arr(bulk("1"), strArr("blob:1", "blob:2"))
			}
			return arr(bulk("0"), strArr("blob:3"))
		case "TYPE":
			return "+string\r\n"
		case "PTTL":
			return ":-1\r\n"
		case "MEMORY":
			return ":4096\r\n"
		case "OBJECT":
			return ":100\r\n"
		default:
			return "+OK\r\n"
		}
	})

	c, err := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := Run(context.Background(), c, Options{SampleKeys: 2})
	if err != nil {
		t.Fatalf("Run unhealthy: %v", err)
	}
	if rep.Summary.Status != "fail" || rep.ExitCode != exitcode.Critical {
		t.Fatalf("expected fail/Critical, got status=%q exit=%d", rep.Summary.Status, rep.ExitCode)
	}

	expected := []struct {
		code string
		sev  Severity
	}{
		{"NOEVICTION_NEAR_OOM", SeverityCritical},
		{"ACTIVE_EVICTIONS", SeverityWarning},
		{"MEMORY_SWAP_DETECTED", SeverityCritical},
		{"PERSISTENCE_ERROR", SeverityCritical},
		{"FORK_COW_OOM_RISK", SeverityWarning},
		{"CLIENT_OUTPUT_BUFFER_HOG", SeverityWarning},
		{"CLIENT_CONNECTION_SATURATION", SeverityCritical},
		{"DANGEROUS_SLOWLOG_COMMAND", SeverityWarning},
		{"LATENCY_SPIKE", SeverityWarning},
		{"MISSING_TTL_DOMINANT_PREFIX", SeverityWarning},
	}
	for _, tc := range expected {
		if !hasFinding(rep.Findings, tc.code, tc.sev) {
			t.Errorf("missing expected finding %s (%s); got %+v", tc.code, tc.sev, rep.Findings)
		}
	}
	// Loopback target must NOT trigger UNPROTECTED_DEFAULT_USER
	if hasFinding(rep.Findings, "UNPROTECTED_DEFAULT_USER", "") {
		t.Fatal("UNPROTECTED_DEFAULT_USER should not trigger on loopback target")
	}
	// Verify findings are ordered critical before warning
	seenWarning := false
	for _, f := range rep.Findings {
		if f.Severity == SeverityWarning {
			seenWarning = true
		}
		if f.Severity == SeverityCritical && seenWarning {
			t.Fatalf("critical finding %s appeared after warning", f.Code)
		}
	}
}

func TestRunManagedRestrictedDegradesToWarnings(t *testing.T) {
	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.0\r\nrole:master\r\nmaxmemory:104857600\r\nused_memory:1048576\r\n")
		case "SLOWLOG", "LATENCY", "CLIENT", "CONFIG", "ACL":
			return "-NOPERM command disabled on managed instance\r\n"
		default:
			return "-ERR unexpected\r\n"
		}
	})

	c, _ := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	defer func() { _ = c.Close() }()

	rep, err := Run(context.Background(), c, Options{SkipSample: true})
	if err != nil {
		t.Fatalf("Run restricted: %v", err)
	}
	if len(rep.Warnings) < 5 {
		t.Fatalf("expected >=5 degradation warnings, got %v", rep.Warnings)
	}

	if _, err := Run(context.Background(), nil, Options{}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for nil client, got %v", err)
	}
}

func TestAllClusterReplicationSkewAndSecurityRules(t *testing.T) {
	topo := &client.Topology{
		Mode:            "cluster",
		ClusterState:    "fail",
		SlotsFail:       10,
		UnassignedSlots: 5,
		MigratingSlots:  2,
		ImportingSlots:  1,
		Nodes: []client.NodeSnapshot{
			{
				Addr:       "10.0.1.1:6379",
				Role:       "primary",
				ShardIndex: 0,
				TotalKeys:  10000,
				Info: client.ServerInfo{
					Engine:                 "valkey",
					Version:                "8.0.1",
					UsedMemory:             120 * mib,
					MaxMemory:              140 * mib, // ~85.7%
					MaxMemoryPolicy:        "allkeys-lru",
					MemFragmentationRatio:  1.85,
					InstantaneousOpsPerSec: 4000,
					MaxClients:             1000,
					ConnectedClients:       850,
				},
			},
			{
				Addr:       "10.0.1.2:6379",
				Role:       "primary",
				ShardIndex: 1,
				TotalKeys:  200,
				Info: client.ServerInfo{
					UsedMemory:             10 * mib,
					MaxMemory:              0, // unbounded
					InstantaneousOpsPerSec: 100,
				},
			},
			{
				Addr:       "10.0.1.3:6379",
				Role:       "primary",
				ShardIndex: 2,
				TotalKeys:  250,
				Info: client.ServerInfo{
					UsedMemory:             12 * mib,
					MaxMemory:              100 * mib,
					InstantaneousOpsPerSec: 120,
				},
			},
			{
				Addr:       "10.0.1.4:6379",
				Role:       "primary",
				ShardIndex: 3,
				Err:        "connection refused",
			},
			{
				Addr:       "10.0.1.5:6379",
				Role:       "replica",
				ShardIndex: 0,
				Err:        "i/o timeout",
			},
			{
				Addr:       "10.0.1.6:6379",
				Role:       "replica",
				ShardIndex: 0,
				LinkState:  "connected",
				Info: client.ServerInfo{
					MasterLinkStatus:       "down", // sole reachable replica on shard 0 -> critical
					MasterLastIOSecondsAgo: 2,
				},
			},
			{
				Addr:       "10.0.1.7:6379",
				Role:       "replica",
				ShardIndex: 1,
				LinkState:  "connected",
				Info: client.ServerInfo{
					MasterLinkStatus:       "up",
					MasterLastIOSecondsAgo: 30, // lag warning
				},
			},
			{
				Addr:       "10.0.1.8:6379",
				Role:       "replica",
				ShardIndex: 1,
				LinkState:  "disconnected", // shard 1 still has 10.0.1.7 healthy -> warning
			},
		},
	}

	rep := buildReport(diagnosticInput{
		target: &config.ResolvedTarget{
			Network: "tcp",
			Addr:    "10.0.1.1:6379",
		},
		topo: topo,
		acls: []string{"user default on nopass ~* +@all"},
		prefixRep: &model.PrefixReport{
			Prefixes: []model.PrefixStat{
				{Pattern: "cache:<int>", EstKeys: 500, MemorySharePct: 50, NoTTLPct: 98},
			},
		},
	}, nil)

	checks := []struct {
		code string
		sev  Severity
	}{
		{"CLUSTER_STATE_FAIL", SeverityCritical},
		{"NODE_UNREACHABLE", SeverityCritical},
		{"NODE_UNREACHABLE", SeverityWarning},
		{"STUCK_SLOT_MIGRATION", SeverityWarning},
		{"SHARD_SKEW", SeverityWarning},
		{"HIGH_MEMORY_PRESSURE", SeverityWarning},
		{"UNBOUNDED_MAXMEMORY", SeverityWarning},
		{"HIGH_MEM_FRAGMENTATION", SeverityWarning},
		{"REPLICA_LINK_DOWN", SeverityCritical},
		{"REPLICA_LINK_DOWN", SeverityWarning},
		{"REPLICATION_LAG_HIGH", SeverityWarning},
		{"CLIENT_CONNECTION_SATURATION", SeverityWarning},
		{"MISSING_TTL_DOMINANT_PREFIX", SeverityWarning},
		{"UNPROTECTED_DEFAULT_USER", SeverityWarning},
	}
	for _, tc := range checks {
		if !hasFinding(rep.Findings, tc.code, tc.sev) {
			t.Errorf("expected finding %s (%s) not found", tc.code, tc.sev)
		}
	}

	// Verify loopback helper edge cases
	if !isLoopbackTarget(&config.ResolvedTarget{Network: "unix", Addr: "/tmp/valkey.sock"}) {
		t.Fatal("unix socket should be considered local/loopback")
	}
	if !isLoopbackTarget(&config.ResolvedTarget{Network: "tcp", Addr: "localhost:6379"}) {
		t.Fatal("localhost should be loopback")
	}
	if !isLoopbackTarget(&config.ResolvedTarget{Network: "tcp", Addr: "[::1]:6379"}) {
		t.Fatal("::1 should be loopback")
	}
	if isLoopbackTarget(&config.ResolvedTarget{Network: "tcp", Addr: "redis.prod.internal:6379"}) {
		t.Fatal("remote hostname should not be loopback")
	}
}
