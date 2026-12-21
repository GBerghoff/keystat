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
			recentTS := time.Now().Add(-5 * time.Minute).Unix()
			return arr(arr(bulk("fork"), fmt.Sprintf(":%d\r\n", recentTS), ":250\r\n", ":300\r\n"))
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
		{"MISSING_TTL_DOMINANT_PREFIX", SeverityCritical},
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
					MaxMemoryPolicy:        "volatile-lru",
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
		{"CROSS_SHARD_CONFIG_DRIFT", SeverityWarning},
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

func TestDoctorSaveSlowlogPrefixOrderAndEmptyDBHint(t *testing.T) {
	rep := buildReport(diagnosticInput{
		target: &config.ResolvedTarget{
			Network: "tcp",
			Addr:    "127.0.0.1:6379",
			DB:      0,
		},
		topo: &client.Topology{
			Mode: "standalone",
			Nodes: []client.NodeSnapshot{
				{
					Addr: "127.0.0.1:6379",
					Role: "primary",
					Info: client.ServerInfo{
						Engine:    "valkey",
						Version:   "8.1.0",
						MaxMemory: 100 * mib,
						Keyspace: map[int]client.DBKeyspace{
							2: {Keys: 28, Expires: 4},
						},
					},
				},
			},
		},
		slowlog: []client.SlowlogEntry{
			{Node: "127.0.0.1:6379", ID: 1, DurationUs: 15000, Args: []string{"SAVE"}},
		},
		prefixRep: &model.PrefixReport{
			Prefixes: []model.PrefixStat{
				{Pattern: "alpha:<int>", EstKeys: 200, EstBytes: 10 * mib, MemorySharePct: 36, NoTTLPct: 99},
				{Pattern: "zebra:<int>", EstKeys: 300, EstBytes: 50 * mib, MemorySharePct: 55, NoTTLPct: 98},
			},
		},
	}, nil)

	if !hasFinding(rep.Findings, "DANGEROUS_SLOWLOG_COMMAND", SeverityWarning) {
		t.Fatalf("expected DANGEROUS_SLOWLOG_COMMAND for SAVE, got %+v", rep.Findings)
	}
	if !hasFinding(rep.Findings, "SELECTED_DB_EMPTY", SeverityInfo) {
		t.Fatalf("expected SELECTED_DB_EMPTY info finding, got %+v", rep.Findings)
	}
	var domPrefixes []string
	for _, f := range rep.Findings {
		if f.Code == "MISSING_TTL_DOMINANT_PREFIX" {
			domPrefixes = f.Prefixes
		}
	}
	if len(domPrefixes) != 2 || domPrefixes[0] != "zebra:<int>" || domPrefixes[1] != "alpha:<int>" {
		t.Fatalf("MISSING_TTL_DOMINANT_PREFIX prefixes not ordered by EstBytes desc: %v", domPrefixes)
	}
}

func TestDoctorMissingTTLDominantPrefixPolicyAware(t *testing.T) {
	makeInput := func(usedMem int64, infoPolicy, cfgPolicy string, maxMem int64) diagnosticInput {
		var cfg map[string]string
		if cfgPolicy != "" {
			cfg = map[string]string{"maxmemory-policy": cfgPolicy}
		}
		return diagnosticInput{
			target: &config.ResolvedTarget{Network: "tcp", Addr: "127.0.0.1:6379"},
			topo: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{
					{
						Addr: "127.0.0.1:6379",
						Role: "primary",
						Info: client.ServerInfo{
							Engine:          "valkey",
							Version:         "8.1.0",
							UsedMemory:      usedMem,
							MaxMemory:       maxMem,
							MaxMemoryPolicy: infoPolicy,
						},
					},
				},
			},
			cfg: cfg,
			prefixRep: &model.PrefixReport{
				TTLBuckets: model.TTLBuckets{
					NoTTL:   50,
					Under5m: 600,
					Under1h: 200,
				},
				Prefixes: []model.PrefixStat{
					{Pattern: "sess:<uuid>", EstBytes: 25 * mib, MemorySharePct: 30, NoTTLPct: 99, ExpiringSoonKeys: 600},
					{Pattern: "audit:<int>", EstBytes: 40 * mib, MemorySharePct: 45, NoTTLPct: 96},
					{Pattern: "blob:<hex>", EstBytes: 20 * mib, MemorySharePct: 22, NoTTLPct: 95},
				},
			},
		}
	}

	// allkeys-* policy must NOT fire MISSING_TTL_DOMINANT_PREFIX (or removed rules).
	for _, pol := range []string{"allkeys-lru", "allkeys-lfu", "allkeys-random"} {
		rep := buildReport(makeInput(85*mib, pol, pol, 100*mib), nil)
		if hasFinding(rep.Findings, "MISSING_TTL_DOMINANT_PREFIX", "") {
			t.Fatalf("did not expect MISSING_TTL_DOMINANT_PREFIX under %s: %+v", pol, rep.Findings)
		}
		if hasFinding(rep.Findings, "NOEVICTION_UNBOUNDED_GROWTH", "") || hasFinding(rep.Findings, "TTL_STAMPEDE_RISK", "") {
			t.Fatalf("removed redundant rules must not fire: %+v", rep.Findings)
		}
	}

	// noeviction at <70% memory -> SeverityInfo, sorted by EstBytes desc.
	infoRep := buildReport(makeInput(50*mib, "noeviction", "", 100*mib), nil)
	var infoFinding *Finding
	for i := range infoRep.Findings {
		if infoRep.Findings[i].Code == "MISSING_TTL_DOMINANT_PREFIX" {
			infoFinding = &infoRep.Findings[i]
			break
		}
	}
	if infoFinding == nil || infoFinding.Severity != SeverityInfo {
		t.Fatalf("expected MISSING_TTL_DOMINANT_PREFIX info at 50%% memory under noeviction, got %+v", infoRep.Findings)
	}
	if len(infoFinding.Prefixes) != 3 || infoFinding.Prefixes[0] != "audit:<int>" || infoFinding.Prefixes[1] != "sess:<uuid>" || infoFinding.Prefixes[2] != "blob:<hex>" {
		t.Fatalf("expected prefixes sorted by EstBytes desc, got %v", infoFinding.Prefixes)
	}

	// noeviction with maxmemory=0 -> SeverityInfo.
	unboundedRep := buildReport(makeInput(50*mib, "noeviction", "", 0), nil)
	if !hasFinding(unboundedRep.Findings, "MISSING_TTL_DOMINANT_PREFIX", SeverityInfo) {
		t.Fatalf("expected MISSING_TTL_DOMINANT_PREFIX info when maxmemory=0 under noeviction, got %+v", unboundedRep.Findings)
	}

	// noeviction at 70-84% memory -> SeverityWarning.
	warnRep := buildReport(makeInput(75*mib, "", "noeviction", 100*mib), nil)
	if !hasFinding(warnRep.Findings, "MISSING_TTL_DOMINANT_PREFIX", SeverityWarning) {
		t.Fatalf("expected MISSING_TTL_DOMINANT_PREFIX warning at 75%% memory under noeviction, got %+v", warnRep.Findings)
	}

	// noeviction at >=85% memory -> SeverityCritical.
	critRep := buildReport(makeInput(86*mib, "", "noeviction", 100*mib), nil)
	if !hasFinding(critRep.Findings, "MISSING_TTL_DOMINANT_PREFIX", SeverityCritical) {
		t.Fatalf("expected MISSING_TTL_DOMINANT_PREFIX critical at 86%% memory under noeviction, got %+v", critRep.Findings)
	}

	// volatile-* policy -> SeverityWarning.
	volRep := buildReport(makeInput(40*mib, "volatile-lru", "", 100*mib), nil)
	if !hasFinding(volRep.Findings, "MISSING_TTL_DOMINANT_PREFIX", SeverityWarning) {
		t.Fatalf("expected MISSING_TTL_DOMINANT_PREFIX warning under volatile-lru, got %+v", volRep.Findings)
	}
}

func TestPolicyAwareEvictionMemoryAndNoiseGuards(t *testing.T) {
	t.Run("active evictions severity depends on eviction policy and pressure", func(t *testing.T) {
		allkeysEvict := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{{
					Addr: "10.0.0.1:6379",
					Role: "primary",
					Info: client.ServerInfo{
						UsedMemory:      60 * mib,
						MaxMemory:       100 * mib,
						MaxMemoryPolicy: "allkeys-lru",
						EvictedKeys:     500,
					},
				}},
			},
		})
		if !hasFinding(allkeysEvict.Findings, "ACTIVE_EVICTIONS", SeverityInfo) {
			t.Fatalf("expected ACTIVE_EVICTIONS info under allkeys-lru at 60%%, got %+v", allkeysEvict.Findings)
		}
		if allkeysEvict.Findings[0].Title != "Historical key evictions recorded" {
			t.Fatalf("unexpected title: %q", allkeysEvict.Findings[0].Title)
		}

		volEvict := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{{
					Addr: "10.0.0.1:6379",
					Role: "primary",
					Info: client.ServerInfo{
						UsedMemory:      60 * mib,
						MaxMemory:       100 * mib,
						MaxMemoryPolicy: "volatile-lru",
						EvictedKeys:     12,
					},
				}},
			},
		})
		if !hasFinding(volEvict.Findings, "ACTIVE_EVICTIONS", SeverityWarning) {
			t.Fatalf("expected ACTIVE_EVICTIONS warning under volatile-lru, got %+v", volEvict.Findings)
		}
	})

	t.Run("historical rejected connections emit info without masking critical saturation", func(t *testing.T) {
		connRep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "cluster",
				Nodes: []client.NodeSnapshot{
					{
						Addr: "10.0.0.1:6379",
						Role: "primary",
						Info: client.ServerInfo{
							MaxMemory:           100 * mib,
							MaxClients:          1000,
							ConnectedClients:    50,
							RejectedConnections: 5,
						},
					},
					{
						Addr: "10.0.0.2:6379",
						Role: "primary",
						Info: client.ServerInfo{
							MaxMemory:           100 * mib,
							MaxClients:          1000,
							ConnectedClients:    920,
							RejectedConnections: 0,
						},
					},
				},
			},
		})
		if !hasFinding(connRep.Findings, "CLIENT_CONNECTION_SATURATION", SeverityInfo) {
			t.Fatalf("expected historical rejected_connections info finding, got %+v", connRep.Findings)
		}
		if !hasFinding(connRep.Findings, "CLIENT_CONNECTION_SATURATION", SeverityCritical) {
			t.Fatalf("expected critical finding for 92%% saturated node, got %+v", connRep.Findings)
		}
	})

	t.Run("fork CoW risk requires active persistence when save config is unavailable", func(t *testing.T) {
		cowSafe := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{{
					Addr: "10.0.0.1:6379",
					Role: "primary",
					Info: client.ServerInfo{
						UsedMemory:              80 * mib,
						MaxMemory:               100 * mib,
						TotalSystemMemory:       100 * mib,
						MaxMemoryPolicy:         "allkeys-lru",
						AOFEnabled:              false,
						RDBBgsaveInProgress:     false,
						RDBCurrentBgsaveTimeSec: 0,
						RDBLastBgsaveStatus:     "ok",
					},
				}},
			},
		})
		if hasFinding(cowSafe.Findings, "FORK_COW_OOM_RISK", "") {
			t.Fatalf("FORK_COW_OOM_RISK must not fire when save cfg absent and persistence inactive: %+v", cowSafe.Findings)
		}

		cowActive := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{{
					Addr: "10.0.0.1:6379",
					Role: "primary",
					Info: client.ServerInfo{
						UsedMemory:          80 * mib,
						MaxMemory:           100 * mib,
						TotalSystemMemory:   100 * mib,
						MaxMemoryPolicy:     "allkeys-lru",
						RDBBgsaveInProgress: true,
					},
				}},
			},
		})
		if !hasFinding(cowActive.Findings, "FORK_COW_OOM_RISK", SeverityWarning) {
			t.Fatalf("expected FORK_COW_OOM_RISK when RDBBgsaveInProgress is true, got %+v", cowActive.Findings)
		}
	})

	t.Run("stale latency spike downgrades to info with age", func(t *testing.T) {
		staleLat := EvaluateSnapshot(SnapshotInput{
			Latency: []client.LatencyEvent{{
				Node:      "10.0.0.1:6379",
				Event:     "fork",
				Timestamp: time.Now().Add(-90 * 24 * time.Hour),
				LatestMs:  240,
			}},
		})
		if !hasFinding(staleLat.Findings, "LATENCY_SPIKE", SeverityInfo) {
			t.Fatalf("expected stale LATENCY_SPIKE info finding, got %+v", staleLat.Findings)
		}
		if !strings.Contains(staleLat.Findings[0].Explanation, "90d ago") {
			t.Fatalf("expected stale LATENCY_SPIKE explanation to include event age, got %q", staleLat.Findings[0].Explanation)
		}
	})

	t.Run("replication stream clients skipped by output buffer hog check", func(t *testing.T) {
		replClientRep := EvaluateSnapshot(SnapshotInput{
			Clients: []client.ClientConn{
				{Node: "10.0.0.1:6379", Flags: "S", OMemBytes: 128 * mib},
				{Node: "10.0.0.1:6379", Flags: "M", OMemBytes: 128 * mib},
			},
		})
		if hasFinding(replClientRep.Findings, "CLIENT_OUTPUT_BUFFER_HOG", "") {
			t.Fatalf("replication stream connections should not trigger CLIENT_OUTPUT_BUFFER_HOG: %+v", replClientRep.Findings)
		}
	})

	t.Run("memory pressure thresholds respect policy and primary role", func(t *testing.T) {
		memRep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{
					{
						Addr: "10.0.0.1:6379",
						Role: "primary",
						Info: client.ServerInfo{
							UsedMemory:      88 * mib,
							MaxMemory:       100 * mib,
							MaxMemoryPolicy: "allkeys-lru",
						},
					},
					{
						Addr: "10.0.0.2:6379",
						Role: "replica",
						Info: client.ServerInfo{
							UsedMemory:      95 * mib,
							MaxMemory:       100 * mib,
							MaxMemoryPolicy: "noeviction",
						},
					},
				},
			},
		})
		if hasFinding(memRep.Findings, "NOEVICTION_NEAR_OOM", "") {
			t.Fatalf("replica should not trigger NOEVICTION_NEAR_OOM when primary exists: %+v", memRep.Findings)
		}
		for _, f := range memRep.Findings {
			if f.Code == "HIGH_MEMORY_PRESSURE" && strings.Contains(strings.Join(f.Nodes, ","), "10.0.0.1:6379") {
				t.Fatalf("allkeys-lru primary at 88%% should not trigger HIGH_MEMORY_PRESSURE: %+v", f)
			}
		}
		allkeys96 := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{{
					Addr: "10.0.0.1:6379",
					Role: "primary",
					Info: client.ServerInfo{
						UsedMemory:      96 * mib,
						MaxMemory:       100 * mib,
						MaxMemoryPolicy: "allkeys-lru",
					},
				}},
			},
		})
		if !hasFinding(allkeys96.Findings, "HIGH_MEMORY_PRESSURE", SeverityWarning) {
			t.Fatalf("allkeys-lru at 96%% should trigger HIGH_MEMORY_PRESSURE: %+v", allkeys96.Findings)
		}
	})

	t.Run("tailored slowlog advice and locked-down default ACL", func(t *testing.T) {
		saveOnlyRep := EvaluateSnapshot(SnapshotInput{
			Slowlog: []client.SlowlogEntry{
				{Node: "10.0.0.1:6379", DurationUs: 10000, Args: []string{"SAVE"}},
			},
		})
		if len(saveOnlyRep.Findings) != 1 || !strings.Contains(saveOnlyRep.Findings[0].Fix, "BGSAVE") || strings.Contains(saveOnlyRep.Findings[0].Fix, "SMEMBERS") {
			t.Fatalf("expected tailored SAVE fix mentioning BGSAVE without SMEMBERS, got %+v", saveOnlyRep.Findings)
		}

		flushOnlyRep := EvaluateSnapshot(SnapshotInput{
			Slowlog: []client.SlowlogEntry{
				{Node: "10.0.0.1:6379", DurationUs: 10000, Args: []string{"FLUSHALL"}},
			},
		})
		if len(flushOnlyRep.Findings) != 1 || !strings.Contains(flushOnlyRep.Findings[0].Fix, "FLUSH") || strings.Contains(flushOnlyRep.Findings[0].Fix, "SMEMBERS") {
			t.Fatalf("expected tailored FLUSH fix without SMEMBERS, got %+v", flushOnlyRep.Findings)
		}

		lockedDefault := EvaluateSnapshot(SnapshotInput{
			Target: &config.ResolvedTarget{Network: "tcp", Addr: "redis.prod.internal:6379"},
			ACLs:   []string{"user default on nopass -@all +ping"},
		})
		if hasFinding(lockedDefault.Findings, "UNPROTECTED_DEFAULT_USER", "") {
			t.Fatalf("locked-down '-@all +ping' default user must not trigger UNPROTECTED_DEFAULT_USER: %+v", lockedDefault.Findings)
		}
	})
}

func TestDoctorReplicationBacklogPersistenceAndSummaryMetrics(t *testing.T) {
	topo := &client.Topology{
		Mode: "cluster",
		Nodes: []client.NodeSnapshot{
			{
				ID:         "p1",
				Addr:       "10.0.2.1:6379",
				Role:       "primary",
				ShardIndex: 0,
				TotalKeys:  1000,
				Info: client.ServerInfo{
					Engine:                  "valkey",
					Version:                 "8.0.1",
					UsedMemory:              20 * mib,
					MaxMemory:               100 * mib,
					MaxMemoryPolicy:         "allkeys-lru",
					InstantaneousOpsPerSec:  1200,
					ConnectedClients:        10,
					BlockedClients:          1,
					EvictedKeys:             5,
					RejectedConnections:     1,
					KeyspaceHits:            100,
					KeyspaceMisses:          100,
					AOFLastBgrewriteStatus:  "err",
					RDBBgsaveInProgress:     true,
					RDBCurrentBgsaveTimeSec: 350,
					LatestForkUsec:          310_000,
					MasterReplOffset:        1_000_000,
					ReplBacklogSize:         500_000,
				},
			},
			{
				ID:         "p2",
				Addr:       "10.0.2.2:6379",
				Role:       "primary",
				ShardIndex: 1,
				TotalKeys:  1000,
				Info: client.ServerInfo{
					Engine:                   "valkey",
					Version:                  "8.0.2",
					UsedMemory:               20 * mib,
					MaxMemory:                200 * mib,
					MaxMemoryPolicy:          "volatile-lru",
					InstantaneousOpsPerSec:   800,
					ConnectedClients:         15,
					BlockedClients:           2,
					EvictedKeys:              0,
					KeyspaceHits:             0,
					KeyspaceMisses:           0,
					AOFRewriteInProgress:     true,
					AOFCurrentRewriteTimeSec: 700,
				},
			},
			{
				ID:         "r1",
				MasterID:   "p1",
				Addr:       "10.0.2.3:6379",
				Role:       "replica",
				ShardIndex: 0,
				TotalKeys:  1000,
				Info: client.ServerInfo{
					UsedMemory:             20 * mib,
					MaxMemory:              100 * mib,
					InstantaneousOpsPerSec: 1200, // write replay on replica must not inflate primary OpsPerSec
					ConnectedClients:       40,
					BlockedClients:         3,
					EvictedKeys:            999,
					RejectedConnections:    77,
					KeyspaceHits:           800,
					KeyspaceMisses:         0,
					MasterLinkStatus:       "up",
					SlaveReplOffset:        600_000, // lag 400_000 > 250_000 (backlog/2) -> Warning
				},
			},
			{
				ID:         "r2",
				MasterID:   "p2",
				Addr:       "10.0.2.4:6379",
				Role:       "replica",
				ShardIndex: 1,
				TotalKeys:  1000,
				Info: client.ServerInfo{
					InstantaneousOpsPerSec: 800,
					MasterLinkStatus:       "up",
					SyncPartialErr:         3, // historical counter without active lag -> Info
				},
			},
		},
	}

	rep := EvaluateSnapshot(SnapshotInput{Topology: topo})

	if rep.Summary.TotalKeys != 2000 {
		t.Fatalf("TotalKeys=%d want 2000 (primaries only)", rep.Summary.TotalKeys)
	}
	if rep.Summary.OpsPerSec != 2000 {
		t.Fatalf("OpsPerSec=%d want 2000 (primaries only)", rep.Summary.OpsPerSec)
	}
	if rep.Summary.EvictedKeys != 5 || rep.Summary.RejectedConnections != 1 {
		t.Fatalf("expected primary-only EvictedKeys=5 RejectedConnections=1, got %+v", rep.Summary)
	}
	if rep.Summary.ConnectedClients != 65 || rep.Summary.BlockedClients != 6 {
		t.Fatalf("expected all-node ConnectedClients=65 BlockedClients=6, got %+v", rep.Summary)
	}
	if rep.Summary.HitRatePct != 90.0 {
		t.Fatalf("HitRatePct=%.2f want 90.0 (including replica read hits)", rep.Summary.HitRatePct)
	}

	for _, tc := range []struct {
		code string
		sev  Severity
	}{
		{"AOF_BGREWRITE_FAILED", SeverityCritical},
		{"STUCK_BACKGROUND_SAVE", SeverityWarning},
		{"SLOW_FORK_LATENCY", SeverityWarning},
		{"REPLICATION_BACKLOG_RISK", SeverityWarning},
		{"REPLICATION_BACKLOG_RISK", SeverityInfo},
		{"CROSS_SHARD_CONFIG_DRIFT", SeverityWarning},
	} {
		if !hasFinding(rep.Findings, tc.code, tc.sev) {
			t.Errorf("missing expected finding %s (%s); got %+v", tc.code, tc.sev, rep.Findings)
		}
	}

	// Replica-only fallback when zero primaries are reachable.
	repFallback := EvaluateSnapshot(SnapshotInput{
		Topology: &client.Topology{
			Mode: "standalone",
			Nodes: []client.NodeSnapshot{{
				Addr: "10.0.2.9:6379",
				Role: "replica",
				Info: client.ServerInfo{InstantaneousOpsPerSec: 450},
			}},
		},
	})
	if repFallback.Summary.OpsPerSec != 450 {
		t.Fatalf("expected replica fallback OpsPerSec=450, got %d", repFallback.Summary.OpsPerSec)
	}

	if SeverityRank(SeverityCritical) >= SeverityRank(SeverityWarning) || SeverityRank(SeverityWarning) >= SeverityRank(SeverityInfo) {
		t.Fatalf("unexpected SeverityRank ordering: crit=%d warn=%d info=%d",
			SeverityRank(SeverityCritical), SeverityRank(SeverityWarning), SeverityRank(SeverityInfo))
	}
}

func TestPubSubFootprintAndSlotAssignmentSkew(t *testing.T) {
	topo := &client.Topology{
		Mode:          "cluster",
		SlotsAssigned: 16384,
		Nodes: []client.NodeSnapshot{
			{
				Addr:       "10.0.0.1:6379",
				Role:       "primary",
				ShardIndex: 0,
				SlotCount:  12288,
				Info: client.ServerInfo{
					PubSubChannels:      40,
					PubSubPatterns:      620,
					PubSubShardChannels: 12,
				},
			},
			{
				Addr:       "10.0.0.2:6379",
				Role:       "primary",
				ShardIndex: 1,
				SlotCount:  4096,
			},
			{
				Addr:       "10.0.0.3:6379",
				Role:       "primary",
				ShardIndex: 2,
				SlotCount:  0,
			},
		},
	}
	clients := []client.ClientConn{
		{
			Node:      "10.0.0.1:6379",
			Addr:      "10.0.9.15:51234",
			Flags:     "P",
			PSub:      620,
			OMemBytes: 12 << 20, // 12 MiB (>= 8 MiB pubsub soft limit, < 32 MiB general limit)
		},
	}

	rep := EvaluateSnapshot(SnapshotInput{Topology: topo, Clients: clients})
	for _, tc := range []struct {
		code string
		sev  Severity
	}{
		{"SHARD_SKEW", SeverityWarning},
		{"PUBSUB_PATTERN_FANOUT", SeverityWarning},
		{"PUBSUB_SUBSCRIBER_BACKPRESSURE", SeverityWarning},
	} {
		if !hasFinding(rep.Findings, tc.code, tc.sev) {
			t.Fatalf("missing expected finding %s (%s); got %+v", tc.code, tc.sev, rep.Findings)
		}
	}

	topo.Nodes[0].Info.PubSubPatterns = 5500
	repCrit := EvaluateSnapshot(SnapshotInput{Topology: topo})
	if !hasFinding(repCrit.Findings, "PUBSUB_PATTERN_FANOUT", SeverityCritical) {
		t.Fatalf("expected critical PUBSUB_PATTERN_FANOUT at >=5000 patterns, got %+v", repCrit.Findings)
	}
}

func TestTwoShardAndZeroMedianShardSkew(t *testing.T) {
	t.Run("two_shard_keys_500_vs_50000_is_critical", func(t *testing.T) {
		rep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "cluster",
				Nodes: []client.NodeSnapshot{
					{Addr: "10.0.0.1:6379", Role: "primary", ShardIndex: 0, TotalKeys: 500, Info: client.ServerInfo{MaxMemory: 512 * mib}},
					{Addr: "10.0.0.2:6379", Role: "primary", ShardIndex: 1, TotalKeys: 50000, Info: client.ServerInfo{MaxMemory: 512 * mib}},
				},
			},
		})
		if !hasFinding(rep.Findings, "SHARD_SKEW", SeverityCritical) {
			t.Fatalf("expected critical SHARD_SKEW for 500 vs 50000 keys, got %+v", rep.Findings)
		}
	})

	t.Run("two_shard_keys_0_vs_50000_is_critical", func(t *testing.T) {
		rep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "cluster",
				Nodes: []client.NodeSnapshot{
					{Addr: "10.0.0.1:6379", Role: "primary", ShardIndex: 0, TotalKeys: 0, Info: client.ServerInfo{MaxMemory: 512 * mib}},
					{Addr: "10.0.0.2:6379", Role: "primary", ShardIndex: 1, TotalKeys: 50000, Info: client.ServerInfo{MaxMemory: 512 * mib}},
				},
			},
		})
		if !hasFinding(rep.Findings, "SHARD_SKEW", SeverityCritical) {
			t.Fatalf("expected critical SHARD_SKEW for 0 vs 50000 keys, got %+v", rep.Findings)
		}
	})

	t.Run("two_shard_memory_32mib_vs_256mib_is_critical", func(t *testing.T) {
		rep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "cluster",
				Nodes: []client.NodeSnapshot{
					{Addr: "10.0.0.1:6379", Role: "primary", ShardIndex: 0, Info: client.ServerInfo{UsedMemory: 32 * mib, MaxMemory: 512 * mib}},
					{Addr: "10.0.0.2:6379", Role: "primary", ShardIndex: 1, Info: client.ServerInfo{UsedMemory: 256 * mib, MaxMemory: 512 * mib}},
				},
			},
		})
		if !hasFinding(rep.Findings, "SHARD_SKEW", SeverityCritical) {
			t.Fatalf("expected critical SHARD_SKEW for 32 MiB vs 256 MiB, got %+v", rep.Findings)
		}
	})

	t.Run("two_shard_moderate_skew_is_warning_and_balanced_is_clean", func(t *testing.T) {
		warnRep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "cluster",
				Nodes: []client.NodeSnapshot{
					{Addr: "10.0.0.1:6379", Role: "primary", ShardIndex: 0, TotalKeys: 10000, Info: client.ServerInfo{MaxMemory: 512 * mib}},
					{Addr: "10.0.0.2:6379", Role: "primary", ShardIndex: 1, TotalKeys: 30000, Info: client.ServerInfo{MaxMemory: 512 * mib}},
				},
			},
		})
		if !hasFinding(warnRep.Findings, "SHARD_SKEW", SeverityWarning) {
			t.Fatalf("expected warning SHARD_SKEW for 10k vs 30k keys, got %+v", warnRep.Findings)
		}

		okRep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "cluster",
				Nodes: []client.NodeSnapshot{
					{Addr: "10.0.0.1:6379", Role: "primary", ShardIndex: 0, TotalKeys: 20000, Info: client.ServerInfo{MaxMemory: 512 * mib}},
					{Addr: "10.0.0.2:6379", Role: "primary", ShardIndex: 1, TotalKeys: 25000, Info: client.ServerInfo{MaxMemory: 512 * mib}},
				},
			},
		})
		if hasFinding(okRep.Findings, "SHARD_SKEW", "") {
			t.Fatalf("did not expect SHARD_SKEW for balanced 20k vs 25k cluster, got %+v", okRep.Findings)
		}
	})

	t.Run("three_shard_zero_median_skew", func(t *testing.T) {
		rep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "cluster",
				Nodes: []client.NodeSnapshot{
					{Addr: "10.0.0.1:6379", Role: "primary", ShardIndex: 0, TotalKeys: 0, Info: client.ServerInfo{MaxMemory: 512 * mib}},
					{Addr: "10.0.0.2:6379", Role: "primary", ShardIndex: 1, TotalKeys: 0, Info: client.ServerInfo{MaxMemory: 512 * mib}},
					{Addr: "10.0.0.3:6379", Role: "primary", ShardIndex: 2, TotalKeys: 50000, Info: client.ServerInfo{MaxMemory: 512 * mib}},
				},
			},
		})
		if !hasFinding(rep.Findings, "SHARD_SKEW", SeverityWarning) {
			t.Fatalf("expected SHARD_SKEW warning for 0/0/50000 3-shard cluster, got %+v", rep.Findings)
		}
	})
}

func TestVolatilePolicyLowTTLOOMRisk(t *testing.T) {
	mkTopo := func(policy string, usedPct int64, keys, expires int64) *client.Topology {
		return &client.Topology{
			Mode: "standalone",
			Nodes: []client.NodeSnapshot{{
				Addr:      "10.0.0.1:6379",
				Role:      "primary",
				TotalKeys: keys,
				Info: client.ServerInfo{
					Engine:          "valkey",
					Version:         "8.1.0",
					UsedMemory:      usedPct * mib,
					MaxMemory:       100 * mib,
					MaxMemoryPolicy: policy,
					Keyspace:        map[int]client.DBKeyspace{0: {Keys: keys, Expires: expires}},
				},
			}},
		}
	}

	warnRep := EvaluateSnapshot(SnapshotInput{Topology: mkTopo("volatile-lru", 86, 1000, 10)})
	if !hasFinding(warnRep.Findings, "VOLATILE_POLICY_NO_TTL_OOM", SeverityWarning) {
		t.Fatalf("expected VOLATILE_POLICY_NO_TTL_OOM warning at 86%% with 1%% TTLs, got %+v", warnRep.Findings)
	}

	critRep := EvaluateSnapshot(SnapshotInput{Topology: mkTopo("volatile-lfu", 92, 5000, 0)})
	if !hasFinding(critRep.Findings, "VOLATILE_POLICY_NO_TTL_OOM", SeverityCritical) {
		t.Fatalf("expected VOLATILE_POLICY_NO_TTL_OOM critical at 92%% with 0%% TTLs, got %+v", critRep.Findings)
	}

	safeRep := EvaluateSnapshot(SnapshotInput{Topology: mkTopo("volatile-ttl", 92, 5000, 500)})
	if hasFinding(safeRep.Findings, "VOLATILE_POLICY_NO_TTL_OOM", "") {
		t.Fatalf("did not expect VOLATILE_POLICY_NO_TTL_OOM when 10%% of keys have TTLs, got %+v", safeRep.Findings)
	}
}

func TestAlternativeEngineAndServerlessGuards(t *testing.T) {
	t.Run("dragonfly_suppresses_jemalloc_fork_and_unbounded_without_host_ram", func(t *testing.T) {
		rep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{{
					Addr: "10.0.0.1:6379",
					Role: "primary",
					Info: client.ServerInfo{
						Engine:                "dragonfly",
						Version:               "1.25.0",
						UsedMemory:            128 * mib,
						MaxMemory:             0,
						TotalSystemMemory:     0,
						MemFragmentationRatio: 0.72,
						AOFEnabled:            true,
						Raw:                   map[string]string{"dragonfly_version": "1.25.0"},
					},
				}},
			},
		})
		for _, code := range []string{"MEMORY_SWAP_DETECTED", "HIGH_MEM_FRAGMENTATION", "FORK_COW_OOM_RISK", "UNBOUNDED_MAXMEMORY"} {
			if hasFinding(rep.Findings, code, "") {
				t.Errorf("Dragonfly should suppress %s, got %+v", code, rep.Findings)
			}
		}
	})

	t.Run("serverless_proxy_suppresses_swap_fork_and_unbounded_maxmemory", func(t *testing.T) {
		rep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "serverless",
				Nodes: []client.NodeSnapshot{{
					Addr: "cache.serverless.internal:6379",
					Role: "primary",
					Info: client.ServerInfo{
						Engine:                "redis",
						Version:               "7.2.0-serverless",
						Mode:                  "serverless",
						UsedMemory:            200 * mib,
						MaxMemory:             0,
						TotalSystemMemory:     0,
						MemFragmentationRatio: 0.65,
						AOFEnabled:            true,
						Raw:                   map[string]string{"redis_version": "7.2.0-serverless", "os": "ElastiCache Serverless"},
					},
				}},
			},
		})
		for _, code := range []string{"MEMORY_SWAP_DETECTED", "FORK_COW_OOM_RISK", "UNBOUNDED_MAXMEMORY"} {
			if hasFinding(rep.Findings, code, "") {
				t.Errorf("serverless proxy should suppress %s, got %+v", code, rep.Findings)
			}
		}
	})

	t.Run("kvrocks_suppresses_swap_and_fork_cow", func(t *testing.T) {
		rep := EvaluateSnapshot(SnapshotInput{
			Topology: &client.Topology{
				Mode: "standalone",
				Nodes: []client.NodeSnapshot{{
					Addr: "10.0.0.2:6666",
					Role: "primary",
					Info: client.ServerInfo{
						Engine:                "kvrocks",
						Version:               "2.10.0",
						UsedMemory:            128 * mib,
						MaxMemory:             0,
						TotalSystemMemory:     200 * mib,
						MemFragmentationRatio: 0.50,
						AOFEnabled:            true,
						Raw:                   map[string]string{"kvrocks_version": "2.10.0"},
					},
				}},
			},
			Config: map[string]string{"save": "900 1"},
		})
		for _, code := range []string{"MEMORY_SWAP_DETECTED", "FORK_COW_OOM_RISK"} {
			if hasFinding(rep.Findings, code, "") {
				t.Errorf("Kvrocks should suppress %s, got %+v", code, rep.Findings)
			}
		}
	})
}
