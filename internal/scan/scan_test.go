package scan

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

func (s *mockRESPServer) addr() string {
	return s.ln.Addr().String()
}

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
				reply := s.handler(args)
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

func bulk(s string) string {
	return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s)
}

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

type mockKey struct {
	keyType string
	pttlMs  int64
	mem     int64
	idle    int64
	length  int64
}

func TestRunStandaloneSampledDedupeAndExtrapolation(t *testing.T) {
	keys := map[string]mockKey{
		"sess:550e8400-e29b-41d4-a716-446655440000": {keyType: "string", pttlMs: 120_000, mem: 512, idle: 10},
		"sess:550e8400-e29b-41d4-a716-446655440001": {keyType: "string", pttlMs: 600_000, mem: 1024, idle: 40},
		"user:alice@example.com:profile":            {keyType: "hash", pttlMs: -1, mem: 2048, idle: 500},
		"user:bob@example.com:profile":              {keyType: "hash", pttlMs: -1, mem: 4096, idle: 900},
		"static:config":                             {keyType: "string", pttlMs: -1, mem: 128, idle: 5},
		"vanished:none":                             {keyType: "none", pttlMs: -1, mem: 0, idle: 0},
		"vanished:pttl":                             {keyType: "string", pttlMs: -2, mem: 64, idle: 0},
		"vanished:nullmem":                          {keyType: "string", pttlMs: -1, mem: -999, idle: 0},
	}

	var sawMatch atomic.Value
	srv := startMockServer(t, func(args []string) string {
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.1\r\nredis_mode:standalone\r\nrole:master\r\ndb0:keys=100,expires=20,avg_ttl=300000\r\n")
		case "SCAN":
			for i := 2; i+1 < len(args); i += 2 {
				if strings.EqualFold(args[i], "MATCH") {
					sawMatch.Store(args[i+1])
				}
			}
			switch args[1] {
			case "0":
				return arr(bulk("1"), strArr(
					"sess:550e8400-e29b-41d4-a716-446655440000",
					"sess:550e8400-e29b-41d4-a716-446655440000", // duplicate in same page
					"user:alice@example.com:profile",
					"vanished:none",
				))
			case "1":
				return arr(bulk("2"), strArr(
					"sess:550e8400-e29b-41d4-a716-446655440000", // duplicate across pages
					"sess:550e8400-e29b-41d4-a716-446655440001",
					"user:bob@example.com:profile",
					"vanished:pttl",
					"vanished:nullmem",
				))
			default:
				return arr(bulk("0"), strArr("static:config"))
			}
		case "TYPE":
			return "+" + keys[args[1]].keyType + "\r\n"
		case "PTTL":
			return fmt.Sprintf(":%d\r\n", keys[args[1]].pttlMs)
		case "MEMORY":
			if keys[args[2]].mem == -999 {
				return "$-1\r\n"
			}
			return fmt.Sprintf(":%d\r\n", keys[args[2]].mem)
		case "OBJECT":
			return fmt.Sprintf(":%d\r\n", keys[args[2]].idle)
		default:
			return "-ERR unexpected\r\n"
		}
	})

	c, err := client.New(&config.ResolvedTarget{
		Addr:       srv.addr(),
		DisplayURL: "redis://" + srv.addr(),
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	// 1. Sampled scan stopping before cursor 0 -> extrapolation & confidence interval
	var progressCalls atomic.Int32
	rep, err := Run(context.Background(), c, Options{
		SampleSize: 4,
		BatchSize:  4, // clamped to 16
		TopN:       10,
		SortBy:     "mem",
		OnProgress: func(sampled, target int64) {
			progressCalls.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("Run sampled: %v", err)
	}
	if rep.Source != "live" || rep.Exact {
		t.Fatalf("expected live non-exact report, got source=%q exact=%v", rep.Source, rep.Exact)
	}
	if rep.SampledKeys != 4 || rep.TotalDBKeys != 100 {
		t.Fatalf("sampled=%d totalDB=%d", rep.SampledKeys, rep.TotalDBKeys)
	}
	if rep.EstTotalBytes != rep.SampledBytes*25 {
		t.Fatalf("EstTotalBytes=%d want %d", rep.EstTotalBytes, rep.SampledBytes*25)
	}
	wantConf := math.Round((100.0*1.96/math.Sqrt(4))*100) / 100
	if rep.ConfidencePct != wantConf {
		t.Fatalf("ConfidencePct=%v want %v", rep.ConfidencePct, wantConf)
	}
	if progressCalls.Load() == 0 {
		t.Fatal("expected OnProgress to be called")
	}
	if len(rep.Prefixes) != 2 {
		t.Fatalf("expected 2 prefixes, got %+v", rep.Prefixes)
	}
	// Highest memory prefix first: user:<email>:profile
	if rep.Prefixes[0].Pattern != "user:<email>:profile" {
		t.Fatalf("first prefix = %q", rep.Prefixes[0].Pattern)
	}
	if strings.Contains(rep.Prefixes[0].ExampleKey, "alice@example.com") || strings.Contains(rep.Prefixes[0].ExampleKey, "bob@example.com") {
		t.Fatalf("ExampleKey leaked email PII: %q", rep.Prefixes[0].ExampleKey)
	}
	if rep.Prefixes[0].EstKeys != 50 || rep.Prefixes[0].NoTTLPct != 100 {
		t.Fatalf("unexpected user prefix stats: %+v", rep.Prefixes[0])
	}
	if rep.Prefixes[1].Pattern != "sess:<uuid>" || rep.Prefixes[1].ExpiringSoonKeys != 1 || rep.Prefixes[1].AvgTTLSeconds != 360 {
		t.Fatalf("unexpected sess prefix stats: %+v", rep.Prefixes[1])
	}
	if strings.Contains(rep.Prefixes[1].ExampleKey, "550e8400") {
		t.Fatalf("ExampleKey leaked UUID: %q", rep.Prefixes[1].ExampleKey)
	}

	// 2. Full scan with pattern -> passes MATCH and sets Exact=true
	repFull, err := Run(context.Background(), c, Options{
		Full:      true,
		Pattern:   "sess:*",
		BatchSize: 512, // clamped to 256
		TopN:      2,
		SortBy:    "idle",
	})
	if err != nil {
		t.Fatalf("Run full: %v", err)
	}
	if !repFull.Exact || repFull.ConfidencePct != 0 {
		t.Fatalf("expected exact full scan, exact=%v conf=%v", repFull.Exact, repFull.ConfidencePct)
	}
	if got, _ := sawMatch.Load().(string); got != "sess:*" {
		t.Fatalf("expected MATCH sess:*, got %q", got)
	}
	if len(repFull.Prefixes) != 2 {
		t.Fatalf("expected TopN=2 trimming, got %d", len(repFull.Prefixes))
	}
	if repFull.Prefixes[0].Pattern != "user:<email>:profile" || repFull.Prefixes[0].IdleP95Seconds != 900 {
		t.Fatalf("expected idle sort highest p95 first, got %+v", repFull.Prefixes[0])
	}
}

func TestRunMemoryFallbackAndLFUIdleError(t *testing.T) {
	keyMeta := map[string]mockKey{
		"s:1":      {keyType: "string", pttlMs: -1, length: 120},
		"h:1":      {keyType: "hash", pttlMs: 10000, length: 5},
		"l:1":      {keyType: "list", pttlMs: -1, length: 4},
		"set:1":    {keyType: "set", pttlMs: -1, length: 3},
		"z:1":      {keyType: "zset", pttlMs: -1, length: 2},
		"stream:1": {keyType: "stream", pttlMs: -1, length: 6},
		"mod:1":    {keyType: "ReJSON-RL", pttlMs: -1, length: 0},
	}

	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("redis_version:5.0.0\r\nrole:master\r\ndb0:keys=7,expires=1,avg_ttl=10000\r\n")
		case "SCAN":
			return arr(bulk("0"), strArr("s:1", "h:1", "l:1", "set:1", "z:1", "stream:1", "mod:1"))
		case "TYPE":
			return "+" + keyMeta[args[1]].keyType + "\r\n"
		case "PTTL":
			return fmt.Sprintf(":%d\r\n", keyMeta[args[1]].pttlMs)
		case "MEMORY":
			return "-ERR unknown command 'MEMORY'\r\n"
		case "OBJECT":
			return "-ERR An LFU maxmemory policy is selected, idle time not tracked\r\n"
		case "STRLEN", "HLEN", "LLEN", "SCARD", "ZCARD", "XLEN":
			return fmt.Sprintf(":%d\r\n", keyMeta[args[1]].length)
		default:
			return "-ERR unexpected\r\n"
		}
	})

	c, err := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := Run(context.Background(), c, Options{SortBy: "keys"})
	if err != nil {
		t.Fatalf("Run fallback: %v", err)
	}
	if rep.SampledKeys != 7 {
		t.Fatalf("SampledKeys=%d want 7", rep.SampledKeys)
	}
	if rep.SampledBytes <= 0 || rep.EstTotalBytes != rep.SampledBytes {
		t.Fatalf("expected positive fallback bytes, got sampled=%d est=%d", rep.SampledBytes, rep.EstTotalBytes)
	}
	if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "MEMORY USAGE unavailable") {
		t.Fatalf("expected MEMORY USAGE fallback warning, got %v", rep.Warnings)
	}
	if len(rep.TypeCounts) != 7 {
		t.Fatalf("expected 7 types recorded, got %+v", rep.TypeCounts)
	}
}

func TestRunClusterPreferReplicaAndMultiShardAllocation(t *testing.T) {
	var rep0Scanned, pri1Scanned atomic.Bool

	mkShardHandler := func(role string, keysCount int64, shardKeys []string, scannedFlag *atomic.Bool) func([]string) string {
		return func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "READONLY":
				return "+OK\r\n"
			case "INFO":
				return bulk(fmt.Sprintf(
					"valkey_version:8.0.2\r\nredis_mode:cluster\r\ncluster_enabled:1\r\nrole:%s\r\nmaster_link_status:up\r\ndb0:keys=%d,expires=0,avg_ttl=0\r\n",
					role, keysCount,
				))
			case "SCAN":
				if scannedFlag != nil {
					scannedFlag.Store(true)
				}
				return arr(bulk("0"), strArr(shardKeys...))
			case "TYPE":
				return "+string\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY":
				return ":256\r\n"
			case "OBJECT":
				return ":30\r\n"
			default:
				return "+OK\r\n"
			}
		}
	}

	rep0 := startMockServer(t, mkShardHandler("slave", 9000, []string{"orders:1", "orders:2"}, &rep0Scanned))
	pri1 := startMockServer(t, mkShardHandler("master", 100, []string{"cart:10"}, &pri1Scanned))

	r0Host, r0Port, _ := net.SplitHostPort(rep0.addr())
	p1Host, p1Port, _ := net.SplitHostPort(pri1.addr())

	var p0Addr string
	pri0 := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.2\r\nredis_mode:cluster\r\ncluster_enabled:1\r\nrole:master\r\ndb0:keys=9000,expires=0,avg_ttl=0\r\n")
		case "CLUSTER":
			switch strings.ToUpper(args[1]) {
			case "INFO":
				return bulk("cluster_state:ok\r\ncluster_slots_assigned:16384\r\ncluster_slots_ok:16384\r\ncluster_size:2\r\n")
			case "SHARDS":
				p0Host, p0Port, _ := net.SplitHostPort(p0Addr)
				return arr(
					arr(
						bulk("slots"), arr(":0\r\n", ":8191\r\n"),
						bulk("nodes"), arr(
							arr(bulk("id"), bulk("p0"), bulk("endpoint"), bulk(p0Host), bulk("port"), ":"+p0Port+"\r\n", bulk("role"), bulk("master"), bulk("health"), bulk("online")),
							arr(bulk("id"), bulk("r0"), bulk("endpoint"), bulk(r0Host), bulk("port"), ":"+r0Port+"\r\n", bulk("role"), bulk("replica"), bulk("health"), bulk("online")),
						),
					),
					arr(
						bulk("slots"), arr(":8192\r\n", ":16383\r\n"),
						bulk("nodes"), arr(
							arr(bulk("id"), bulk("p1"), bulk("endpoint"), bulk(p1Host), bulk("port"), ":"+p1Port+"\r\n", bulk("role"), bulk("master"), bulk("health"), bulk("online")),
						),
					),
				)
			case "NODES":
				return bulk("")
			}
		}
		return "+OK\r\n"
	})
	p0Addr = pri0.addr()

	c, err := client.New(&config.ResolvedTarget{Addr: pri0.addr(), Cluster: true, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := Run(context.Background(), c, Options{
		SampleSize:    200,
		PreferReplica: true,
		SortBy:        "nottl",
	})
	if err != nil {
		t.Fatalf("Run cluster: %v", err)
	}
	if !rep.UsedReplica {
		t.Fatal("expected UsedReplica=true")
	}
	if !rep0Scanned.Load() || !pri1Scanned.Load() {
		t.Fatalf("expected rep0 (%v) and pri1 (%v) scanned", rep0Scanned.Load(), pri1Scanned.Load())
	}
	if rep.SampledKeys != 3 || len(rep.ScannedNodes) != 2 {
		t.Fatalf("unexpected cluster scan summary: sampled=%d nodes=%v", rep.SampledKeys, rep.ScannedNodes)
	}
}

func TestAdaptivePacingAndErrors(t *testing.T) {
	// Unit test paceBatch directly
	nextBatch, sleepDur := paceBatch(1*time.Millisecond, 10*time.Millisecond, 64)
	if nextBatch != 32 || sleepDur != 10*time.Millisecond {
		t.Fatalf("paceBatch fast->slow got batch=%d sleep=%v", nextBatch, sleepDur)
	}
	nextBatch, sleepDur = paceBatch(1*time.Millisecond, 100*time.Millisecond, 20)
	if nextBatch != minBatchSize || sleepDur != maxPacingSleep {
		t.Fatalf("paceBatch cap got batch=%d sleep=%v", nextBatch, sleepDur)
	}
	nextBatch, sleepDur = paceBatch(10*time.Millisecond, 15*time.Millisecond, 64)
	if nextBatch != 64 || sleepDur != 0 {
		t.Fatalf("paceBatch within threshold got batch=%d sleep=%v", nextBatch, sleepDur)
	}

	// Nil client
	if _, err := Run(context.Background(), nil, Options{}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for nil client, got %v", err)
	}

	// Context cancellation during slow pipeline pacing
	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.0\r\nrole:master\r\ndb0:keys=10,expires=0,avg_ttl=0\r\n")
		case "SCAN":
			if args[1] == "0" {
				return arr(bulk("1"), strArr("k:1"))
			}
			return arr(bulk("0"), strArr("k:2"))
		case "TYPE":
			time.Sleep(8 * time.Millisecond)
			return "+string\r\n"
		case "PTTL":
			return ":-1\r\n"
		case "MEMORY":
			return ":100\r\n"
		case "OBJECT":
			return ":1\r\n"
		default:
			return "+OK\r\n"
		}
	})
	c, _ := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	defer func() { _ = c.Close() }()

	if rep, err := Run(context.Background(), c, Options{SampleSize: 10, BatchSize: 64}); err != nil || rep.SampledKeys != 2 {
		t.Fatalf("paced scan failed: rep=%+v err=%v", rep, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepContext(ctx, time.Second); err == nil {
		t.Fatal("expected canceled error from sleepContext")
	}
}

func TestAllocateShardQuotasAndReservoir(t *testing.T) {
	// Proportional with minimum floor for tiny shard
	targets := []client.ScanTarget{
		{ShardIndex: 0, EstDBKeys: 100_000},
		{ShardIndex: 1, EstDBKeys: 200},
		{ShardIndex: 2, EstDBKeys: 0},
	}
	quotas := allocateShardQuotas(targets, 1000, false)
	if quotas[0]+quotas[1]+quotas[2] != 1000 {
		t.Fatalf("quotas sum=%d want 1000 (%v)", quotas[0]+quotas[1]+quotas[2], quotas)
	}
	if quotas[1] < 50 {
		t.Fatalf("small non-empty shard quota=%d want >= 50", quotas[1])
	}
	if quotas[2] != 0 {
		t.Fatalf("empty shard quota=%d want 0", quotas[2])
	}

	// All zero EstDBKeys -> split evenly
	zeroTargets := []client.ScanTarget{{ShardIndex: 0}, {ShardIndex: 1}, {ShardIndex: 2}}
	zQuotas := allocateShardQuotas(zeroTargets, 10, false)
	if zQuotas[0] != 4 || zQuotas[1] != 3 || zQuotas[2] != 3 {
		t.Fatalf("zero-key quotas = %v, want [4 3 3]", zQuotas)
	}

	// Reservoir sampling above maxIdleSamples
	var ir idleReservoir
	for i := int64(1); i <= 700; i++ {
		ir.add(i)
	}
	p50, p95 := ir.percentiles()
	if len(ir.samples) != maxIdleSamples || p50 <= 0 || p95 < p50 {
		t.Fatalf("unexpected reservoir percentiles: len=%d p50=%d p95=%d", len(ir.samples), p50, p95)
	}
	if strconv.Itoa(len(ir.samples)) != "512" {
		t.Fatalf("unexpected sample count")
	}
}

func TestScanSafetyBoundsAndPipelineChunking(t *testing.T) {
	t.Run("empty cursor stops cleanly with warning", func(t *testing.T) {
		srv := startMockServer(t, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("role:master\r\ndb0:keys=10,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				return arr(bulk(""), strArr())
			default:
				return "+OK\r\n"
			}
		})
		c, _ := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
		defer func() { _ = c.Close() }()

		rep, err := Run(context.Background(), c, Options{SampleSize: 10})
		if err != nil {
			t.Fatalf("Run empty cursor error: %v", err)
		}
		if rep.Exact || len(rep.Warnings) == 0 {
			t.Fatalf("expected non-exact report with warning for empty cursor, got exact=%v warnings=%v", rep.Exact, rep.Warnings)
		}
	})

	t.Run("zero-progress SCAN loop aborts at 1000 iterations", func(t *testing.T) {
		var scanCalls atomic.Int32
		srv := startMockServer(t, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("role:master\r\ndb0:keys=100,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				n := scanCalls.Add(1)
				return arr(bulk(strconv.Itoa(int(n))), strArr())
			default:
				return "+OK\r\n"
			}
		})
		c, _ := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 5 * time.Second})
		defer func() { _ = c.Close() }()

		rep, err := Run(context.Background(), c, Options{SampleSize: 10})
		if err != nil {
			t.Fatalf("Run zero-progress error: %v", err)
		}
		if scanCalls.Load() != maxEmptyScanIterations {
			t.Fatalf("expected %d SCAN calls, got %d", maxEmptyScanIterations, scanCalls.Load())
		}
		if rep.Exact || len(rep.Warnings) == 0 {
			t.Fatalf("expected warning on zero-progress abort, got exact=%v warnings=%v", rep.Exact, rep.Warnings)
		}
	})

	t.Run("seen bound aborts vanished-key flood", func(t *testing.T) {
		var page atomic.Int32
		srv := startMockServer(t, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("role:master\r\ndb0:keys=100000,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				p := page.Add(1)
				batch := make([]string, 500)
				for i := range batch {
					batch[i] = fmt.Sprintf("vanish:%d:%d", p, i)
				}
				return arr(bulk(strconv.Itoa(int(p))), strArr(batch...))
			case "TYPE":
				return "+none\r\n"
			case "PTTL":
				return ":-2\r\n"
			case "MEMORY", "OBJECT":
				return "$-1\r\n"
			default:
				return "+OK\r\n"
			}
		})
		c, _ := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 5 * time.Second})
		defer func() { _ = c.Close() }()

		rep, err := Run(context.Background(), c, Options{SampleSize: 1})
		if err != nil {
			t.Fatalf("Run vanished flood error: %v", err)
		}
		if rep.Exact || len(rep.Warnings) == 0 {
			t.Fatalf("expected warning on seen-key bound abort, got exact=%v warnings=%v", rep.Exact, rep.Warnings)
		}
	})

	t.Run("oversized SCAN page is chunked to maxBatchSize", func(t *testing.T) {
		const totalKeys = 600
		pageKeys := make([]string, totalKeys)
		for i := range totalKeys {
			pageKeys[i] = fmt.Sprintf("item:%d", i)
		}
		var typeCalls atomic.Int32
		srv := startMockServer(t, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("role:master\r\ndb0:keys=600,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				return arr(bulk("0"), strArr(pageKeys...))
			case "TYPE":
				typeCalls.Add(1)
				return "+string\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY":
				return ":64\r\n"
			case "OBJECT":
				return ":5\r\n"
			default:
				return "+OK\r\n"
			}
		})
		c, _ := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 5 * time.Second})
		defer func() { _ = c.Close() }()

		rep, err := Run(context.Background(), c, Options{Full: true, BatchSize: 256})
		if err != nil {
			t.Fatalf("Run oversized page error: %v", err)
		}
		if rep.SampledKeys != totalKeys || typeCalls.Load() != totalKeys {
			t.Fatalf("sampled=%d typeCalls=%d want %d", rep.SampledKeys, typeCalls.Load(), totalKeys)
		}
	})
}
