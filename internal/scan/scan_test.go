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

	t.Run("sampled scan stopping before cursor 0 extrapolates and computes FPC margin", func(t *testing.T) {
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
		wantConf := model.Round2(100.0 * 1.96 * 0.5 / math.Sqrt(4) * math.Sqrt((100.0-4.0)/(100.0-1.0)))
		if rep.ConfidencePct != wantConf {
			t.Fatalf("ConfidencePct=%v want %v", rep.ConfidencePct, wantConf)
		}
		if rep.NoTTLKeys != 50 || rep.NoTTLKeys != rep.TTLBuckets.NoTTL || rep.NoTTLPct != 50 {
			t.Fatalf("unexpected scaled NoTTL report fields: noTTL=%d bucketNoTTL=%d pct=%v", rep.NoTTLKeys, rep.TTLBuckets.NoTTL, rep.NoTTLPct)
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
		if rep.Prefixes[0].EstKeys != 50 || rep.Prefixes[0].NoTTLKeys != 50 || rep.Prefixes[0].NoTTLPct != 100 {
			t.Fatalf("unexpected user prefix stats: %+v", rep.Prefixes[0])
		}
		if rep.Prefixes[1].Pattern != "sess:<uuid>" || rep.Prefixes[1].ExpiringSoonKeys != 25 || rep.Prefixes[1].AvgTTLSeconds != 360 {
			t.Fatalf("unexpected sess prefix stats: %+v", rep.Prefixes[1])
		}
		if strings.Contains(rep.Prefixes[1].ExampleKey, "550e8400") {
			t.Fatalf("ExampleKey leaked UUID: %q", rep.Prefixes[1].ExampleKey)
		}
	})

	t.Run("full scan with pattern passes MATCH and sets Exact", func(t *testing.T) {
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
		if repFull.Pattern != "sess:*" {
			t.Fatalf("expected repFull.Pattern=sess:*, got %q", repFull.Pattern)
		}
		if len(repFull.Prefixes) != 2 {
			t.Fatalf("expected TopN=2 trimming, got %d", len(repFull.Prefixes))
		}
		if repFull.Prefixes[0].Pattern != "user:<email>:profile" || repFull.Prefixes[0].IdleP95Seconds != 900 {
			t.Fatalf("expected idle sort highest p95 first, got %+v", repFull.Prefixes[0])
		}
	})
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
	elemsByKey := make(map[string]int64, len(rep.TopKeys))
	for _, bk := range rep.TopKeys {
		elemsByKey[bk.Key] = bk.Elements
	}
	if elemsByKey["stream:1"] != 6 || elemsByKey["h:1"] != 5 || elemsByKey["s:1"] != 0 {
		t.Fatalf("unexpected fallback TopKeys elements: %+v", elemsByKey)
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
	// Slow batch (> 2*budget) halves batch size, sleeps batchDur/2 capped at maxPacingSleep, and resets fastStreak.
	// baseline=max(1ms,2ms)=2ms, batchKeys=64 -> budget=max(15ms,8*2ms)=16ms, 2*budget=32ms.
	nextBatch, sleepDur, streak := paceBatch(1*time.Millisecond, 40*time.Millisecond, 64, 64, 64, 2)
	if nextBatch != 32 || sleepDur != 20*time.Millisecond || streak != 0 {
		t.Fatalf("paceBatch slow got batch=%d sleep=%v streak=%d", nextBatch, sleepDur, streak)
	}
	nextBatch, sleepDur, streak = paceBatch(1*time.Millisecond, 100*time.Millisecond, 64, 20, 64, 1)
	if nextBatch != minBatchSize || sleepDur != maxPacingSleep || streak != 0 {
		t.Fatalf("paceBatch cap got batch=%d sleep=%v streak=%d", nextBatch, sleepDur, streak)
	}
	// Moderate batch (budget/2 < batchDur <= 2*budget) holds steady and resets fastStreak.
	nextBatch, sleepDur, streak = paceBatch(1*time.Millisecond, 20*time.Millisecond, 64, 32, 64, 2)
	if nextBatch != 32 || sleepDur != 0 || streak != 0 {
		t.Fatalf("paceBatch moderate got batch=%d sleep=%v streak=%d", nextBatch, sleepDur, streak)
	}
	// Bidirectional recovery: 3 consecutive fast batches (<= budget/2) step batch up by +16 toward targetBatch.
	curBatch, curStreak := 32, 0
	for step := range 3 {
		curBatch, sleepDur, curStreak = paceBatch(1*time.Millisecond, 4*time.Millisecond, 32, curBatch, 64, curStreak)
		if sleepDur != 0 {
			t.Fatalf("fast step %d unexpectedly slept %v", step, sleepDur)
		}
	}
	if curBatch != 48 || curStreak != 0 {
		t.Fatalf("expected recovery 32->48 after 3 fast batches, got batch=%d streak=%d", curBatch, curStreak)
	}
	// Step up caps at targetBatch.
	curBatch, _, curStreak = paceBatch(1*time.Millisecond, 4*time.Millisecond, 48, 60, 64, 2)
	if curBatch != 64 || curStreak != 0 {
		t.Fatalf("expected recovery cap at targetBatch=64, got batch=%d streak=%d", curBatch, curStreak)
	}
	// Empty-SCAN pacing triggers on slow page (> 2*baseline) or every 16th empty page.
	if shouldPaceEmptyScan(2*time.Millisecond, 3*time.Millisecond, 5) {
		t.Fatal("fast non-multiple empty scan page should not pace")
	}
	if !shouldPaceEmptyScan(2*time.Millisecond, 5*time.Millisecond, 1) {
		t.Fatal("slow empty scan page (>2*baseline) should pace")
	}
	if !shouldPaceEmptyScan(2*time.Millisecond, 1*time.Millisecond, 16) {
		t.Fatal("every 16th empty scan page should pace")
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

	// Weighted multi-shard reservoir merge via model.IdleReservoir.
	bigShard := model.NewIdleReservoir()
	for i := int64(1); i <= 700; i++ {
		bigShard.Add(100 + (i % 10))
	}
	smallShard := model.NewIdleReservoir()
	for i := int64(1); i <= 5; i++ {
		smallShard.Add(99999)
	}
	merged := model.NewIdleReservoir()
	merged.Merge(bigShard)
	merged.Merge(smallShard)
	p50, p95 := merged.Percentiles()
	if merged.Seen() != 705 || p50 < 100 || p50 > 110 || p95 < p50 || p95 > 200 {
		t.Fatalf("unexpected weighted reservoir percentiles: seen=%d p50=%d p95=%d", merged.Seen(), p50, p95)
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

func TestRunPopulatesEngineVersionAndOtherDBHint(t *testing.T) {
	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:9.0.0\r\nredis_mode:standalone\r\nrole:master\r\ndb2:keys=28,expires=5,avg_ttl=60000\r\n")
		case "SCAN":
			return arr(bulk("0"), strArr())
		default:
			return "+OK\r\n"
		}
	})

	c, err := client.New(&config.ResolvedTarget{
		Addr:       srv.addr(),
		DisplayURL: "valkey://" + srv.addr(),
		DB:         0,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := Run(context.Background(), c, Options{SampleSize: 100})
	if err != nil {
		t.Fatalf("Run empty db0: %v", err)
	}
	if rep.Engine != "valkey" || rep.Version != "9.0.0" {
		t.Fatalf("expected Engine=valkey Version=9.0.0, got %q %q", rep.Engine, rep.Version)
	}
	if rep.TotalDBKeys != 0 {
		t.Fatalf("expected TotalDBKeys=0, got %d", rep.TotalDBKeys)
	}
	wantWarn := "selected db0 is empty; other databases contain keys (db2: 28) - pass -n <db>"
	if len(rep.Warnings) != 1 || rep.Warnings[0] != wantWarn {
		t.Fatalf("Warnings = %v, want [%q]", rep.Warnings, wantWarn)
	}
}

func TestTTLBucketsAndTopKeys(t *testing.T) {
	keys := map[string]mockKey{
		"tie:beta":                      {keyType: "string", pttlMs: -1, mem: 1000, idle: 10},
		"tie:alpha":                     {keyType: "string", pttlMs: -1, mem: 1000, idle: 20},
		"secret:sk_live_1234567890abcd": {keyType: "string", pttlMs: 120_000, mem: 4096, idle: 5},
		"ttl:5m":                        {keyType: "hash", pttlMs: 5 * 60 * 1000, mem: 2048, idle: 15},
		"ttl:1h":                        {keyType: "list", pttlMs: 60 * 60 * 1000, mem: 512, idle: 30},
		"ttl:24h":                       {keyType: "set", pttlMs: 24 * 60 * 60 * 1000, mem: 256, idle: 40},
		"ttl:7d":                        {keyType: "zset", pttlMs: 7 * 24 * 60 * 60 * 1000, mem: 128, idle: 50},
	}

	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "SELECT":
			return "+OK\r\n"
		case "INFO":
			return bulk("valkey_version:8.1.0\r\nredis_mode:standalone\r\nrole:master\r\ndb3:keys=70,expires=50,avg_ttl=60000\r\n")
		case "SCAN":
			if args[1] == "0" {
				return arr(bulk("1"), strArr(
					"tie:beta",
					"tie:alpha",
					"secret:sk_live_1234567890abcd",
					"ttl:5m",
				))
			}
			return arr(bulk("0"), strArr("ttl:1h", "ttl:24h", "ttl:7d"))
		case "TYPE":
			return "+" + keys[args[1]].keyType + "\r\n"
		case "PTTL":
			return fmt.Sprintf(":%d\r\n", keys[args[1]].pttlMs)
		case "MEMORY":
			return fmt.Sprintf(":%d\r\n", keys[args[2]].mem)
		case "OBJECT":
			return fmt.Sprintf(":%d\r\n", keys[args[2]].idle)
		default:
			return "-ERR unexpected\r\n"
		}
	})

	c, err := client.New(&config.ResolvedTarget{
		Addr:       srv.addr(),
		DisplayURL: "valkey://" + srv.addr() + "/3",
		DB:         3,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	t.Run("exact full scan populates TTLBuckets and redacted TopKeys", func(t *testing.T) {
		repExact, err := Run(context.Background(), c, Options{Full: true})
		if err != nil {
			t.Fatalf("Run full: %v", err)
		}
		if !repExact.Exact {
			t.Fatal("expected Exact=true")
		}
		b := repExact.TTLBuckets
		if b.NoTTL != 2 || b.Under5m != 1 || b.Under1h != 1 || b.Under24h != 1 || b.Under7d != 1 || b.Over7d != 1 {
			t.Fatalf("unexpected exact TTLBuckets: %+v", b)
		}
		if b.Total() != repExact.SampledKeys || b.NoTTL != repExact.NoTTLKeys {
			t.Fatalf("exact TTLBuckets mismatch: total=%d sampled=%d noTTL=%d repNoTTL=%d",
				b.Total(), repExact.SampledKeys, b.NoTTL, repExact.NoTTLKeys)
		}
		if len(repExact.TopKeys) != 7 {
			t.Fatalf("expected 7 TopKeys, got %d", len(repExact.TopKeys))
		}
		if strings.Contains(repExact.TopKeys[0].Key, "sk_live_") || !strings.Contains(repExact.TopKeys[0].Key, "[REDACTED]") {
			t.Fatalf("TopKeys[0] did not redact secret: %+v", repExact.TopKeys[0])
		}
		if repExact.TopKeys[0].DB != 3 || repExact.TopKeys[0].EstBytes != 4096 || repExact.TopKeys[0].PTTLMs != 120_000 {
			t.Fatalf("unexpected TopKeys[0]: %+v", repExact.TopKeys[0])
		}
		if repExact.TopKeys[1].Key != "ttl:5m" || repExact.TopKeys[2].Key != "tie:alpha" || repExact.TopKeys[3].Key != "tie:beta" {
			t.Fatalf("unexpected TopKeys order/tie-break: %+v", repExact.TopKeys[:4])
		}
	})

	t.Run("sampled scan scales TTLBuckets and NoTTLKeys consistently", func(t *testing.T) {
		repSampled, err := Run(context.Background(), c, Options{SampleSize: 4, TopKeysN: 2})
		if err != nil {
			t.Fatalf("Run sampled: %v", err)
		}
		if repSampled.Exact {
			t.Fatal("expected Exact=false for sampled scan")
		}
		// Sampled page 0 has: 2 NoTTL (35), 1 Under5m (18), 1 Under1h (18)
		sb := repSampled.TTLBuckets
		if sb.NoTTL != 35 || sb.Under5m != 18 || sb.Under1h != 18 || sb.Under24h != 0 || sb.Under7d != 0 || sb.Over7d != 0 {
			t.Fatalf("unexpected sampled TTLBuckets: %+v", sb)
		}
		if repSampled.NoTTLKeys != 35 || repSampled.NoTTLPct != 50 {
			t.Fatalf("expected scaled NoTTLKeys=35 NoTTLPct=50, got %d (%.2f%%)", repSampled.NoTTLKeys, repSampled.NoTTLPct)
		}
		if len(repSampled.TopKeys) != 2 {
			t.Fatalf("expected TopKeysN=2 to cap TopKeys, got %d", len(repSampled.TopKeys))
		}
	})

	t.Run("TopKeysN=-1 disables TopKeys", func(t *testing.T) {
		repOff, err := Run(context.Background(), c, Options{Full: true, TopKeysN: -1})
		if err != nil {
			t.Fatalf("Run TopKeysN=-1: %v", err)
		}
		if len(repOff.TopKeys) != 0 {
			t.Fatalf("expected empty TopKeys when TopKeysN=-1, got %d", len(repOff.TopKeys))
		}
	})
}

func TestPerShardLatchingForLFUAndMemoryFallback(t *testing.T) {
	var (
		objectCalls atomic.Int32
		memoryCalls atomic.Int32
		strlenCalls atomic.Int32
		hlenCalls   atomic.Int32
	)

	// 3 SCAN pages of 2 keys each (6 keys total).
	// Batch 1 triggers LFU error on OBJECT IDLETIME and NOPERM on MEMORY USAGE.
	// Batches 2 and 3 must latch and skip both OBJECT and MEMORY commands.
	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.1.0\r\nredis_mode:standalone\r\nrole:master\r\ndb0:keys=6,expires=0,avg_ttl=0\r\n")
		case "SCAN":
			switch args[1] {
			case "0":
				return arr(bulk("1"), strArr("s:1", "h:1"))
			case "1":
				return arr(bulk("2"), strArr("s:2", "h:2"))
			default:
				return arr(bulk("0"), strArr("s:3", "h:3"))
			}
		case "TYPE":
			if strings.HasPrefix(args[1], "h:") {
				return "+hash\r\n"
			}
			return "+string\r\n"
		case "PTTL":
			return ":-1\r\n"
		case "MEMORY":
			memoryCalls.Add(1)
			return "-NOPERM this user has no permissions to run the 'memory|usage' command\r\n"
		case "OBJECT":
			objectCalls.Add(1)
			return "-ERR An LFU maxmemory policy is selected, idle time not tracked\r\n"
		case "STRLEN":
			strlenCalls.Add(1)
			return ":100\r\n"
		case "HLEN":
			hlenCalls.Add(1)
			return ":4\r\n"
		default:
			return "-ERR unexpected\r\n"
		}
	})

	c, err := client.New(&config.ResolvedTarget{
		Addr:       srv.addr(),
		DisplayURL: "valkey://" + srv.addr(),
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	topo, err := c.DiscoverTopology(context.Background())
	if err != nil {
		t.Fatalf("DiscoverTopology: %v", err)
	}

	rep, err := Run(context.Background(), c, Options{
		Full:     true,
		Pattern:  "  *  ",
		Topology: topo,
	})
	if err != nil {
		t.Fatalf("Run latched scan: %v", err)
	}
	if rep.SampledKeys != 6 {
		t.Fatalf("SampledKeys = %d, want 6", rep.SampledKeys)
	}
	if rep.Pattern != "" {
		t.Fatalf("Pattern = %q, want normalized empty string for '*'", rep.Pattern)
	}
	// Only the first batch (2 keys) should have issued MEMORY and OBJECT commands.
	if got := objectCalls.Load(); got != 2 {
		t.Fatalf("OBJECT IDLETIME calls = %d, want 2 (latched after batch 1)", got)
	}
	if got := memoryCalls.Load(); got != 2 {
		t.Fatalf("MEMORY USAGE calls = %d, want 2 (latched after batch 1)", got)
	}
	// All 6 keys (3 strings, 3 hashes) must have been sized via fallback length commands.
	if got := strlenCalls.Load(); got != 3 {
		t.Fatalf("STRLEN calls = %d, want 3", got)
	}
	if got := hlenCalls.Load(); got != 3 {
		t.Fatalf("HLEN calls = %d, want 3", got)
	}
	if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "MEMORY USAGE unavailable") {
		t.Fatalf("expected MEMORY USAGE fallback warning, got %v", rep.Warnings)
	}
}

func TestWildcardPatternNormalizationAndFilteredEarlyStopWarning(t *testing.T) {
	var sawMatch atomic.Bool
	srv := startMockServer(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.1.0\r\nrole:master\r\ndb0:keys=100,expires=0,avg_ttl=0\r\n")
		case "SCAN":
			for i := 2; i < len(args); i++ {
				if strings.EqualFold(args[i], "MATCH") {
					sawMatch.Store(true)
				}
			}
			return arr(bulk("1"), strArr("sess:1", "sess:2", "sess:3", "sess:4"))
		case "TYPE":
			return "+string\r\n"
		case "PTTL":
			return ":-1\r\n"
		case "MEMORY":
			return ":200\r\n"
		case "OBJECT":
			return ":10\r\n"
		default:
			return "+OK\r\n"
		}
	})

	c, err := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	t.Run("star pattern normalizes to unfiltered extrapolation", func(t *testing.T) {
		sawMatch.Store(false)
		repStar, err := Run(context.Background(), c, Options{Pattern: "*", SampleSize: 4})
		if err != nil {
			t.Fatalf("Run '*': %v", err)
		}
		if sawMatch.Load() {
			t.Fatal("normalized '*' pattern should not send MATCH to SCAN")
		}
		if repStar.Pattern != "" {
			t.Fatalf("repStar.Pattern = %q, want empty", repStar.Pattern)
		}
		if repStar.EstTotalBytes != 200*100 || repStar.NoTTLKeys != 100 || repStar.ConfidencePct <= 0 {
			t.Fatalf("'*' did not extrapolate cleanly: estBytes=%d noTTL=%d conf=%v",
				repStar.EstTotalBytes, repStar.NoTTLKeys, repStar.ConfidencePct)
		}
	})

	t.Run("filtered scan stopping at sample limit zeroes margin and warns", func(t *testing.T) {
		repPat, err := Run(context.Background(), c, Options{Pattern: "sess:*", SampleSize: 4})
		if err != nil {
			t.Fatalf("Run 'sess:*': %v", err)
		}
		if repPat.ConfidencePct != 0 {
			t.Fatalf("filtered early stop ConfidencePct = %v, want 0", repPat.ConfidencePct)
		}
		if repPat.EstTotalBytes != repPat.SampledBytes {
			t.Fatalf("filtered scan should not extrapolate bytes: est=%d sampled=%d", repPat.EstTotalBytes, repPat.SampledBytes)
		}
		wantWarn := "pattern scan stopped at sample limit before completing keyspace traversal; counts and bytes reflect matched sample only"
		var found bool
		for _, w := range repPat.Warnings {
			if w == wantWarn {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing early-stop pattern warning in %v", repPat.Warnings)
		}
	})
}

func TestOutlierSkewWarningAndMultiShardStratifiedScaling(t *testing.T) {
	c, err := client.New(&config.ResolvedTarget{Addr: "127.0.0.1:6379", DisplayURL: "valkey://cluster"})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	t.Run("heavy-tail outlier triggers skew warning", func(t *testing.T) {
		sr := &shardResult{
			target:          client.ScanTarget{Addr: "10.0.0.1:6379", EstDBKeys: 1000},
			typeCounts:      map[string]int{},
			topKeys:         model.NewBigKeyHeap(15, defaultTopKeys, maxTopKeys),
			prefixes:        map[string]*shardPrefixAccum{},
			completedCursor: false,
		}
		// 1 giant 100 KiB outlier + 3 small 100 B keys -> MaxKeyBytes*scale >= EstTotalBytes/4.
		sr.recordSample(keySample{rawKey: "blob:1", keyType: "string", pttlMs: -1, memBytes: 100 * 1024})
		sr.recordSample(keySample{rawKey: "tiny:1", keyType: "string", pttlMs: -1, memBytes: 100})
		sr.recordSample(keySample{rawKey: "tiny:2", keyType: "string", pttlMs: -1, memBytes: 100})
		sr.recordSample(keySample{rawKey: "tiny:3", keyType: "string", pttlMs: -1, memBytes: 100})

		rep := mergeShardResults([]*shardResult{sr}, c, normalizeOptions(Options{SampleSize: 4}), false, time.Millisecond)
		wantWarn := "large outlier key sampled; key_share_margin_pct bounds key-count share while extrapolated byte totals carry higher variance"
		var found bool
		for _, w := range rep.Warnings {
			if w == wantWarn {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected outlier skew warning, got %v", rep.Warnings)
		}
	})

	t.Run("multi-shard uneven scale weights NoTTL, ExpiringSoon, and AvgTTL", func(t *testing.T) {
		// Shard 0: 10,000 keys, 2 sampled -> scale = 5000.
		//   alpha:1 (NoTTL), shared:1 (TTL 100s, expiring soon)
		s0 := &shardResult{
			target:     client.ScanTarget{Addr: "10.0.0.1:6379", EstDBKeys: 10_000},
			typeCounts: map[string]int{},
			topKeys:    model.NewBigKeyHeap(15, defaultTopKeys, maxTopKeys),
			prefixes:   map[string]*shardPrefixAccum{},
		}
		s0.recordSample(keySample{rawKey: "alpha:1", keyType: "string", pttlMs: -1, memBytes: 100})
		s0.recordSample(keySample{rawKey: "shared:1", keyType: "string", pttlMs: 100_000, memBytes: 100})

		// Shard 1: 100 keys, 10 sampled -> scale = 10.
		//   beta:1..8 (8 NoTTL -> scaled 80), shared:2..3 (2 keys with TTL 1000s -> scaled 20)
		s1 := &shardResult{
			target:     client.ScanTarget{Addr: "10.0.0.2:6379", EstDBKeys: 100},
			typeCounts: map[string]int{},
			topKeys:    model.NewBigKeyHeap(15, defaultTopKeys, maxTopKeys),
			prefixes:   map[string]*shardPrefixAccum{},
		}
		for i := range 8 {
			s1.recordSample(keySample{rawKey: fmt.Sprintf("beta:%d", i), keyType: "string", pttlMs: -1, memBytes: 100})
		}
		s1.recordSample(keySample{rawKey: "shared:2", keyType: "string", pttlMs: 1_000_000, memBytes: 100})
		s1.recordSample(keySample{rawKey: "shared:3", keyType: "string", pttlMs: 1_000_000, memBytes: 100})

		rep := mergeShardResults([]*shardResult{s0, s1}, c, normalizeOptions(Options{SampleSize: 12, SortBy: "nottl"}), false, time.Millisecond)

		// alpha:<int> has 1 sampled NoTTL scaled to 5000, so --sort nottl MUST rank it above beta:<int> (8 sampled, scaled 80).
		if len(rep.Prefixes) < 3 || rep.Prefixes[0].Pattern != "alpha:<int>" || rep.Prefixes[0].NoTTLKeys != 5000 {
			t.Fatalf("expected alpha:<int> (5000 NoTTL) ranked first under --sort nottl, got %+v", rep.Prefixes)
		}
		if rep.Prefixes[1].Pattern != "beta:<int>" || rep.Prefixes[1].NoTTLKeys != 80 {
			t.Fatalf("expected beta:<int> (80 NoTTL) ranked second, got %+v", rep.Prefixes[1])
		}
		// shared:<int>: shard0 contributes 5000 keys @ 100s (expiring soon), shard1 contributes 20 keys @ 1000s.
		// Weighted AvgTTL = (5000*100 + 20*1000) / 5020 = 103.58 -> 104s (NOT unweighted (100+2000)/3 = 700s!).
		shared := rep.Prefixes[2]
		if shared.Pattern != "shared:<int>" || shared.ExpiringSoonKeys != 5000 || shared.AvgTTLSeconds != 104 {
			t.Fatalf("unexpected stratified shared:<int> stats: %+v", shared)
		}
		// Report NoTTLKeys matches TTLBuckets.NoTTL = 5080 out of 10100 total DB keys.
		if rep.NoTTLKeys != 5080 || rep.NoTTLKeys != rep.TTLBuckets.NoTTL {
			t.Fatalf("report NoTTLKeys=%d TTLBuckets.NoTTL=%d want 5080", rep.NoTTLKeys, rep.TTLBuckets.NoTTL)
		}
		wantPct := model.Pct(5080, 10_100)
		if rep.NoTTLPct != wantPct {
			t.Fatalf("report NoTTLPct=%v want %v", rep.NoTTLPct, wantPct)
		}
	})
}

func TestOutlierSafeExtrapolationAndMinKeyBytes(t *testing.T) {
	const (
		tenMiB     int64 = 10 << 20
		sixteenMiB int64 = 16 << 20
	)

	c, err := client.New(&config.ResolvedTarget{Addr: "127.0.0.1:6379", DisplayURL: "valkey://cluster"})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	t.Run("same-prefix 10 MiB outlier among 400 small keys stays bounded and tracks MinKeyBytes", func(t *testing.T) {
		sr := &shardResult{
			target:          client.ScanTarget{Addr: "10.0.0.1:6379", EstDBKeys: 401},
			usedMemory:      sixteenMiB,
			typeCounts:      map[string]int{},
			topKeys:         model.NewBigKeyHeap(15, defaultTopKeys, maxTopKeys),
			prefixes:        map[string]*shardPrefixAccum{},
			completedCursor: false,
		}
		// 10% sample (40 keys): 1x 10 MiB outlier + 39x 200 B keys under the same prefix.
		sr.recordSample(keySample{rawKey: "item:0", keyType: "string", pttlMs: -1, memBytes: tenMiB})
		for i := 1; i <= 39; i++ {
			sr.recordSample(keySample{rawKey: fmt.Sprintf("item:%d", i), keyType: "string", pttlMs: -1, memBytes: 200})
		}

		rep := mergeShardResults([]*shardResult{sr}, c, normalizeOptions(Options{SampleSize: 40}), false, time.Millisecond)
		if rep.EstTotalBytes > sixteenMiB {
			t.Fatalf("EstTotalBytes=%d exceeded physical UsedMemory=%d", rep.EstTotalBytes, sixteenMiB)
		}
		// True total is 10 MiB + 400*200B = 10,565,760 B; outlier-safe estimate should be very close (~10.08 MiB).
		if rep.EstTotalBytes < tenMiB || rep.EstTotalBytes > tenMiB+512*1024 {
			t.Fatalf("EstTotalBytes=%d out of expected range [%d, %d]", rep.EstTotalBytes, tenMiB, tenMiB+512*1024)
		}
		if len(rep.Prefixes) != 1 {
			t.Fatalf("expected 1 prefix, got %d", len(rep.Prefixes))
		}
		p := rep.Prefixes[0]
		if p.MinKeyBytes != 200 || p.MaxKeyBytes != tenMiB {
			t.Fatalf("MinKeyBytes=%d MaxKeyBytes=%d, want 200 and %d", p.MinKeyBytes, p.MaxKeyBytes, tenMiB)
		}
		if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "large outlier key sampled") {
			t.Fatalf("expected outlier skew warning, got %v", rep.Warnings)
		}
	})

	t.Run("single-sample 10 MiB mega-key in own prefix capped by shard UsedMemory end-to-end", func(t *testing.T) {
		sampleKeys := make([]string, 0, 41)
		sampleKeys = append(sampleKeys, "mega:blob")
		for i := 1; i <= 40; i++ {
			sampleKeys = append(sampleKeys, fmt.Sprintf("small:%d", i))
		}
		srv := startMockServer(t, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk(fmt.Sprintf("valkey_version:8.1.0\r\nredis_mode:standalone\r\nrole:master\r\nused_memory:%d\r\ndb0:keys=401,expires=0,avg_ttl=0\r\n", sixteenMiB))
			case "SCAN":
				return arr(bulk("1"), strArr(sampleKeys...))
			case "TYPE":
				return "+string\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY":
				if args[2] == "mega:blob" {
					return fmt.Sprintf(":%d\r\n", tenMiB)
				}
				return ":200\r\n"
			case "OBJECT":
				return ":5\r\n"
			default:
				return "+OK\r\n"
			}
		})
		liveClient, err := client.New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("client.New: %v", err)
		}
		defer func() { _ = liveClient.Close() }()

		rep, err := Run(context.Background(), liveClient, Options{SampleSize: 41})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if rep.EstTotalBytes > sixteenMiB {
			t.Fatalf("EstTotalBytes=%d exceeded shard UsedMemory=%d", rep.EstTotalBytes, sixteenMiB)
		}
		if rep.EstTotalBytes < tenMiB || rep.EstTotalBytes > tenMiB+256*1024 {
			t.Fatalf("expected EstTotalBytes near 10.08 MiB, got %d", rep.EstTotalBytes)
		}
		if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "large outlier key sampled") {
			t.Fatalf("expected outlier skew warning, got %v", rep.Warnings)
		}
	})

	t.Run("five distinct outliers trigger warning and respect shard UsedMemory cap", func(t *testing.T) {
		sr := &shardResult{
			target:          client.ScanTarget{Addr: "10.0.0.1:6379", EstDBKeys: 450},
			usedMemory:      sixteenMiB,
			typeCounts:      map[string]int{},
			topKeys:         model.NewBigKeyHeap(15, defaultTopKeys, maxTopKeys),
			prefixes:        map[string]*shardPrefixAccum{},
			completedCursor: false,
		}
		for i := range 5 {
			sr.recordSample(keySample{rawKey: fmt.Sprintf("giant%d:blob", i), keyType: "string", pttlMs: -1, memBytes: 1 << 20})
		}
		for i := range 40 {
			sr.recordSample(keySample{rawKey: fmt.Sprintf("tiny:%d", i), keyType: "string", pttlMs: -1, memBytes: 200})
		}

		rep := mergeShardResults([]*shardResult{sr}, c, normalizeOptions(Options{SampleSize: 45}), false, time.Millisecond)
		if rep.EstTotalBytes > sixteenMiB {
			t.Fatalf("EstTotalBytes=%d exceeded UsedMemory=%d", rep.EstTotalBytes, sixteenMiB)
		}
		if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "large outlier key sampled") {
			t.Fatalf("expected outlier skew warning for >= 4 outliers, got %v", rep.Warnings)
		}
	})

	t.Run("exact shard large key does not trigger false cross-shard outlier warning", func(t *testing.T) {
		s0 := &shardResult{
			target:          client.ScanTarget{Addr: "10.0.0.1:6379", EstDBKeys: 2},
			typeCounts:      map[string]int{},
			topKeys:         model.NewBigKeyHeap(15, defaultTopKeys, maxTopKeys),
			prefixes:        map[string]*shardPrefixAccum{},
			completedCursor: true,
		}
		s0.recordSample(keySample{rawKey: "exact:big", keyType: "string", pttlMs: -1, memBytes: 512 * 1024})
		s0.recordSample(keySample{rawKey: "shared:1", keyType: "string", pttlMs: -1, memBytes: 300})

		s1 := &shardResult{
			target:          client.ScanTarget{Addr: "10.0.0.2:6379", EstDBKeys: 500},
			typeCounts:      map[string]int{},
			topKeys:         model.NewBigKeyHeap(15, defaultTopKeys, maxTopKeys),
			prefixes:        map[string]*shardPrefixAccum{},
			completedCursor: false,
		}
		for i := range 10 {
			s1.recordSample(keySample{rawKey: fmt.Sprintf("shared:%d", i+10), keyType: "string", pttlMs: -1, memBytes: int64(100 + i*10)})
		}

		rep := mergeShardResults([]*shardResult{s0, s1}, c, normalizeOptions(Options{SampleSize: 12}), false, time.Millisecond)
		for _, w := range rep.Warnings {
			if strings.Contains(w, "large outlier key sampled") {
				t.Fatalf("unexpected cross-shard outlier warning: %v", rep.Warnings)
			}
		}
		for _, p := range rep.Prefixes {
			if p.Pattern == "shared:<int>" {
				if p.MinKeyBytes != 100 || p.MaxKeyBytes != 300 {
					t.Fatalf("multi-shard MinKeyBytes=%d MaxKeyBytes=%d, want 100 and 300", p.MinKeyBytes, p.MaxKeyBytes)
				}
			}
		}
	})
}
