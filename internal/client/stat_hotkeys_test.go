package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
)

func TestCollectLiveStatsHitRateCollapseAndRates(t *testing.T) {
	var infoCalls atomic.Int64

	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			time.Sleep(1 * time.Millisecond)
			return "+PONG\r\n"
		case "INFO":
			n := infoCalls.Add(1)
			// Call 1 is DiscoverTopology; calls 2..5 are ticks 0..3.
			tick := max(n-2, 0)
			hits := int64(950000) + tick*20
			misses := int64(50000) + tick*80
			cmds := int64(1000000) + tick*500
			evicted := int64(100) + tick*10
			expired := int64(200) + tick*5
			netIn := int64(102400) + tick*20480
			netOut := int64(204800) + tick*40960
			conns := int64(50) + tick*4

			return bulk(strings.Join([]string{
				"valkey_version:8.1.0",
				"redis_mode:standalone",
				"role:master",
				fmt.Sprintf("total_commands_processed:%d", cmds),
				fmt.Sprintf("keyspace_hits:%d", hits),
				fmt.Sprintf("keyspace_misses:%d", misses),
				fmt.Sprintf("evicted_keys:%d", evicted),
				fmt.Sprintf("expired_keys:%d", expired),
				fmt.Sprintf("total_net_input_bytes:%d", netIn),
				fmt.Sprintf("total_net_output_bytes:%d", netOut),
				fmt.Sprintf("total_connections_received:%d", conns),
				"used_memory:41943040",
				"maxmemory:104857600",
				"connected_clients:32",
				"blocked_clients:2",
				"db0:keys=1000,expires=500,avg_ttl=60000",
			}, "\r\n"))
		default:
			return "+OK\r\n"
		}
	})

	c, err := New(&config.ResolvedTarget{
		Addr:       srv.addr(),
		DisplayURL: "valkey://" + srv.addr(),
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := c.CollectLiveStats(context.Background(), StatOptions{
		Samples:  4,
		Interval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("CollectLiveStats: %v", err)
	}

	if rep.Target != "valkey://"+srv.addr() || rep.Engine != "valkey" || rep.Version != "8.1.0" || rep.Mode != "standalone" {
		t.Fatalf("unexpected metadata: %+v", rep)
	}
	if rep.Samples != 4 || len(rep.Series) != 3 || rep.WindowMs <= 0 {
		t.Fatalf("unexpected sample window: samples=%d series=%d windowMs=%d", rep.Samples, len(rep.Series), rep.WindowMs)
	}
	if !rep.WindowHitKnown || rep.WindowHitRatePct != 20.0 {
		t.Fatalf("expected WindowHitKnown=true and WindowHitRatePct=20.0, got known=%v pct=%.2f", rep.WindowHitKnown, rep.WindowHitRatePct)
	}
	if rep.LifetimeHitRatePct < 94.0 || rep.LifetimeHitRatePct > 96.0 {
		t.Fatalf("expected LifetimeHitRatePct around 95%%, got %.2f", rep.LifetimeHitRatePct)
	}
	if rep.OpsPerSec <= 0 || rep.HitsPerSec <= 0 || rep.MissesPerSec <= 0 || rep.EvictedPerSec <= 0 || rep.ExpiredPerSec <= 0 || rep.NewConnsPerSec <= 0 {
		t.Fatalf("expected positive rates, got %+v", rep)
	}
	if rep.InputKbps <= 0 || rep.OutputKbps <= 0 {
		t.Fatalf("expected positive network kbps, got in=%.2f out=%.2f", rep.InputKbps, rep.OutputKbps)
	}
	if rep.UsedMemory != 41943040 || rep.MaxMemory != 104857600 || rep.ConnectedClients != 32 || rep.BlockedClients != 2 {
		t.Fatalf("unexpected gauges: %+v", rep)
	}
	if len(rep.Nodes) != 1 {
		t.Fatalf("expected 1 node RTT stat, got %+v", rep.Nodes)
	}
	ns := rep.Nodes[0]
	if ns.Role != "primary" || ns.Samples != 4 || ns.Errors != 0 {
		t.Fatalf("unexpected node stat: %+v", ns)
	}
	if ns.MinMs > ns.P50Ms || ns.P50Ms > ns.MaxMs || ns.P95Known || ns.P95Ms != 0 || ns.P99Known || ns.P99Ms != 0 || ns.JitterMs < 0 {
		t.Fatalf("invalid RTT summary for 4 samples: %+v", ns)
	}
	rawJSON, err := json.Marshal(ns)
	if err != nil {
		t.Fatalf("json.Marshal NodeRTTStat: %v", err)
	}
	if strings.Contains(string(rawJSON), `"p95_ms"`) || strings.Contains(string(rawJSON), `"p99_ms"`) {
		t.Fatalf("unknown p95_ms/p99_ms leaked into JSON: %s", string(rawJSON))
	}
	for _, s := range rep.Series {
		if !s.HitKnown || s.HitRatePct != 20.0 {
			t.Fatalf("expected series sample hit rate 20.0, got %+v", s)
		}
	}
}

func TestCollectLiveStatsCounterRestartClampingAndReplicaRTT(t *testing.T) {
	replicaSrv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "READONLY":
			return "+OK\r\n"
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk(strings.Join([]string{
				"valkey_version:8.1.0",
				"role:slave",
				"master_link_status:up",
				"total_commands_processed:9999999",
				"used_memory:99999999",
			}, "\r\n"))
		default:
			return "+OK\r\n"
		}
	})
	repHost, repPort, err := net.SplitHostPort(replicaSrv.addr())
	if err != nil {
		t.Fatalf("split replica addr: %v", err)
	}

	var primaryInfoCalls atomic.Int64
	primarySrv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			n := primaryInfoCalls.Add(1)
			// Call 1: DiscoverTopology. Calls 2..5: ticks 0..3.
			// Simulate restart drop between tick 1 (call 3) and tick 2 (call 4).
			cmds := []int64{1000, 1000, 1500, 50, 250}
			hits := []int64{500, 500, 600, 10, 60}
			idx := int(min(n-1, int64(len(cmds)-1)))
			return bulk(strings.Join([]string{
				"valkey_version:8.1.0",
				"redis_mode:standalone",
				"role:master",
				fmt.Sprintf("slave0:ip=%s,port=%s,state=online,offset=100,lag=0", repHost, repPort),
				fmt.Sprintf("total_commands_processed:%d", cmds[idx]),
				fmt.Sprintf("keyspace_hits:%d", hits[idx]),
				"keyspace_misses:0",
				"used_memory:1048576",
				"maxmemory:10485760",
			}, "\r\n"))
		default:
			return "+OK\r\n"
		}
	})

	c, err := New(&config.ResolvedTarget{Addr: primarySrv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := c.CollectLiveStats(context.Background(), StatOptions{
		Samples:  4,
		Interval: 15 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("CollectLiveStats: %v", err)
	}

	if len(rep.Nodes) != 2 {
		t.Fatalf("expected primary + replica RTT stats, got %+v", rep.Nodes)
	}
	if rep.Nodes[0].Role != "primary" || rep.Nodes[1].Role != "replica" {
		t.Fatalf("expected primary sorted before replica, got %+v", rep.Nodes)
	}
	if rep.Nodes[0].Samples != 4 || rep.Nodes[1].Samples != 4 {
		t.Fatalf("expected 4 PING samples on both primary and replica, got %+v", rep.Nodes)
	}
	if rep.UsedMemory != 1048576 {
		t.Fatalf("expected primary-only UsedMemory=1048576, got %d", rep.UsedMemory)
	}
	if len(rep.Series) != 3 {
		t.Fatalf("expected 3 series intervals, got %d", len(rep.Series))
	}
	if rep.Series[1].OpsPerSec != 0 || rep.Series[1].HitsPerSec != 0 {
		t.Fatalf("expected restart interval clamped to 0, got %+v", rep.Series[1])
	}
	if rep.Series[0].OpsPerSec <= 0 || rep.Series[2].OpsPerSec <= 0 || rep.OpsPerSec <= 0 {
		t.Fatalf("expected positive rates on non-restart intervals, got series=%+v summaryOps=%.2f", rep.Series, rep.OpsPerSec)
	}
}

func TestCollectLiveStatsNilClientAndNormalizeBounds(t *testing.T) {
	var nilClient *Client
	if _, err := nilClient.CollectLiveStats(context.Background(), StatOptions{}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for nil client, got %v", err)
	}

	s, iv := normalizeStatOptions(StatOptions{})
	if s != defaultStatSamples || iv != defaultStatInterval {
		t.Fatalf("unexpected defaults: %d %v", s, iv)
	}
	s, iv = normalizeStatOptions(StatOptions{Samples: 1, Interval: 1 * time.Millisecond})
	if s != minStatSamples || iv != minStatInterval {
		t.Fatalf("unexpected lower clamp: %d %v", s, iv)
	}
	s, iv = normalizeStatOptions(StatOptions{Samples: 999, Interval: time.Minute})
	if s != maxStatSamples || iv != maxStatInterval {
		t.Fatalf("unexpected upper clamp: %d %v", s, iv)
	}
}

func TestProfileHotKeysLFUMode(t *testing.T) {
	freqs := map[string]int64{
		"hot:user:1":   200,
		"hot:user:2":   150,
		"cold:item:99": 5,
	}
	mems := map[string]int64{
		"hot:user:1":   512,
		"hot:user:2":   256,
		"cold:item:99": 128,
	}

	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk(strings.Join([]string{
				"valkey_version:8.1.0",
				"redis_mode:standalone",
				"role:master",
				"maxmemory_policy:allkeys-lfu",
				"db0:keys=3,expires=2,avg_ttl=60000",
			}, "\r\n"))
		case "CONFIG":
			return arr(bulk("maxmemory-policy"), bulk("allkeys-lfu"))
		case "SCAN":
			if args[1] == "0" {
				return arr(bulk("42"), strArr("hot:user:1", "hot:user:2"))
			}
			// Include a duplicate key to verify per-shard deduplication.
			return arr(bulk("0"), strArr("hot:user:1", "cold:item:99"))
		case "TYPE":
			return "+string\r\n"
		case "PTTL":
			return ":30000\r\n"
		case "MEMORY":
			return fmt.Sprintf(":%d\r\n", mems[args[2]])
		case "OBJECT":
			if strings.EqualFold(args[1], "FREQ") {
				return fmt.Sprintf(":%d\r\n", freqs[args[2]])
			}
			return "-ERR unexpected OBJECT subcommand\r\n"
		default:
			return "+OK\r\n"
		}
	})

	c, err := New(&config.ResolvedTarget{Addr: srv.addr(), DisplayURL: "valkey://" + srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := c.ProfileHotKeys(context.Background(), HotKeysOptions{SampleSize: 100, TopN: 10})
	if err != nil {
		t.Fatalf("ProfileHotKeys LFU: %v", err)
	}

	if rep.RankingMode != "lfu" || rep.MaxMemoryPolicy != "allkeys-lfu" {
		t.Fatalf("expected lfu ranking mode, got mode=%q policy=%q", rep.RankingMode, rep.MaxMemoryPolicy)
	}
	if len(rep.Warnings) != 0 {
		t.Fatalf("expected zero warnings in LFU mode, got %v", rep.Warnings)
	}
	if rep.SampledKeys != 3 || len(rep.Keys) != 3 {
		t.Fatalf("expected 3 deduplicated keys, got sampled=%d keys=%+v", rep.SampledKeys, rep.Keys)
	}
	if rep.Keys[0].Key != "hot:user:1" || rep.Keys[0].Freq != 200 || !rep.Keys[0].FreqKnown || rep.Keys[0].IdleSeconds != -1 || rep.Keys[0].IdleKnown {
		t.Fatalf("unexpected top hot key: %+v", rep.Keys[0])
	}
	if rep.Keys[1].Key != "hot:user:2" || rep.Keys[2].Key != "cold:item:99" {
		t.Fatalf("unexpected LFU key ordering: %+v", rep.Keys)
	}
	if len(rep.Prefixes) != 2 {
		t.Fatalf("expected 2 collapsed prefixes, got %+v", rep.Prefixes)
	}
	topPref := rep.Prefixes[0]
	if topPref.Pattern != "hot:user:<int>" || topPref.TopPrefix != "hot:user:*" || topPref.MaxFreq != 200 || topPref.MinIdleSeconds != -1 || topPref.SampledBytes != 768 {
		t.Fatalf("unexpected top LFU prefix: %+v", topPref)
	}
}

func TestProfileHotKeysIdleTimeFallbackAndRedaction(t *testing.T) {
	secretKey := "sess:token=sk_live_SuperSecretToken12345"
	idles := map[string]int64{
		secretKey:        3,
		"active:order:1": 15,
		"stale:order:2":  600,
	}

	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk(strings.Join([]string{
				"redis_version:7.2.4",
				"redis_mode:standalone",
				"role:master",
				"maxmemory_policy:allkeys-lru",
				"db0:keys=3,expires=1,avg_ttl=60000",
			}, "\r\n"))
		case "CONFIG":
			return "-NOPERM CONFIG disabled on managed service\r\n"
		case "SCAN":
			return arr(bulk("0"), strArr(secretKey, "active:order:1", "stale:order:2"))
		case "TYPE":
			return "+string\r\n"
		case "PTTL":
			return ":-1\r\n"
		case "MEMORY":
			return "-NOPERM MEMORY disabled\r\n"
		case "OBJECT":
			if strings.EqualFold(args[1], "IDLETIME") {
				return fmt.Sprintf(":%d\r\n", idles[args[2]])
			}
			return "-ERR unexpected OBJECT FREQ call\r\n"
		default:
			return "+OK\r\n"
		}
	})

	c, err := New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := c.ProfileHotKeys(context.Background(), HotKeysOptions{SampleSize: 50, TopN: 10})
	if err != nil {
		t.Fatalf("ProfileHotKeys idletime: %v", err)
	}

	if rep.RankingMode != "idletime" || rep.MaxMemoryPolicy != "allkeys-lru" {
		t.Fatalf("expected idletime fallback for allkeys-lru, got mode=%q policy=%q", rep.RankingMode, rep.MaxMemoryPolicy)
	}
	if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "OBJECT IDLETIME") {
		t.Fatalf("expected clear idletime fallback warning, got %v", rep.Warnings)
	}
	if len(rep.Keys) != 3 {
		t.Fatalf("expected 3 keys, got %+v", rep.Keys)
	}
	if !rep.Keys[0].IdleKnown || rep.Keys[0].IdleSeconds != 3 {
		t.Fatalf("expected lowest idle key first, got %+v", rep.Keys[0])
	}
	if strings.Contains(rep.Keys[0].Key, "sk_live_SuperSecretToken12345") || !strings.Contains(rep.Keys[0].Key, redact.RedactedPlaceholder) {
		t.Fatalf("expected secret token redacted in HotKeyEntry.Key, got %q", rep.Keys[0].Key)
	}
	if rep.Keys[1].Key != "active:order:1" || rep.Keys[1].IdleSeconds != 15 || rep.Keys[2].Key != "stale:order:2" {
		t.Fatalf("unexpected idletime key ordering: %+v", rep.Keys)
	}
	if rep.Keys[0].MemoryBytes != 0 {
		t.Fatalf("expected MemoryBytes=0 when MEMORY USAGE is ACL-denied, got %d", rep.Keys[0].MemoryBytes)
	}
	if len(rep.Prefixes) == 0 || rep.Prefixes[0].ActiveUnder60s != 1 || rep.Prefixes[0].MinIdleSeconds != 3 {
		t.Fatalf("unexpected top idletime prefix: %+v", rep.Prefixes)
	}
}

func TestProfileHotKeysMidFlightLFUErrorFallback(t *testing.T) {
	idles := map[string]int64{
		"cache:item:1": 12,
		"cache:item:2": 120,
	}
	var sawIdleTime atomic.Bool

	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.1.0\r\nrole:master\r\nmaxmemory_policy:allkeys-lfu\r\ndb0:keys=2,expires=0,avg_ttl=0\r\n")
		case "CONFIG":
			return arr(bulk("maxmemory-policy"), bulk("allkeys-lfu"))
		case "SCAN":
			return arr(bulk("0"), strArr("cache:item:1", "cache:item:2"))
		case "TYPE":
			return "+string\r\n"
		case "PTTL":
			return ":60000\r\n"
		case "MEMORY":
			return ":256\r\n"
		case "OBJECT":
			if strings.EqualFold(args[1], "FREQ") {
				return "-ERR An LFU maxmemory policy is not selected, access frequency not tracked.\r\n"
			}
			if strings.EqualFold(args[1], "IDLETIME") {
				sawIdleTime.Store(true)
				return fmt.Sprintf(":%d\r\n", idles[args[2]])
			}
			return "-ERR unknown\r\n"
		default:
			return "+OK\r\n"
		}
	})

	c, err := New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := c.ProfileHotKeys(context.Background(), HotKeysOptions{SampleSize: 50, TopN: 10})
	if err != nil {
		t.Fatalf("ProfileHotKeys mid-flight fallback: %v", err)
	}

	if !sawIdleTime.Load() {
		t.Fatal("expected fallback pipeline to invoke OBJECT IDLETIME")
	}
	if rep.RankingMode != "idletime" {
		t.Fatalf("expected RankingMode switched to idletime, got %q", rep.RankingMode)
	}
	if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "OBJECT IDLETIME") {
		t.Fatalf("expected fallback warning, got %v", rep.Warnings)
	}
	if len(rep.Keys) != 2 || !rep.Keys[0].IdleKnown || rep.Keys[0].IdleSeconds != 12 || rep.Keys[0].Key != "cache:item:1" {
		t.Fatalf("expected fallback idletime results populated and sorted, got %+v", rep.Keys)
	}
	if len(rep.Prefixes) != 1 || rep.Prefixes[0].MinIdleSeconds != 12 || rep.Prefixes[0].ActiveUnder60s != 1 {
		t.Fatalf("unexpected fallback prefix stats: %+v", rep.Prefixes)
	}
}

func TestProfileHotKeysNilClient(t *testing.T) {
	var nilClient *Client
	if _, err := nilClient.ProfileHotKeys(context.Background(), HotKeysOptions{}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for nil client, got %v", err)
	}
}

func TestReplicaReadLookupsPrimaryThroughputAndRTTJitter(t *testing.T) {
	var repCalls, primCalls atomic.Int64

	replicaSrv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "READONLY", "PING":
			return "+PONG\r\n"
		case "INFO":
			n := repCalls.Add(1)
			tick := max(n-2, 0)
			return bulk(strings.Join([]string{
				"valkey_version:8.1.0",
				"role:slave",
				"master_link_status:up",
				fmt.Sprintf("total_commands_processed:%d", 1000+tick*400),
				fmt.Sprintf("keyspace_hits:%d", 500+tick*300),
				fmt.Sprintf("keyspace_misses:%d", 100+tick*100),
				fmt.Sprintf("evicted_keys:%d", 50+tick*999),
				fmt.Sprintf("expired_keys:%d", 50+tick*888),
				fmt.Sprintf("total_net_input_bytes:%d", tick*102400),
				fmt.Sprintf("total_net_output_bytes:%d", tick*204800),
				fmt.Sprintf("total_connections_received:%d", 10+tick*50),
				"used_memory:99999999",
				"maxmemory:99999999",
				"connected_clients:25",
				"blocked_clients:1",
			}, "\r\n"))
		default:
			return "+OK\r\n"
		}
	})
	repHost, repPort, _ := net.SplitHostPort(replicaSrv.addr())

	primarySrv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			n := primCalls.Add(1)
			tick := max(n-2, 0)
			return bulk(strings.Join([]string{
				"valkey_version:8.1.0",
				"redis_mode:standalone",
				"role:master",
				fmt.Sprintf("slave0:ip=%s,port=%s,state=online,offset=100,lag=0", repHost, repPort),
				fmt.Sprintf("total_commands_processed:%d", 2000+tick*100),
				fmt.Sprintf("keyspace_hits:%d", 1000+tick*0),
				"keyspace_misses:0",
				fmt.Sprintf("evicted_keys:%d", 10+tick*2),
				fmt.Sprintf("expired_keys:%d", 20+tick*3),
				fmt.Sprintf("total_net_input_bytes:%d", tick*1024),
				fmt.Sprintf("total_net_output_bytes:%d", tick*2048),
				fmt.Sprintf("total_connections_received:%d", 10+tick*2),
				"used_memory:1048576",
				"maxmemory:10485760",
				"connected_clients:10",
				"blocked_clients:2",
			}, "\r\n"))
		default:
			return "+OK\r\n"
		}
	})

	c, err := New(&config.ResolvedTarget{Addr: primarySrv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	rep, err := c.CollectLiveStats(context.Background(), StatOptions{Samples: 3, Interval: 15 * time.Millisecond})
	if err != nil {
		t.Fatalf("CollectLiveStats: %v", err)
	}

	// Replica read lookups are counted in hit-rate while write-replayed commands stay separate.
	if !rep.WindowHitKnown || rep.WindowHitRatePct != 75.0 {
		t.Fatalf("expected replica read traffic WindowHitRatePct=75.0, got known=%v pct=%.2f", rep.WindowHitKnown, rep.WindowHitRatePct)
	}
	if rep.ConnectedClients != 35 || rep.BlockedClients != 3 {
		t.Fatalf("expected primary+replica clients=35 blocked=3, got %d/%d", rep.ConnectedClients, rep.BlockedClients)
	}
	if rep.OpsPerSec <= 0 || rep.ReplicaOpsPerSec <= 0 {
		t.Fatalf("expected positive primary and replica ops/s, got ops=%.2f replicaOps=%.2f", rep.OpsPerSec, rep.ReplicaOpsPerSec)
	}
	if ratio := rep.ReplicaOpsPerSec / rep.OpsPerSec; ratio < 3.5 || ratio > 4.5 {
		t.Fatalf("expected ReplicaOpsPerSec (~4x primary OpsPerSec), got primary=%.2f replica=%.2f", rep.OpsPerSec, rep.ReplicaOpsPerSec)
	}
	if rep.InputKbps <= 0 || rep.OutputKbps <= 0 {
		t.Fatalf("expected positive primary network kbps, got in=%.2f out=%.2f", rep.InputKbps, rep.OutputKbps)
	}
	if rep.UsedMemory != 1048576 || rep.MaxMemory != 10485760 {
		t.Fatalf("expected primary-only memory 1048576/10485760, got %d/%d", rep.UsedMemory, rep.MaxMemory)
	}
	for _, n := range rep.Nodes {
		if n.P95Known || n.P95Ms != 0 || n.P99Known || n.P99Ms != 0 {
			t.Fatalf("expected unknown P95/P99 zeroed with 3 samples, got %+v", n)
		}
	}

	// Verify chronological inter-sample jitter and P95Known (>=20) / P99Known (>=100).
	jitterSamples := []float64{1.0, 5.0, 2.0, 6.0}
	rtts20 := make([]float64, 20)
	for i := range rtts20 {
		rtts20[i] = float64(i + 1)
	}
	rtts100 := make([]float64, 100)
	for i := range rtts100 {
		rtts100[i] = float64(i + 1)
	}
	stats := buildNodeRTTStats([]statNodeTracker{
		{target: statNodeTarget{addr: "n0:6379", role: "primary"}, rtts: jitterSamples},
		{target: statNodeTarget{addr: "n1:6379", role: "primary"}, rtts: rtts20},
		{target: statNodeTarget{addr: "n2:6379", role: "replica"}, rtts: rtts100},
	})
	// Consecutive diffs of [1, 5, 2, 6] are |4|, |3|, |4| -> mean 11/3 = 3.67.
	if stats[0].JitterMs != 3.67 || stats[0].P95Known || stats[0].P95Ms != 0 {
		t.Fatalf("unexpected chronological jitter stat: %+v", stats[0])
	}
	if !stats[1].P95Known || stats[1].P95Ms <= 0 || stats[1].P99Known || stats[1].P99Ms != 0 {
		t.Fatalf("20 samples should have P95Known=true P99Known=false, got %+v", stats[1])
	}
	if !stats[2].P95Known || stats[2].P95Ms <= 0 || !stats[2].P99Known || stats[2].P99Ms <= 0 {
		t.Fatalf("100 samples should have P95Known=true P99Known=true, got %+v", stats[2])
	}
}

func TestHotKeysQuotasMixedShardsAndSparsePatternWarnings(t *testing.T) {
	t.Run("32-shard quota allocation never overflows budget", func(t *testing.T) {
		targets32 := make([]ScanTarget, 32)
		for i := range targets32 {
			targets32[i] = ScanTarget{ShardIndex: i, EstDBKeys: 1000}
		}
		quotas := distributeHotKeyQuotas(targets32, 1000)
		totalQ := 0
		for _, q := range quotas {
			totalQ += q
		}
		if totalQ != 1000 {
			t.Fatalf("32-shard quotas overflowed budget: got sum=%d want=1000", totalQ)
		}
	})

	t.Run("policy from INFO avoids CONFIG GET and warns on low sample coverage", func(t *testing.T) {
		var configGetCalls atomic.Int32
		srvSingle := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.1.0\r\nredis_mode:standalone\r\nrole:master\r\nmaxmemory_policy:allkeys-lfu\r\ndb0:keys=100000,expires=0,avg_ttl=0\r\n")
			case "CONFIG":
				configGetCalls.Add(1)
				return arr(bulk("maxmemory-policy"), bulk("allkeys-lfu"))
			case "SCAN":
				return arr(bulk("0"), strArr("k:1", "k:2", "k:3"))
			case "TYPE":
				return "+string\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY":
				return ":128\r\n"
			case "OBJECT":
				switch args[2] {
				case "k:1":
					return ":120\r\n"
				case "k:2":
					return ":64\r\n"
				default:
					return ":10\r\n"
				}
			default:
				return "+OK\r\n"
			}
		})
		cSingle, _ := New(&config.ResolvedTarget{Addr: srvSingle.addr(), Timeout: 2 * time.Second})
		defer func() { _ = cSingle.Close() }()
		rep, err := cSingle.ProfileHotKeys(context.Background(), HotKeysOptions{SampleSize: 50, TopN: 2})
		if err != nil {
			t.Fatalf("ProfileHotKeys single: %v", err)
		}
		if configGetCalls.Load() != 0 {
			t.Fatalf("expected 0 CONFIG GET calls when INFO had maxmemory_policy, got %d", configGetCalls.Load())
		}
		if len(rep.Keys) != 2 || rep.Keys[0].Key != "k:1" || rep.Keys[1].Key != "k:2" {
			t.Fatalf("expected top-2 heap winners k:1 and k:2, got %+v", rep.Keys)
		}
		if len(rep.Prefixes) != 1 || rep.Prefixes[0].HotCount != 2 {
			t.Fatalf("expected HotCount=2 (Freq >= 64 only), got %+v", rep.Prefixes)
		}
		foundCoverageWarn := false
		for _, w := range rep.Warnings {
			if strings.Contains(w, "pass --sample for deeper hot-key coverage") {
				foundCoverageWarn = true
			}
		}
		if !foundCoverageWarn {
			t.Fatalf("expected coverage warning for 3 of 100000 keys, got %v", rep.Warnings)
		}
	})

	t.Run("mixed-shard LFU and idletime fallback ranks LFU ahead without dropping keys", func(t *testing.T) {
		shard1 := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.1.0\r\ncluster_enabled:1\r\nrole:master\r\nmaxmemory_policy:allkeys-lru\r\ndb0:keys=1,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				return arr(bulk("0"), strArr("s1:key:1"))
			case "TYPE":
				return "+string\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY":
				return ":128\r\n"
			case "OBJECT":
				if strings.EqualFold(args[1], "FREQ") {
					return "-ERR An LFU maxmemory policy is not selected\r\n"
				}
				return ":5\r\n"
			default:
				return "+OK\r\n"
			}
		})
		s1H, s1P, _ := net.SplitHostPort(shard1.addr())
		var s0Addr string
		shard0 := startMockServer(t, nil, func(args []string) string {
			s0H, s0P, _ := net.SplitHostPort(s0Addr)
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.1.0\r\ncluster_enabled:1\r\nrole:master\r\nmaxmemory_policy:allkeys-lfu\r\ndb0:keys=1,expires=0,avg_ttl=0\r\n")
			case "CLUSTER":
				switch strings.ToUpper(args[1]) {
				case "INFO":
					return bulk("cluster_state:ok\r\ncluster_slots_assigned:16384\r\n")
				case "SHARDS":
					return "-ERR unknown\r\n"
				case "SLOTS":
					return arr(
						arr(":0\r\n", ":8191\r\n", arr(bulk(s0H), ":"+s0P+"\r\n", bulk("p0"))),
						arr(":8192\r\n", ":16383\r\n", arr(bulk(s1H), ":"+s1P+"\r\n", bulk("p1"))),
					)
				case "NODES":
					return "-ERR unknown\r\n"
				}
			case "SCAN":
				return arr(bulk("0"), strArr("s0:key:1"))
			case "TYPE":
				return "+string\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY":
				return ":128\r\n"
			case "OBJECT":
				return ":180\r\n"
			}
			return "+OK\r\n"
		})
		s0Addr = shard0.addr()

		cMix, _ := New(&config.ResolvedTarget{Addr: shard0.addr(), Timeout: 2 * time.Second})
		defer func() { _ = cMix.Close() }()
		repMix, err := cMix.ProfileHotKeys(context.Background(), HotKeysOptions{SampleSize: 50, TopN: 10})
		if err != nil {
			t.Fatalf("ProfileHotKeys mixed shards: %v", err)
		}
		if repMix.RankingMode != "lfu" {
			t.Fatalf("expected RankingMode=lfu on mixed shards, got %q", repMix.RankingMode)
		}
		if len(repMix.Keys) != 2 || repMix.Keys[0].Key != "s0:key:1" || !repMix.Keys[0].FreqKnown || repMix.Keys[1].Key != "s1:key:1" {
			t.Fatalf("expected LFU key ranked ahead of idletime fallback key without discarding either, got %+v", repMix.Keys)
		}
		foundMixedWarn := false
		for _, w := range repMix.Warnings {
			if strings.Contains(w, "mixed eviction policies") {
				foundMixedWarn = true
			}
		}
		if !foundMixedWarn {
			t.Fatalf("expected mixed-policy warning, got %v", repMix.Warnings)
		}
	})

	t.Run("sparse pattern empty SCAN cap warning and batch pacing budget", func(t *testing.T) {
		srvEmpty := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.1.0\r\nredis_mode:standalone\r\nrole:master\r\nmaxmemory_policy:allkeys-lfu\r\ndb0:keys=1000,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				return arr(bulk("42"), arr())
			default:
				return "+OK\r\n"
			}
		})
		cEmpty, _ := New(&config.ResolvedTarget{Addr: srvEmpty.addr(), Timeout: 2 * time.Second})
		defer func() { _ = cEmpty.Close() }()
		rep, err := cEmpty.ProfileHotKeys(context.Background(), HotKeysOptions{Pattern: "rare:*", SampleSize: 50, TopN: 10})
		if err != nil {
			t.Fatalf("ProfileHotKeys sparse empty scan: %v", err)
		}
		wantWarn := "pattern scan stopped after 64 empty SCAN pages; pass a broader pattern or use keystat prefixes"
		found := false
		for _, w := range rep.Warnings {
			if w == wantWarn {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected warning %q, got %v", wantWarn, rep.Warnings)
		}

		// Batch duration within 12ms floor budget must not sleep.
		start := time.Now()
		if err := paceHotKeyBatch(context.Background(), 1*time.Millisecond, 10*time.Millisecond); err != nil {
			t.Fatalf("paceHotKeyBatch: %v", err)
		}
		if time.Since(start) >= 10*time.Millisecond {
			t.Fatalf("paceHotKeyBatch slept unexpectedly for 10ms batch under 12ms budget")
		}
	})
}

func TestHotKeysAdaptiveLFUThresholdColdWarningAndFallback(t *testing.T) {
	t.Run("adaptive_threshold_counts_moderately_hot_keys_above_low_baseline", func(t *testing.T) {
		freqs := map[string]int64{
			"hot:item:1":  45,
			"hot:item:2":  30,
			"cold:item:1": 5,
			"cold:item:2": 5,
			"cold:item:3": 5,
			"cold:item:4": 5,
			"cold:item:5": 5,
		}
		srv := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.1.0\r\nrole:master\r\nmaxmemory_policy:allkeys-lfu\r\ndb0:keys=7,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				return arr(bulk("0"), strArr("hot:item:1", "hot:item:2", "cold:item:1", "cold:item:2", "cold:item:3", "cold:item:4", "cold:item:5"))
			case "TYPE":
				return "+string\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY":
				return ":128\r\n"
			case "OBJECT":
				return fmt.Sprintf(":%d\r\n", freqs[args[2]])
			default:
				return "+OK\r\n"
			}
		})
		c, _ := New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
		defer func() { _ = c.Close() }()

		rep, err := c.ProfileHotKeys(context.Background(), HotKeysOptions{SampleSize: 50, TopN: 10})
		if err != nil {
			t.Fatalf("ProfileHotKeys adaptive LFU: %v", err)
		}
		if len(rep.Prefixes) < 2 || rep.Prefixes[0].Pattern != "hot:item:<int>" || rep.Prefixes[0].HotCount != 2 {
			t.Fatalf("expected adaptive threshold to count freq 45 and 30 in HotCount=2, got %+v", rep.Prefixes)
		}
	})

	t.Run("warns_when_all_lfu_frequencies_are_at_baseline_5", func(t *testing.T) {
		srv := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.1.0\r\nrole:master\r\nmaxmemory_policy:allkeys-lfu\r\ndb0:keys=2,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				return arr(bulk("0"), strArr("k:1", "k:2"))
			case "TYPE":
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
		c, _ := New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
		defer func() { _ = c.Close() }()

		rep, err := c.ProfileHotKeys(context.Background(), HotKeysOptions{SampleSize: 20, TopN: 5})
		if err != nil {
			t.Fatalf("ProfileHotKeys cold LFU: %v", err)
		}
		foundWarmupWarn := false
		for _, w := range rep.Warnings {
			if strings.Contains(w, "LFU frequency <= 5") {
				foundWarmupWarn = true
			}
		}
		if !foundWarmupWarn {
			t.Fatalf("expected warmup warning for maxFreq <= 5, got %v", rep.Warnings)
		}
	})

	t.Run("noperm_object_freq_without_lfu_keyword_falls_back_to_idletime", func(t *testing.T) {
		var sawIdle atomic.Bool
		srv := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				return bulk("valkey_version:8.1.0\r\nrole:master\r\nmaxmemory_policy:allkeys-lfu\r\ndb0:keys=2,expires=0,avg_ttl=0\r\n")
			case "SCAN":
				return arr(bulk("0"), strArr("a:1", "a:2"))
			case "TYPE":
				return "+string\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY":
				return ":64\r\n"
			case "OBJECT":
				if strings.EqualFold(args[1], "FREQ") {
					return "-NOPERM this user has no permissions to run the 'object|freq' command\r\n"
				}
				sawIdle.Store(true)
				return ":8\r\n"
			default:
				return "+OK\r\n"
			}
		})
		c, _ := New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
		defer func() { _ = c.Close() }()

		rep, err := c.ProfileHotKeys(context.Background(), HotKeysOptions{SampleSize: 20, TopN: 5})
		if err != nil {
			t.Fatalf("ProfileHotKeys NOPERM fallback: %v", err)
		}
		if !sawIdle.Load() || rep.RankingMode != "idletime" {
			t.Fatalf("expected fallback to OBJECT IDLETIME on NOPERM, got sawIdle=%v mode=%q", sawIdle.Load(), rep.RankingMode)
		}
	})
}
