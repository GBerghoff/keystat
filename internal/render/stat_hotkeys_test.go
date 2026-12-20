package render

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/ui"
)

func TestStatTextAndShort(t *testing.T) {
	for _, tc := range allStyles() {
		t.Run(tc.name, func(t *testing.T) {
			if got := ansi.Strip(StatText(nil, tc.st)); !strings.Contains(got, "No stat report data.") {
				t.Fatalf("StatText(nil) = %q", got)
			}
			if got := ansi.Strip(StatShort(nil, tc.st)); !strings.Contains(got, "No stat report data.") {
				t.Fatalf("StatShort(nil) = %q", got)
			}

			rep := &client.StatReport{
				Target:             "valkey://prod.cache:6379\x1b[31m\u202e",
				Engine:             "valkey",
				Version:            "8.0.2",
				Mode:               "cluster",
				Samples:            5,
				WindowMs:           800,
				OpsPerSec:          12500.5,
				ReplicaOpsPerSec:   3200.0,
				HitsPerSec:         6000.0,
				MissesPerSec:       4000.0,
				WindowHitRatePct:   60.0,
				WindowHitKnown:     true,
				LifetimeHitRatePct: 97.4,
				EvictedPerSec:      14.2,
				ExpiredPerSec:      32.0,
				InputKbps:          512.3,
				OutputKbps:         1024.7,
				NewConnsPerSec:     4.5,
				UsedMemory:         2 << 30,
				MaxMemory:          4 << 30,
				ConnectedClients:   180,
				BlockedClients:     3,
				Nodes: []client.NodeRTTStat{
					{
						Addr: "10.0.0.1:6379\x1b]0;pwn\x07", Role: "primary",
						Samples: 20, Errors: 0,
						MinMs: 0.31, P50Ms: 0.42, P95Ms: 0.88, P95Known: true, P99Ms: 0.95, P99Known: true, MaxMs: 1.02, JitterMs: 0.14,
					},
					{
						Addr: "10.0.0.2:6379", Role: "replica",
						Samples: 0, Errors: 2,
					},
				},
				Warnings: []string{"replica 10.0.0.2:6379 timed out\x1b[31m", "   "},
			}

			txt := StatText(rep, tc.st)
			assertNoUnsafeTerminalSequences(t, txt)
			assertNoDashes(t, txt)
			stripped := ansi.Strip(txt)
			for _, want := range []string{
				"STAT",
				"valkey://prod.cache:6379",
				"[valkey 8.0.2]",
				"[cluster]",
				"window: 800ms (5 samples)",
				"ops/s: 12500.5 (replica: 3200.0)",
				"hits/s: 6000.0",
				"misses/s: 4000.0",
				"window-hit: 60.0% (lifetime: 97.4%)",
				"evicted/s: 14.2",
				"expired/s: 32.0",
				"net-in: 512.3 KB/s",
				"net-out: 1024.7 KB/s",
				"conns/s: 4.5",
				"mem: 2.0 GB / 4.0 GB",
				"clients: 180 (blocked: 3)",
				"NODE", "ROLE", "SAMPLES", "MIN", "P50", "P95", "P99", "MAX", "JITTER", "ERRS",
				"10.0.0.1:6379", "0.42ms", "0.95ms", "0.14ms",
				"10.0.0.2:6379",
				"Warnings", "replica 10.0.0.2:6379 timed out",
			} {
				if !strings.Contains(stripped, want) {
					t.Fatalf("StatText missing %q in:\n%s", want, stripped)
				}
			}

			if tc.st.Color {
				if !strings.Contains(txt, tc.st.Warn.Render("60.0%")) {
					t.Errorf("expected low window-hit to use Warn style")
				}
				if !strings.Contains(txt, tc.st.Fail.Render("14.2")) {
					t.Errorf("expected positive evicted/s to use Fail style")
				}
			}

			short := StatShort(rep, tc.st)
			assertNoUnsafeTerminalSequences(t, short)
			assertNoDashes(t, short)
			sStripped := ansi.Strip(short)
			for _, want := range []string{
				"STAT valkey://prod.cache:6379",
				"window=800ms",
				"ops=12500.5/s",
				"win_hit=60.0%",
				"life_hit=97.4%",
				"evict=14.2/s",
				"p50=0.42ms",
				"p99=0.95ms",
				"! replica 10.0.0.2:6379 timed out",
			} {
				if !strings.Contains(sStripped, want) {
					t.Fatalf("StatShort missing %q in:\n%s", want, sStripped)
				}
			}

			verifyStatEdgeCases(t, tc.st)
		})
	}
}

func verifyStatEdgeCases(t *testing.T, st ui.Styles) {
	t.Helper()
	// Zero lookups branch (!WindowHitKnown), unknown P95/P99, and empty nodes.
	idleRep := &client.StatReport{
		Target:             "redis://127.0.0.1:6379",
		Samples:            3,
		WindowMs:           400,
		WindowHitKnown:     false,
		LifetimeHitRatePct: 99.1,
		UsedMemory:         10 << 20,
	}
	idleTxt := ansi.Strip(StatText(idleRep, st))
	if !strings.Contains(idleTxt, "window-hit: - (0 lookups; lifetime: 99.1%)") || !strings.Contains(idleTxt, "No node RTT samples.") {
		t.Fatalf("unexpected zero-lookup StatText:\n%s", idleTxt)
	}
	if strings.Contains(idleTxt, "(replica:") {
		t.Fatalf("StatText should omit replica ops when ReplicaOpsPerSec is 0:\n%s", idleTxt)
	}
	idleShort := ansi.Strip(StatShort(idleRep, st))
	if !strings.Contains(idleShort, "win_hit=- ") || !strings.Contains(idleShort, "p50=- max=-") {
		t.Fatalf("unexpected zero-lookup StatShort:\n%s", idleShort)
	}

	smallSampleRep := &client.StatReport{
		Target: "redis://127.0.0.1:6379",
		Nodes: []client.NodeRTTStat{
			{Addr: "127.0.0.1:6379", Role: "primary", Samples: 5, MinMs: 0.2, P50Ms: 0.4, P95Ms: 0.9, P95Known: false, P99Ms: 0.9, P99Known: false, MaxMs: 0.9, JitterMs: 0.5},
		},
	}
	smallTxt := ansi.Strip(StatText(smallSampleRep, st))
	if strings.Contains(smallTxt, "0.90ms  0.90ms  0.90ms") {
		t.Fatalf("StatText should render '-' when P95Known/P99Known are false:\n%s", smallTxt)
	}
	smallShort := ansi.Strip(StatShort(smallSampleRep, st))
	if !strings.Contains(smallShort, "p50=0.40ms max=0.90ms") {
		t.Fatalf("StatShort should render max=0.90ms when P99Known is false:\n%s", smallShort)
	}
	if strings.Contains(smallShort, "p99=-") {
		t.Fatalf("StatShort should not print dead p99=- when P99Known is false:\n%s", smallShort)
	}
}

func TestHotKeysTextAndShortLFUAndIdleModes(t *testing.T) {
	for _, tc := range allStyles() {
		t.Run(tc.name, func(t *testing.T) {
			if got := ansi.Strip(HotKeysText(nil, tc.st)); !strings.Contains(got, "No hotkeys report data.") {
				t.Fatalf("HotKeysText(nil) = %q", got)
			}
			if got := ansi.Strip(HotKeysShort(nil, tc.st)); !strings.Contains(got, "No hotkeys report data.") {
				t.Fatalf("HotKeysShort(nil) = %q", got)
			}

			// LFU mode with >5 keys to test short truncation + sanitization.
			lfuRep := &client.HotKeysReport{
				Target:          "valkey://prod:6379\x1b[31m\u202e",
				MaxMemoryPolicy: "allkeys-lfu",
				RankingMode:     "lfu",
				UsedReplica:     true,
				SampledKeys:     5000,
				TotalDBKeys:     250_000,
				DurationMillis:  320,
				Prefixes: []client.HotPrefixEntry{
					{Pattern: "hot:item:<int>\x1b[31m", SampledKeys: 1200, MaxFreq: 255, HotCount: 42, SampledBytes: 12 << 20},
				},
				Keys: []client.HotKeyEntry{
					{Key: "hot:item:1\x1b]0;pwn\x07", Pattern: "hot:item:<int>", Type: "string", Freq: 255, FreqKnown: true, MemoryBytes: 4096, PTTLMs: 30_000},
					{Key: "hot:item:2", Pattern: "hot:item:<int>", Type: "hash", Freq: 180, FreqKnown: true, MemoryBytes: 2048, PTTLMs: -1},
					{Key: "hot:item:3", Pattern: "hot:item:<int>", Type: "string", FreqKnown: false, MemoryBytes: 0, PTTLMs: 60_000},
					{Key: "hot:item:4", Pattern: "hot:item:<int>", Type: "string", Freq: 90, FreqKnown: true, MemoryBytes: 1024, PTTLMs: 120_000},
					{Key: "hot:item:5", Pattern: "hot:item:<int>", Type: "string", Freq: 80, FreqKnown: true, MemoryBytes: 1024, PTTLMs: 120_000},
					{Key: "hot:item:6", Pattern: "hot:item:<int>", Type: "string", Freq: 70, FreqKnown: true, MemoryBytes: 1024, PTTLMs: 120_000},
				},
				Warnings: []string{"sampled replica only\x1b[31m"},
			}

			txtLFU := HotKeysText(lfuRep, tc.st)
			assertNoUnsafeTerminalSequences(t, txtLFU)
			assertNoDashes(t, txtLFU)
			strippedLFU := ansi.Strip(txtLFU)
			for _, want := range []string{
				"HOTKEYS", "valkey://prod:6379", "mode: lfu", "policy: allkeys-lfu", "sampled: 5.0K/250.0K", "[replica]", "elapsed: 320ms",
				"HOT PREFIXES", "PATTERN", "SAMPLED", "MAX_FREQ", "HOT>=64", "SAMPLED_MEM",
				"hot:item:<int>", "255", "42", "12.0 MB",
				"HOT KEYS", "KEY", "TYPE", "FREQ(0-255)", "MEM", "TTL",
				"hot:item:1", "4.0 KB", "30s", "no-ttl",
				"Warnings", "sampled replica only",
			} {
				if !strings.Contains(strippedLFU, want) {
					t.Fatalf("HotKeysText LFU missing %q in:\n%s", want, strippedLFU)
				}
			}

			shortLFU := HotKeysShort(lfuRep, tc.st)
			assertNoUnsafeTerminalSequences(t, shortLFU)
			assertNoDashes(t, shortLFU)
			sLFU := ansi.Strip(shortLFU)
			for _, want := range []string{
				"HOTKEYS valkey://prod:6379", "mode=lfu", "policy=allkeys-lfu", "[replica]",
				"hot:item:1", "freq=255", "mem=4.0 KB", "type=string",
				"freq=-", "+1 more", "! sampled replica only",
			} {
				if !strings.Contains(sLFU, want) {
					t.Fatalf("HotKeysShort LFU missing %q in:\n%s", want, sLFU)
				}
			}

			// IDLETIME fallback mode + empty keys case.
			idleRep := &client.HotKeysReport{
				Target:          "redis://127.0.0.1:6379",
				MaxMemoryPolicy: "allkeys-lru",
				RankingMode:     "idletime",
				SampledKeys:     1000,
				TotalDBKeys:     1000,
				DurationMillis:  45,
				Prefixes: []client.HotPrefixEntry{
					{Pattern: "sess:<uuid>", SampledKeys: 500, MinIdleSeconds: 2, ActiveUnder60s: 420, SampledBytes: 5 << 20},
				},
				Keys: []client.HotKeyEntry{
					{Key: "sess:abc", Pattern: "sess:<uuid>", Type: "string", IdleSeconds: 2, IdleKnown: true, MemoryBytes: 1024, PTTLMs: 3600_000},
					{Key: "sess:unk", Pattern: "sess:<uuid>", Type: "string", IdleSeconds: -1, IdleKnown: false, MemoryBytes: 512, PTTLMs: -1},
				},
				Warnings: []string{
					`maxmemory-policy is "allkeys-lru" (not *-lfu); ranking active keys by lowest OBJECT IDLETIME instead of LFU OBJECT FREQ`,
				},
			}
			txtIdle := HotKeysText(idleRep, tc.st)
			assertNoUnsafeTerminalSequences(t, txtIdle)
			assertNoDashes(t, txtIdle)
			strippedIdle := ansi.Strip(txtIdle)
			for _, want := range []string{
				"mode: idletime", "policy: allkeys-lru",
				"MIN_IDLE", "ACTIVE<60S", "2s", "420",
				"IDLE", "sess:abc", "sess:unk",
			} {
				if !strings.Contains(strippedIdle, want) {
					t.Fatalf("HotKeysText idletime missing %q in:\n%s", want, strippedIdle)
				}
			}

			shortIdle := ansi.Strip(HotKeysShort(idleRep, tc.st))
			if !strings.Contains(shortIdle, "idle=2s") || !strings.Contains(shortIdle, "idle=-") {
				t.Fatalf("unexpected HotKeysShort idletime:\n%s", shortIdle)
			}
			if strings.Contains(shortIdle, "not *-lfu") {
				t.Fatalf("HotKeysShort should omit redundant not *-lfu warning:\n%s", shortIdle)
			}

			emptyRep := &client.HotKeysReport{Target: "redis://127.0.0.1:6379", RankingMode: "idletime"}
			if got := ansi.Strip(HotKeysText(emptyRep, tc.st)); !strings.Contains(got, "No keys matched.") {
				t.Fatalf("expected No keys matched in empty HotKeysText:\n%s", got)
			}
			if got := ansi.Strip(HotKeysShort(emptyRep, tc.st)); !strings.Contains(got, "No keys matched.") {
				t.Fatalf("expected No keys matched in empty HotKeysShort:\n%s", got)
			}
		})
	}
}

func TestPrefixesTextTTLBucketsCliffAndTopKeys(t *testing.T) {
	rep := &model.PrefixReport{
		Source:        "rdb",
		Target:        "dump.rdb",
		RDBVersion:    11,
		Exact:         true,
		TotalDBKeys:   1000,
		SampledKeys:   1000,
		EstTotalBytes: 25 << 20,
		TTLBuckets: model.TTLBuckets{
			NoTTL:    200,
			Under5m:  500, // 500 / 800 = 62.5% of expiring (>= 50% and expiring >= 100 -> Warn)
			Under1h:  100,
			Under24h: 100,
			Under7d:  50,
			Over7d:   50,
		},
		Prefixes: []model.PrefixStat{
			{Pattern: "blob:<int>", DominantType: "string", EstKeys: 1000, EstBytes: 25 << 20, MemorySharePct: 100.0},
		},
		TopKeys: []model.BigKey{
			{Key: "blob:999\x1b[31m\u202e", Pattern: "blob:<int>", Type: "string", DB: 2, EstBytes: 10 << 20, Elements: 0, PTTLMs: -1},
			{Key: "list:big", Pattern: "list:big", Type: "list", DB: 0, EstBytes: 4 << 20, Elements: 25000, PTTLMs: 180_000},
		},
	}

	for _, tc := range allStyles() {
		t.Run(tc.name, func(t *testing.T) {
			out := PrefixesText(rep, tc.st)
			assertNoUnsafeTerminalSequences(t, out)
			assertNoDashes(t, out)
			stripped := ansi.Strip(out)
			for _, want := range []string{
				"ttl: no-ttl 200  <5m 500  5m-1h 100  1h-24h 100  1d-7d 50  >7d 50",
				"TOP LARGEST KEYS",
				"KEY", "TYPE", "DB", "EST_MEM", "ELEMENTS", "TTL", "PATTERN",
				"blob:999", "db2", "10.0 MB", "no-ttl",
				"list:big", "db0", "4.0 MB", "25.0K", "3m",
			} {
				if !strings.Contains(stripped, want) {
					t.Fatalf("PrefixesText missing %q in:\n%s", want, stripped)
				}
			}
			if tc.st.Color && !strings.Contains(out, tc.st.Warn.Render("<5m 500")) {
				t.Errorf("expected expiration cliff <5m 500 to be styled with Warn")
			}
		})
	}
}
