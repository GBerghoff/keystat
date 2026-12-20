//go:build live

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/diff"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/tui"
	"github.com/GBerghoff/keystat/internal/ui"
)

type liveEngineTarget struct {
	name       string
	envVar     string
	wantEngine string
	url        string
}

func configuredLiveEngines(t *testing.T) []liveEngineTarget {
	t.Helper()
	candidates := []liveEngineTarget{
		{
			name:       "valkey8",
			envVar:     "KEYSTAT_LIVE_VALKEY_URL",
			wantEngine: "valkey",
			url:        strings.TrimSpace(os.Getenv("KEYSTAT_LIVE_VALKEY_URL")),
		},
		{
			name:       "redis7",
			envVar:     "KEYSTAT_LIVE_REDIS_URL",
			wantEngine: "redis",
			url:        strings.TrimSpace(os.Getenv("KEYSTAT_LIVE_REDIS_URL")),
		},
	}
	var out []liveEngineTarget
	for _, c := range candidates {
		if c.url != "" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Skip("skipping live engine tests: set KEYSTAT_LIVE_VALKEY_URL and/or KEYSTAT_LIVE_REDIS_URL")
	}
	return out
}

func makeFloat32VectorBytes(dims int) []byte {
	buf := make([]byte, dims*4)
	for i := range dims {
		val := float32(i+1) * 0.03125
		if i%2 == 1 {
			val = -val
		}
		binary.LittleEndian.PutUint32(buf[i*4:i*4+4], math.Float32bits(val))
	}
	return buf
}

func mustWriteCmd(t *testing.T, env *testEnv, url string, cmdArgs ...string) string {
	t.Helper()
	args := make([]string, 0, len(cmdArgs)+4)
	args = append(args, "--url", url, "--allow-write", "cmd")
	args = append(args, cmdArgs...)
	code, out, errOut := env.run(args...)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("write cmd %v against %s failed: code=%d stderr=%q out=%q", cmdArgs[:min(len(cmdArgs), 3)], url, code, errOut, out)
	}
	return out
}

func seedLiveEngine(t *testing.T, env *testEnv, url string) {
	t.Helper()

	mustWriteCmd(t, env, url, "FLUSHDB")

	// Session JSON strings with TTL.
	for i := 1; i <= 10; i++ {
		key := fmt.Sprintf("sess:11111111-1111-1111-1111-%012d", i)
		payload := fmt.Sprintf(`{"user":"user-%d","role":"member","session":%d,"token":"sk-live1234567890abcdef1234"}`, i, i)
		mustWriteCmd(t, env, url, "SET", key, payload, "EX", "3600")
	}

	// Large cache payloads without TTL.
	largePayload := strings.Repeat("cached-payload-block-0123456789abcdef-", 120)
	for i := 1; i <= 20; i++ {
		key := fmt.Sprintf("leak:cache:%d", i)
		mustWriteCmd(t, env, url, "SET", key, largePayload)
	}

	// User profile hashes.
	for i := 101; i <= 105; i++ {
		key := fmt.Sprintf("user:%d:profile", i)
		mustWriteCmd(t, env, url, "HSET", key,
			"name", fmt.Sprintf("Alice %d", i),
			"email", fmt.Sprintf("alice%d@example.com", i),
			"plan", "pro",
			"tier", "enterprise",
		)
	}

	// Job queue list.
	mustWriteCmd(t, env, url, "RPUSH", "queue:jobs", "job-1", "job-2", "job-3", "job-4", "job-5")

	// Active tags set.
	mustWriteCmd(t, env, url, "SADD", "tags:active", "go", "valkey", "redis", "cache")

	// Global leaderboard sorted set.
	mustWriteCmd(t, env, url, "ZADD", "rank:global", "100", "alice", "250", "bob", "400", "carol")

	// Raw float32 binary vectors (32 dims = 128 bytes, matches detectFloat32Vector threshold).
	vec := string(makeFloat32VectorBytes(32))
	for i := 1; i <= 3; i++ {
		key := fmt.Sprintf("vec:emb:%d", i)
		mustWriteCmd(t, env, url, "SET", key, vec)
	}

	// Orders stream with consumer group and unacknowledged PEL pending entries.
	for i := 1; i <= 4; i++ {
		mustWriteCmd(t, env, url, "XADD", "events:orders", "*",
			"order_id", fmt.Sprintf("ord-%d", i),
			"status", "created",
		)
	}
	mustWriteCmd(t, env, url, "XGROUP", "CREATE", "events:orders", "workers", "0")
	mustWriteCmd(t, env, url, "XREADGROUP", "GROUP", "workers", "worker-1", "COUNT", "2", "STREAMS", "events:orders", ">")
}

func assertCompactSingleLineJSON(t *testing.T, label, out string) {
	t.Helper()
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("%s --compact expected single newline-terminated line, got %d newlines:\n%s", label, strings.Count(out, "\n"), out)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("%s --compact emitted invalid JSON:\n%s", label, out)
	}
}

func TestLiveEnginesE2E(t *testing.T) {
	engines := configuredLiveEngines(t)

	for _, eng := range engines {
		t.Run(eng.name, func(t *testing.T) {
			env := newTestEnv(t)
			seedLiveEngine(t, env, eng.url)

			t.Run("doctor", func(t *testing.T) {
				verifyLiveDoctor(t, env, eng)
			})
			t.Run("stat", func(t *testing.T) {
				verifyLiveStat(t, env, eng)
			})
			t.Run("hotkeys", func(t *testing.T) {
				verifyLiveHotKeys(t, env, eng)
			})
			t.Run("prefixes", func(t *testing.T) {
				verifyLivePrefixes(t, env, eng)
			})
			t.Run("inspect", func(t *testing.T) {
				verifyLiveInspect(t, env, eng)
			})
			t.Run("nodes", func(t *testing.T) {
				verifyLiveNodes(t, env, eng)
			})
			t.Run("streams", func(t *testing.T) {
				verifyLiveStreams(t, env, eng)
			})
			t.Run("slowlog_and_clients", func(t *testing.T) {
				verifyLiveSlowlogAndClients(t, env, eng)
			})
			t.Run("cmd_readonly_guard", func(t *testing.T) {
				verifyLiveCmdGuard(t, env, eng)
			})
			t.Run("tui_live_hydration", func(t *testing.T) {
				verifyLiveTUIHydration(t, eng)
			})
		})
	}
}

func verifyLiveDoctor(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	code, out, errOut := env.run("--url", eng.url, "doctor", "--json")
	if (code != exitcode.OK && code != exitcode.Warning) || errOut != "" {
		t.Fatalf("doctor --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var rep doctor.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor --json invalid JSON: %v\n%s", err, out)
	}
	if rep.Summary.Engine != eng.wantEngine {
		t.Fatalf("doctor engine = %q, want %q (version=%q)", rep.Summary.Engine, eng.wantEngine, rep.Summary.Version)
	}
	if rep.Summary.Version == "" {
		t.Fatalf("doctor version is empty: %+v", rep.Summary)
	}
	if rep.Summary.Mode != "standalone" {
		t.Fatalf("doctor mode = %q, want standalone", rep.Summary.Mode)
	}
	if rep.Summary.TotalKeys < 40 {
		t.Fatalf("doctor total_keys = %d, expected >= 40 seeded keys", rep.Summary.TotalKeys)
	}
	if rep.ExitCode != code {
		t.Fatalf("doctor exit_code field (%d) != process exit code (%d)", rep.ExitCode, code)
	}

	codeC, outC, errC := env.run("--url", eng.url, "doctor", "--compact")
	if codeC != code || errC != "" {
		t.Fatalf("doctor --compact failed: code=%d want=%d stderr=%q", codeC, code, errC)
	}
	assertCompactSingleLineJSON(t, "doctor", outC)

	codeS, outS, errS := env.run("--url", eng.url, "doctor", "--short")
	if codeS != code || errS != "" || strings.TrimSpace(outS) == "" {
		t.Fatalf("doctor --short failed: code=%d want=%d stderr=%q out=%q", codeS, code, errS, outS)
	}

	codeT, outT, errT := env.run("--url", eng.url, "doctor", "--text")
	if codeT != code || errT != "" || !strings.Contains(strings.ToLower(outT), eng.wantEngine) {
		t.Fatalf("doctor --text failed: code=%d want=%d stderr=%q out=%q", codeT, code, errT, outT)
	}
}

func verifyLiveStat(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	code, out, errOut := env.run("--url", eng.url, "stat", "--samples", "3", "--interval", "50ms", "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("stat --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var rep client.StatReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("stat --json invalid JSON: %v\n%s", err, out)
	}
	if rep.Samples < 3 || len(rep.Nodes) == 0 {
		t.Fatalf("unexpected live stat report: samples=%d nodes=%d", rep.Samples, len(rep.Nodes))
	}

	codeC, outC, errC := env.run("--url", eng.url, "stat", "--samples", "3", "--interval", "50ms", "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("stat --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "stat", outC)

	codeS, outS, errS := env.run("--url", eng.url, "stat", "--samples", "3", "--interval", "50ms", "--short")
	if codeS != exitcode.OK || errS != "" || !strings.Contains(outS, "STAT") {
		t.Fatalf("stat --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT := env.run("--url", eng.url, "stat", "--samples", "3", "--interval", "50ms", "--text")
	if codeT != exitcode.OK || errT != "" || !strings.Contains(outT, "STAT") || !strings.Contains(outT, "P50") {
		t.Fatalf("stat --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}
}

func verifyLiveHotKeys(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	code, out, errOut := env.run("--url", eng.url, "hotkeys", "--sample", "200", "--top", "5", "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("hotkeys --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var rep client.HotKeysReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("hotkeys --json invalid JSON: %v\n%s", err, out)
	}
	if rep.SampledKeys == 0 || len(rep.Keys) == 0 {
		t.Fatalf("unexpected live hotkeys report: sampled=%d keys=%d", rep.SampledKeys, len(rep.Keys))
	}

	codeC, outC, errC := env.run("--url", eng.url, "hotkeys", "--sample", "200", "--top", "5", "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("hotkeys --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "hotkeys", outC)

	codeS, outS, errS := env.run("--url", eng.url, "hotkeys", "--sample", "200", "--top", "5", "--short")
	if codeS != exitcode.OK || errS != "" || !strings.Contains(outS, "HOTKEYS") {
		t.Fatalf("hotkeys --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT := env.run("--url", eng.url, "hotkeys", "--sample", "200", "--top", "5", "--text")
	if codeT != exitcode.OK || errT != "" || !strings.Contains(outT, "HOTKEYS") || !strings.Contains(outT, "HOT KEYS") {
		t.Fatalf("hotkeys --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}
}

func verifyLivePrefixes(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	code, out, errOut := env.run("--url", eng.url, "prefixes", "--sample", "500", "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("prefixes --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var rep model.PrefixReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("prefixes --json invalid JSON: %v\n%s", err, out)
	}
	if rep.Source != "live" {
		t.Fatalf("prefixes source = %q, want live", rep.Source)
	}
	if rep.SampledKeys < 40 || rep.SampledBytes <= 0 || rep.EstTotalBytes <= 0 {
		t.Fatalf("unexpected prefix metrics: sampled_keys=%d sampled_bytes=%d est_total_bytes=%d", rep.SampledKeys, rep.SampledBytes, rep.EstTotalBytes)
	}

	byPattern := make(map[string]model.PrefixStat, len(rep.Prefixes))
	for _, p := range rep.Prefixes {
		byPattern[p.Pattern] = p
	}

	sessStat, ok := byPattern["sess:<uuid>"]
	if !ok {
		t.Fatalf("expected collapsed pattern sess:<uuid>, got patterns: %v", patternNames(rep.Prefixes))
	}
	if sessStat.SampledKeys != 10 || sessStat.NoTTLKeys != 0 || sessStat.SampledBytes <= 0 {
		t.Fatalf("unexpected sess:<uuid> stats: %+v", sessStat)
	}

	leakStat, ok := byPattern["leak:cache:<int>"]
	if !ok {
		t.Fatalf("expected collapsed pattern leak:cache:<int>, got patterns: %v", patternNames(rep.Prefixes))
	}
	if leakStat.SampledKeys != 20 || leakStat.NoTTLKeys != 20 || leakStat.NoTTLPct < 99.0 || leakStat.SampledBytes <= 0 {
		t.Fatalf("unexpected leak:cache:<int> stats: %+v", leakStat)
	}

	userStat, ok := byPattern["user:<int>:profile"]
	if !ok {
		t.Fatalf("expected collapsed pattern user:<int>:profile, got patterns: %v", patternNames(rep.Prefixes))
	}
	if userStat.SampledKeys != 5 || userStat.DominantType != "hash" {
		t.Fatalf("unexpected user:<int>:profile stats: %+v", userStat)
	}

	vecStat, ok := byPattern["vec:emb:<int>"]
	if !ok {
		t.Fatalf("expected collapsed pattern vec:emb:<int>, got patterns: %v", patternNames(rep.Prefixes))
	}
	if vecStat.SampledKeys != 3 || vecStat.SampledBytes <= 0 {
		t.Fatalf("unexpected vec:emb:<int> stats: %+v", vecStat)
	}

	codeC, outC, errC := env.run("--url", eng.url, "prefixes", "--sample", "500", "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("prefixes --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "prefixes", outC)

	codeS, outS, errS := env.run("--url", eng.url, "prefixes", "--sample", "500", "--short")
	if codeS != exitcode.OK || errS != "" || !strings.Contains(outS, "leak:cache:<int>") {
		t.Fatalf("prefixes --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT := env.run("--url", eng.url, "prefixes", "--sample", "500", "--text")
	if codeT != exitcode.OK || errT != "" || !strings.Contains(outT, "sess:<uuid>") || !strings.Contains(outT, "leak:cache:<int>") {
		t.Fatalf("prefixes --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}
}

func patternNames(stats []model.PrefixStat) []string {
	out := make([]string, len(stats))
	for i, s := range stats {
		out[i] = s.Pattern
	}
	return out
}

func verifyLiveInspect(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	inspectJSON := func(key string) client.KeyInspection {
		t.Helper()
		code, out, errOut := env.run("--url", eng.url, "inspect", key, "--json")
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("inspect %q --json failed: code=%d stderr=%q out=%q", key, code, errOut, out)
		}
		var ins client.KeyInspection
		if err := json.Unmarshal([]byte(out), &ins); err != nil {
			t.Fatalf("inspect %q invalid JSON: %v\n%s", key, err, out)
		}
		return ins
	}

	// String / JSON with TTL and redacted API key.
	strKey := "sess:11111111-1111-1111-1111-000000000001"
	strIns := inspectJSON(strKey)
	if !strIns.Exists || strIns.Type != "string" || strIns.MemoryBytes <= 0 || strIns.PTTLMs <= 0 {
		t.Fatalf("unexpected string inspect: %+v", strIns)
	}
	if len(strIns.JSONKeys) < 3 {
		t.Fatalf("expected JSON top-level keys extracted, got %v", strIns.JSONKeys)
	}
	if strings.Contains(strIns.StringPreview, "sk-live1234567890abcdef1234") || !strings.Contains(strIns.StringPreview, "[REDACTED]") {
		t.Fatalf("expected API token to be redacted in string preview: %q", strIns.StringPreview)
	}

	// Verify all output modes on string inspect.
	codeC, outC, errC := env.run("--url", eng.url, "inspect", strKey, "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("inspect --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "inspect", outC)

	codeS, outS, errS := env.run("--url", eng.url, "inspect", strKey, "--short")
	if codeS != exitcode.OK || errS != "" || !strings.Contains(outS, "string") {
		t.Fatalf("inspect --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT := env.run("--url", eng.url, "inspect", strKey, "--text")
	if codeT != exitcode.OK || errT != "" || !strings.Contains(outT, strKey) {
		t.Fatalf("inspect --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}

	// Hash.
	hashIns := inspectJSON("user:101:profile")
	if !hashIns.Exists || hashIns.Type != "hash" || hashIns.Length != 4 || len(hashIns.HashFields) != 4 || hashIns.MemoryBytes <= 0 {
		t.Fatalf("unexpected hash inspect: %+v", hashIns)
	}

	// List.
	listIns := inspectJSON("queue:jobs")
	if !listIns.Exists || listIns.Type != "list" || listIns.Length != 5 || len(listIns.ListItems) != 5 || listIns.MemoryBytes <= 0 {
		t.Fatalf("unexpected list inspect: %+v", listIns)
	}

	// Set.
	setIns := inspectJSON("tags:active")
	if !setIns.Exists || setIns.Type != "set" || setIns.Length != 4 || len(setIns.SetMembers) != 4 || setIns.MemoryBytes <= 0 {
		t.Fatalf("unexpected set inspect: %+v", setIns)
	}

	// ZSet.
	zsetIns := inspectJSON("rank:global")
	if !zsetIns.Exists || zsetIns.Type != "zset" || zsetIns.Length != 3 || len(zsetIns.ZSetMembers) != 3 || zsetIns.MemoryBytes <= 0 {
		t.Fatalf("unexpected zset inspect: %+v", zsetIns)
	}

	// Stream + consumer groups.
	streamIns := inspectJSON("events:orders")
	if !streamIns.Exists || streamIns.Type != "stream" || streamIns.Length != 4 || len(streamIns.StreamEntries) != 4 || len(streamIns.StreamGroups) != 1 {
		t.Fatalf("unexpected stream inspect: %+v", streamIns)
	}
	if streamIns.StreamGroups[0].Name != "workers" || streamIns.StreamGroups[0].Pending != 2 {
		t.Fatalf("unexpected stream group in inspect: %+v", streamIns.StreamGroups[0])
	}

	// Raw float32 binary vector.
	vecIns := inspectJSON("vec:emb:1")
	if !vecIns.Exists || vecIns.Type != "string" || !vecIns.IsBinary || !vecIns.IsVector || vecIns.VectorDims != 32 {
		t.Fatalf("unexpected vector inspect: %+v", vecIns)
	}

	// Missing key.
	missIns := inspectJSON("missing:live:key")
	if missIns.Exists || missIns.Type != "none" {
		t.Fatalf("unexpected missing key inspect: %+v", missIns)
	}
}

func verifyLiveNodes(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	code, out, errOut := env.run("--url", eng.url, "nodes", "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("nodes --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var topo client.Topology
	if err := json.Unmarshal([]byte(out), &topo); err != nil {
		t.Fatalf("nodes --json invalid JSON: %v\n%s", err, out)
	}
	if topo.Mode != "standalone" || len(topo.Nodes) != 1 {
		t.Fatalf("unexpected standalone topology: %+v", topo)
	}
	n := topo.Nodes[0]
	if n.PingRTTMillis <= 0 || n.TotalKeys < 40 || n.Info.Engine != eng.wantEngine {
		t.Fatalf("unexpected node snapshot: rtt=%v keys=%d engine=%q", n.PingRTTMillis, n.TotalKeys, n.Info.Engine)
	}

	codeC, outC, errC := env.run("--url", eng.url, "nodes", "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("nodes --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "nodes", outC)

	codeS, outS, errS := env.run("--url", eng.url, "nodes", "--short")
	if codeS != exitcode.OK || errS != "" || !strings.Contains(outS, "standalone") {
		t.Fatalf("nodes --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT := env.run("--url", eng.url, "nodes", "--text")
	if codeT != exitcode.OK || errT != "" || !strings.Contains(outT, "TOPOLOGY") {
		t.Fatalf("nodes --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}
}

func verifyLiveStreams(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	code, out, errOut := env.run("--url", eng.url, "streams", "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("streams --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var streams []client.StreamInfo
	if err := json.Unmarshal([]byte(out), &streams); err != nil {
		t.Fatalf("streams --json invalid JSON: %v\n%s", err, out)
	}
	var found *client.StreamInfo
	for i := range streams {
		if streams[i].Key == "events:orders" {
			found = &streams[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("events:orders stream not found in %+v", streams)
	}
	if found.Length != 4 || found.GroupsCount != 1 || found.TotalPending != 2 {
		t.Fatalf("unexpected events:orders stream stats: %+v", *found)
	}

	codeC, outC, errC := env.run("--url", eng.url, "streams", "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("streams --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "streams", outC)

	codeS, outS, errS := env.run("--url", eng.url, "streams", "--short")
	if codeS != exitcode.OK || errS != "" || !strings.Contains(outS, "events:orders") {
		t.Fatalf("streams --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT := env.run("--url", eng.url, "streams", "--text")
	if codeT != exitcode.OK || errT != "" || !strings.Contains(outT, "events:orders") {
		t.Fatalf("streams --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}
}

func verifyLiveSlowlogAndClients(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	// Temporarily capture at least one real slowlog entry, then restore the default threshold.
	mustWriteCmd(t, env, eng.url, "CONFIG", "SET", "slowlog-log-slower-than", "0")
	defer func() {
		mustWriteCmd(t, env, eng.url, "CONFIG", "SET", "slowlog-log-slower-than", "10000")
	}()
	codePing, _, errPing := env.run("--url", eng.url, "cmd", "PING")
	if codePing != exitcode.OK || errPing != "" {
		t.Fatalf("cmd PING failed: code=%d stderr=%q", codePing, errPing)
	}
	mustWriteCmd(t, env, eng.url, "CONFIG", "SET", "slowlog-log-slower-than", "10000")

	// slowlog across all 4 output modes.
	code, out, errOut := env.run("--url", eng.url, "slowlog", "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("slowlog --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var sl slowlogOutput
	if err := json.Unmarshal([]byte(out), &sl); err != nil {
		t.Fatalf("slowlog --json invalid JSON: %v\n%s", err, out)
	}
	if len(sl.Slowlog) == 0 {
		t.Fatalf("expected at least 1 real slowlog entry in JSON output:\n%s", out)
	}

	codeC, outC, errC := env.run("--url", eng.url, "slowlog", "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("slowlog --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "slowlog", outC)

	codeS, outS, errS := env.run("--url", eng.url, "slowlog", "--short")
	if codeS != exitcode.OK || errS != "" || !strings.Contains(outS, "slowlog:") {
		t.Fatalf("slowlog --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT := env.run("--url", eng.url, "slowlog", "--text")
	if codeT != exitcode.OK || errT != "" || !strings.Contains(outT, "Slowlog (") {
		t.Fatalf("slowlog --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}

	// clients across all 4 output modes.
	code, out, errOut = env.run("--url", eng.url, "clients", "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("clients --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var conns []client.ClientConn
	if err := json.Unmarshal([]byte(out), &conns); err != nil {
		t.Fatalf("clients --json invalid JSON: %v\n%s", err, out)
	}
	if len(conns) == 0 {
		t.Fatalf("expected at least 1 active client connection, got 0")
	}

	codeC, outC, errC = env.run("--url", eng.url, "clients", "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("clients --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "clients", outC)

	codeS, outS, errS = env.run("--url", eng.url, "clients", "--short")
	if codeS != exitcode.OK || errS != "" || !strings.Contains(outS, "clients:") {
		t.Fatalf("clients --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT = env.run("--url", eng.url, "clients", "--text")
	if codeT != exitcode.OK || errT != "" || !strings.Contains(outT, "Clients (") {
		t.Fatalf("clients --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}
}

func verifyLiveCmdGuard(t *testing.T, env *testEnv, eng liveEngineTarget) {
	t.Helper()

	blocked := [][]string{
		{"SET", "guard:blocked", "1"},
		{"DEL", "rank:global"},
		{"KEYS", "*"},
		{"MONITOR"},
		{"DEBUG", "SLEEP", "0"},
		{"EVAL_RO", "return 1", "0"},
	}
	for _, cmdArgs := range blocked {
		args := append([]string{"--url", eng.url, "cmd"}, cmdArgs...)
		code, _, errOut := env.run(args...)
		if code != exitcode.BadRequest {
			t.Fatalf("expected BadRequest (%d) for blocked cmd %v, got %d (stderr=%q)", exitcode.BadRequest, cmdArgs, code, errOut)
		}
		if !strings.Contains(strings.ToLower(errOut), "read-only") {
			t.Fatalf("expected read-only guard explanation for %v, got stderr=%q", cmdArgs, errOut)
		}
	}

	// INFO server in JSON, compact, short, text.
	code, out, errOut := env.run("--url", eng.url, "cmd", "INFO", "server", "--json")
	if code != exitcode.OK || errOut != "" || !strings.Contains(strings.ToLower(out), eng.wantEngine) {
		t.Fatalf("cmd INFO server --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", eng.url, "cmd", "INFO", "server", "--compact")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("cmd INFO server --compact failed: code=%d stderr=%q", code, errOut)
	}
	assertCompactSingleLineJSON(t, "cmd INFO server", out)

	code, out, errOut = env.run("--url", eng.url, "cmd", "INFO", "server", "--short")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) == "" {
		t.Fatalf("cmd INFO server --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// ZRANGE rank:global 0 -1 --text (tests hoisted global flags + negative Redis index).
	code, out, errOut = env.run("--url", eng.url, "cmd", "ZRANGE", "rank:global", "0", "-1", "--text")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("cmd ZRANGE rank:global 0 -1 --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	for _, member := range []string{"alice", "bob", "carol"} {
		if !strings.Contains(out, member) {
			t.Fatalf("expected %q in ZRANGE output:\n%s", member, out)
		}
	}

	// -u shorthand matches --url (valkey-cli / redis-cli ergonomics).
	code, out, errOut = env.run("-u", eng.url, "cmd", "PING", "--text")
	if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) != "PONG" {
		t.Fatalf("-u cmd PING --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// CONFIG GET requirepass returns valid JSON without leaking any URL password.
	code, out, errOut = env.run("-u", eng.url, "cmd", "CONFIG", "GET", "requirepass", "--json")
	if code != exitcode.OK || errOut != "" || !json.Valid([]byte(out)) || !strings.Contains(strings.ToLower(out), "requirepass") {
		t.Fatalf("cmd CONFIG GET requirepass --json failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	if u, err := url.Parse(eng.url); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" && strings.Contains(out, pw) {
			t.Fatalf("cmd CONFIG GET requirepass leaked URL password in output: %q", out)
		}
	}
}

func pumpLiveTUICmd(m tui.Model, cmd tea.Cmd, maxMsgs int) tui.Model {
	if cmd == nil {
		return m
	}
	msg := cmd()
	if msg == nil {
		return m
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		processed := 0
		for _, sub := range batch {
			if sub == nil {
				continue
			}
			if maxMsgs > 0 && processed >= maxMsgs {
				break
			}
			subMsg := sub()
			if subMsg == nil {
				continue
			}
			next, _ := m.Update(subMsg)
			m = next.(tui.Model)
			processed++
		}
		return m
	}
	next, _ := m.Update(msg)
	return next.(tui.Model)
}

func verifyLiveTUIHydration(t *testing.T, eng liveEngineTarget) {
	t.Helper()

	target, err := config.ResolveWithLookup(nil, config.Overrides{
		URL:     eng.url,
		Timeout: 5 * time.Second,
	}, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("resolve target: %v", err)
	}
	c, err := client.New(target)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	m := tui.NewModel(c, ui.NewStyles(false), tui.Options{
		ProfileName:        eng.name,
		HistoryPath:        filepath.Join(t.TempDir(), "history.jsonl"),
		DisableOSClipboard: true,
	})

	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(tui.Model)

	initCmd := m.Init()
	if initCmd == nil {
		t.Fatal("m.Init() returned nil cmd")
	}
	// m.Init() batches [fetchClusterCmd, scheduleTickCmd]; execute the initial fetch command without waiting 5s on the tick timer.
	m = pumpLiveTUICmd(m, initCmd, 1)

	v0 := m.View()
	if !v0.AltScreen || strings.TrimSpace(v0.Content) == "" {
		t.Fatalf("initial TUI View() empty or AltScreen=false: alt=%v len=%d", v0.AltScreen, len(v0.Content))
	}

	// Switch across views 1..7 and trigger live prefix scan on 2:Prefixes.
	for _, r := range []rune{'2', '3', '4', '5', '6', '7', '1'} {
		var cmd tea.Cmd
		next, cmd = m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		m = next.(tui.Model)

		if r == '2' {
			if cmd == nil {
				t.Fatal("expected switching to 2:Prefixes to trigger initial live prefix scan cmd")
			}
			m = pumpLiveTUICmd(m, cmd, 0)
			// Also trigger an explicit live rescan with 'R'.
			next, cmd = m.Update(tea.KeyPressMsg{Code: 'R', Text: "R"})
			m = next.(tui.Model)
			if cmd == nil {
				t.Fatal("expected 'R' on 2:Prefixes to trigger live prefix rescan cmd")
			}
			m = pumpLiveTUICmd(m, cmd, 0)
		}

		view := m.View()
		if !view.AltScreen {
			t.Fatalf("view %q returned AltScreen=false", string(r))
		}
		if strings.TrimSpace(view.Content) == "" {
			t.Fatalf("view %q rendered empty content", string(r))
		}
		if r == '2' && !strings.Contains(view.Content, "leak:cache:<int>") && !strings.Contains(view.Content, "sess:<uuid>") {
			t.Fatalf("2:Prefixes view missing scanned live prefixes:\n%s", view.Content)
		}
	}
}

func TestLiveDiffAndRDB(t *testing.T) {
	valkeyURL := strings.TrimSpace(os.Getenv("KEYSTAT_LIVE_VALKEY_URL"))
	redisURL := strings.TrimSpace(os.Getenv("KEYSTAT_LIVE_REDIS_URL"))
	valkeyRDB := strings.TrimSpace(os.Getenv("KEYSTAT_LIVE_VALKEY_RDB"))
	redisRDB := strings.TrimSpace(os.Getenv("KEYSTAT_LIVE_REDIS_RDB"))

	if valkeyURL == "" && redisURL == "" && valkeyRDB == "" && redisRDB == "" {
		t.Skip("skipping live diff/RDB tests: set KEYSTAT_LIVE_VALKEY_URL and KEYSTAT_LIVE_REDIS_URL")
	}

	t.Run("diff_valkey_vs_redis", func(t *testing.T) {
		runLiveDiffSubtest(t, valkeyURL, redisURL)
	})

	t.Run("rdb_snapshot", func(t *testing.T) {
		runLiveRDBSubtest(t, valkeyRDB, redisRDB)
	})
}

func runLiveDiffSubtest(t *testing.T, valkeyURL, redisURL string) {
	t.Helper()
	if valkeyURL == "" || redisURL == "" {
		t.Skip("skipping live diff: both KEYSTAT_LIVE_VALKEY_URL and KEYSTAT_LIVE_REDIS_URL are required")
	}
	env := newTestEnv(t)
	seedLiveEngine(t, env, valkeyURL)
	seedLiveEngine(t, env, redisURL)

	code, out, errOut := env.run("diff", valkeyURL, redisURL, "--prefixes", "--json")
	if code != exitcode.Warning || errOut != "" {
		t.Fatalf("diff --prefixes --json expected exit %d and empty stderr, got code=%d stderr=%q out=%q", exitcode.Warning, code, errOut, out)
	}
	var rep diff.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("diff invalid JSON: %v\n%s", err, out)
	}
	if rep.Identical {
		t.Fatalf("expected non-identical diff report between Valkey (allkeys-lru) and Redis (noeviction)")
	}
	if rep.Left.Engine != "valkey" || rep.Right.Engine != "redis" {
		t.Fatalf("unexpected diff engines: left=%q right=%q", rep.Left.Engine, rep.Right.Engine)
	}
	assertMaxMemoryPolicyDrift(t, rep.Diffs)

	codeC, outC, errC := env.run("diff", valkeyURL, redisURL, "--prefixes", "--compact")
	if codeC != exitcode.Warning || errC != "" {
		t.Fatalf("diff --compact failed: code=%d stderr=%q", codeC, errC)
	}
	assertCompactSingleLineJSON(t, "diff", outC)

	codeS, outS, errS := env.run("diff", valkeyURL, redisURL, "--prefixes", "--short")
	if codeS != exitcode.Warning || errS != "" || !strings.Contains(outS, "identical=false") {
		t.Fatalf("diff --short failed: code=%d stderr=%q out=%q", codeS, errS, outS)
	}

	codeT, outT, errT := env.run("diff", valkeyURL, redisURL, "--prefixes", "--text")
	if codeT != exitcode.Warning || errT != "" || !strings.Contains(outT, "maxmemory-policy") {
		t.Fatalf("diff --text failed: code=%d stderr=%q out=%q", codeT, errT, outT)
	}

	codeZ, outZ, errZ := env.run("diff", valkeyURL, redisURL, "--prefixes", "--exit-zero", "--json")
	if codeZ != exitcode.OK || errZ != "" {
		t.Fatalf("diff --exit-zero expected exit 0, got code=%d stderr=%q out=%q", codeZ, errZ, outZ)
	}
	var repZ diff.Report
	if err := json.Unmarshal([]byte(outZ), &repZ); err != nil || repZ.Identical || repZ.ExitCode != 0 {
		t.Fatalf("unexpected diff --exit-zero report: err=%v rep=%+v", err, repZ)
	}
}

func assertMaxMemoryPolicyDrift(t *testing.T, diffs []diff.ItemDiff) {
	t.Helper()
	for _, d := range diffs {
		if d.Category == "config" && d.Key == "maxmemory-policy" {
			if d.Left != "allkeys-lru" || d.Right != "noeviction" || d.Severity != diff.SeverityBreaking {
				t.Fatalf("unexpected maxmemory-policy diff: %+v", d)
			}
			return
		}
	}
	t.Fatalf("expected maxmemory-policy config drift in diff report, got %d diffs: %+v", len(diffs), diffs)
}

func runLiveRDBSubtest(t *testing.T, valkeyRDB, redisRDB string) {
	t.Helper()
	env := newTestEnv(t)
	if valkeyRDB != "" {
		t.Run("real_valkey8_rdb", func(t *testing.T) {
			checkLiveRDBFile(t, env, valkeyRDB, "valkey", 40)
		})
	}
	if redisRDB != "" {
		t.Run("real_redis74_rdb", func(t *testing.T) {
			checkLiveRDBFile(t, env, redisRDB, "redis", 40)
		})
	}
	t.Run("v11_fixture", func(t *testing.T) {
		path := writeLiveRDBv11Fixture(t)
		checkLiveRDBFile(t, env, path, "valkey", 3)
	})
}

func checkLiveRDBFile(t *testing.T, env *testEnv, path, wantEngine string, minKeys int64) {
	t.Helper()
	code, out, errOut := env.run("rdb", path, "--json")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("rdb %q --json failed: code=%d stderr=%q out=%q", path, code, errOut, out)
	}
	var rep model.PrefixReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("rdb %q invalid JSON: %v\n%s", path, err, out)
	}
	if rep.Source != "rdb" || !rep.Exact {
		t.Fatalf("rdb %q expected source=rdb exact=true, got source=%q exact=%v", path, rep.Source, rep.Exact)
	}
	if rep.TotalDBKeys < minKeys || rep.EstTotalBytes <= 0 || len(rep.Prefixes) == 0 {
		t.Fatalf("rdb %q unexpected counts: total_keys=%d est_bytes=%d prefixes=%d", path, rep.TotalDBKeys, rep.EstTotalBytes, len(rep.Prefixes))
	}
	if wantEngine != "" && rep.Engine != wantEngine {
		t.Fatalf("rdb %q engine = %q, want %q", path, rep.Engine, wantEngine)
	}

	codeC, outC, errC := env.run("rdb", path, "--compact")
	if codeC != exitcode.OK || errC != "" {
		t.Fatalf("rdb %q --compact failed: code=%d stderr=%q", path, codeC, errC)
	}
	assertCompactSingleLineJSON(t, "rdb", outC)

	codeS, outS, errS := env.run("rdb", path, "--short")
	if codeS != exitcode.OK || errS != "" || strings.TrimSpace(outS) == "" {
		t.Fatalf("rdb %q --short failed: code=%d stderr=%q out=%q", path, codeS, errS, outS)
	}

	codeT, outT, errT := env.run("rdb", path, "--text")
	if codeT != exitcode.OK || errT != "" || strings.TrimSpace(outT) == "" {
		t.Fatalf("rdb %q --text failed: code=%d stderr=%q out=%q", path, codeT, errT, outT)
	}
}

func writeLiveRDBv11Fixture(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	writeStr := func(s string) {
		n := len(s)
		if n > 63 {
			t.Fatalf("fixture string too long: %d", n)
		}
		buf.WriteByte(uint8(n)) //nolint:gosec // bounded to <= 63 above
		buf.WriteString(s)
	}
	buf.WriteString("REDIS0011")
	// AUX valkey-ver = 8.0.2
	buf.WriteByte(0xFA)
	writeStr("valkey-ver")
	writeStr("8.0.2")
	// DB 0
	buf.WriteByte(0xFE)
	buf.WriteByte(0x00)
	// RESIZEDB 3 1
	buf.WriteByte(0xFB)
	buf.WriteByte(3)
	buf.WriteByte(1)
	// Key 1: expiring session string
	buf.WriteByte(0xFC)
	var exp [8]byte
	expMs := max(int64(0), time.Now().Add(time.Hour).UnixMilli())
	binary.LittleEndian.PutUint64(exp[:], uint64(expMs)) //nolint:gosec // clamped non-negative above
	buf.Write(exp[:])
	buf.WriteByte(0x00)
	writeStr("sess:11111111-1111-1111-1111-000000000001")
	writeStr(`{"user":"alice"}`)
	// Key 2: no-TTL cache string
	buf.WriteByte(0x00)
	writeStr("leak:cache:1")
	writeStr("payload-without-ttl")
	// Key 3: hash (type 4)
	buf.WriteByte(0x04)
	writeStr("user:101:profile")
	buf.WriteByte(2)
	writeStr("name")
	writeStr("Alice")
	writeStr("plan")
	writeStr("pro")
	// EOF + 8-byte CRC placeholder
	buf.WriteByte(0xFF)
	buf.Write(make([]byte, 8))

	path := filepath.Join(t.TempDir(), "live-v11.rdb")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write live RDB fixture: %v", err)
	}
	return path
}
