package client

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

const (
	defaultHotKeySampleSize = 5000
	maxHotKeySampleSize     = 500_000
	defaultHotKeyTopN       = 20
	maxHotKeyTopN           = 200
	minShardHotKeyFloor     = 50
	hotKeyMaxConcurrency    = 4
	hotKeyBatchSize         = 64
	hotKeyScanCount         = "128"
	hotKeyMaxEmptyScans     = 64
	hotKeyEmptyPaceEvery    = 16
	hotKeyMinBaselineRTT    = 2 * time.Millisecond
	hotKeyMinBatchBudget    = 12 * time.Millisecond
	hotKeyMaxPaceSleep      = 15 * time.Millisecond
	hotKeyTopPrefixDepth    = 2
	hotKeyLFUThresholdMax   = 64
	hotKeyLFUThresholdMin   = 16
	hotKeyLFULowMedianLimit = 6
	hotKeyLFULowMedianFloor = 20
	hotKeyLFUColdMaxWarn    = 5
)

// HotKeysOptions configures non-blocking hot-key and hot-prefix sampling.
type HotKeysOptions struct {
	Pattern       string
	SampleSize    int
	TopN          int
	PreferReplica bool
}

// HotKeyEntry represents a sampled hot or recently active key.
type HotKeyEntry struct {
	Key         string `json:"key"`
	Pattern     string `json:"pattern"`
	Type        string `json:"type"`
	Node        string `json:"node,omitempty"`
	Freq        int64  `json:"freq,omitempty"`
	FreqKnown   bool   `json:"freq_known,omitempty"`
	IdleSeconds int64  `json:"idle_seconds"`
	IdleKnown   bool   `json:"idle_known,omitempty"`
	MemoryBytes int64  `json:"memory_bytes,omitempty"`
	PTTLMs      int64  `json:"pttl_ms"`
}

// HotPrefixEntry aggregates frequency or recency metrics for a collapsed key pattern.
type HotPrefixEntry struct {
	Pattern        string `json:"pattern"`
	TopPrefix      string `json:"top_prefix"`
	SampledKeys    int64  `json:"sampled_keys"`
	MaxFreq        int64  `json:"max_freq,omitempty"`
	HotCount       int64  `json:"hot_count,omitempty"`
	MinIdleSeconds int64  `json:"min_idle_seconds"`
	ActiveUnder60s int64  `json:"active_under_60s,omitempty"`
	SampledBytes   int64  `json:"sampled_bytes,omitempty"`
}

// HotKeysReport summarizes sampled LFU hot keys or active-recency keys when LFU is disabled.
type HotKeysReport struct {
	Target          string           `json:"target"`
	Engine          string           `json:"engine,omitempty"`
	Version         string           `json:"version,omitempty"`
	Mode            string           `json:"mode,omitempty"`
	MaxMemoryPolicy string           `json:"maxmemory_policy,omitempty"`
	RankingMode     string           `json:"ranking_mode"`
	UsedReplica     bool             `json:"used_replica,omitempty"`
	SampledKeys     int64            `json:"sampled_keys"`
	TotalDBKeys     int64            `json:"total_db_keys"`
	DurationMillis  int64            `json:"duration_ms"`
	Keys            []HotKeyEntry    `json:"keys"`
	Prefixes        []HotPrefixEntry `json:"prefixes"`
	Warnings        []string         `json:"warnings,omitempty"`
}

type sampledHotKey struct {
	rawKey      string
	pattern     string
	keyType     string
	node        string
	freq        int64
	freqKnown   bool
	idleSeconds int64
	idleKnown   bool
	memoryBytes int64
	pttlMs      int64
}

type shardHotKeyResult struct {
	lfuHeap        *model.TopKHeap[sampledHotKey]
	idleHeap       *model.TopKHeap[sampledHotKey]
	prefixMap      map[string]*hotPrefixAcc
	sampledCount   int64
	freqHist       [256]int64
	freqSamples    int64
	maxFreq        int64
	hasLFU         bool
	fellBackToIdle bool
	warnings       []string
	err            error
}

type hotPrefixAcc struct {
	pattern        string
	topPrefix      string
	sampledKeys    int64
	maxFreq        int64
	freqBuckets    [hotKeyLFUThresholdMax + 1]int64
	minIdleSeconds int64
	hasIdle        bool
	activeUnder60s int64
	sampledBytes   int64
}

// ProfileHotKeys samples keys across shards and ranks hot keys via OBJECT FREQ (LFU)
// or active recency via OBJECT IDLETIME when maxmemory-policy is not LFU.
func (c *Client) ProfileHotKeys(ctx context.Context, opts HotKeysOptions) (*HotKeysReport, error) {
	if c == nil {
		return nil, exitcode.New(exitcode.BadRequest, "nil client", nil)
	}

	start := time.Now()
	sampleSize, topN, pattern := normalizeHotKeysOptions(opts)

	topo, err := c.DiscoverTopology(ctx)
	if err != nil {
		return nil, err
	}
	targets, usedReplica, err := c.ScanTargetsWithTopology(ctx, topo, opts.PreferReplica)
	if err != nil {
		return nil, err
	}

	mode := strings.TrimSpace(topo.Mode)
	if mode == "" {
		mode = inferHotKeyMode(c, targets)
	}
	engine, version, totalDBKeys := summarizeScanTargets(targets)

	if len(targets) == 0 {
		return &HotKeysReport{
			Target:         c.DisplayTarget(),
			Engine:         engine,
			Version:        version,
			Mode:           mode,
			RankingMode:    "idletime",
			UsedReplica:    usedReplica,
			DurationMillis: time.Since(start).Milliseconds(),
			Keys:           []HotKeyEntry{},
			Prefixes:       []HotPrefixEntry{},
		}, nil
	}

	policy := policyFromTopology(topo)
	if policy == "" {
		var infoMode string
		policy, infoMode = c.resolveHotKeyPolicy(ctx, targets[0])
		if infoMode != "" && mode == "standalone" {
			mode = infoMode
		}
	}

	rankingMode, warnings := initialHotKeyRankingMode(policy)
	quotas := distributeHotKeyQuotas(targets, sampleSize)
	shardResults := c.scanHotKeysAcrossShards(ctx, targets, quotas, pattern, rankingMode, topN)

	rankingMode, totalSampled, keys, prefixes, mergeWarnings := mergeHotKeyShardResults(shardResults, rankingMode, topN)
	warnings = append(warnings, mergeWarnings...)
	if totalSampled > 0 && totalDBKeys > totalSampled*20 {
		warnings = append(warnings, fmt.Sprintf(
			"sampled %d of %d keys (%.1f%%); pass --sample for deeper hot-key coverage",
			totalSampled, totalDBKeys, float64(totalSampled)*100/float64(totalDBKeys),
		))
	}

	return &HotKeysReport{
		Target:          c.DisplayTarget(),
		Engine:          engine,
		Version:         version,
		Mode:            mode,
		MaxMemoryPolicy: policy,
		RankingMode:     rankingMode,
		UsedReplica:     usedReplica,
		SampledKeys:     totalSampled,
		TotalDBKeys:     totalDBKeys,
		DurationMillis:  time.Since(start).Milliseconds(),
		Keys:            keys,
		Prefixes:        prefixes,
		Warnings:        warnings,
	}, nil
}

func policyFromTopology(topo *Topology) string {
	if topo == nil {
		return ""
	}
	for _, n := range topo.Nodes {
		if n.Err == "" && n.Role == "primary" {
			if p := strings.TrimSpace(n.Info.MaxMemoryPolicy); p != "" {
				return p
			}
		}
	}
	for _, n := range topo.Nodes {
		if n.Err == "" {
			if p := strings.TrimSpace(n.Info.MaxMemoryPolicy); p != "" {
				return p
			}
		}
	}
	return ""
}

func normalizeHotKeysOptions(opts HotKeysOptions) (sampleSize, topN int, pattern string) {
	sampleSize = opts.SampleSize
	if sampleSize <= 0 {
		sampleSize = defaultHotKeySampleSize
	}
	if sampleSize > maxHotKeySampleSize {
		sampleSize = maxHotKeySampleSize
	}

	topN = opts.TopN
	if topN <= 0 {
		topN = defaultHotKeyTopN
	}
	if topN > maxHotKeyTopN {
		topN = maxHotKeyTopN
	}

	pattern = strings.TrimSpace(opts.Pattern)
	return sampleSize, topN, pattern
}

func inferHotKeyMode(c *Client, targets []ScanTarget) string {
	if c != nil && c.target != nil {
		if c.target.Cluster || len(targets) > 1 {
			return "cluster"
		}
		if c.target.SentinelMaster != "" {
			return "sentinel"
		}
	} else if len(targets) > 1 {
		return "cluster"
	}
	return "standalone"
}

func summarizeScanTargets(targets []ScanTarget) (engine, version string, totalDBKeys int64) {
	for _, t := range targets {
		if t.EstDBKeys > 0 {
			totalDBKeys += t.EstDBKeys
		}
		if engine == "" && t.Engine != "" {
			engine = t.Engine
			version = t.Version
		}
	}
	return engine, version, totalDBKeys
}

func (c *Client) resolveHotKeyPolicy(ctx context.Context, first ScanTarget) (policy, mode string) {
	cfgAddr := first.PrimaryAddr
	cfgReplica := false
	if cfgAddr == "" {
		cfgAddr = first.Addr
		cfgReplica = first.IsReplica
	}
	if val, err := c.DoOnAddr(ctx, cfgAddr, cfgReplica, "CONFIG", "GET", "maxmemory-policy"); err == nil {
		if m, ok := val.AsStringMap(); ok {
			for k, v := range m {
				if strings.EqualFold(strings.TrimSpace(k), "maxmemory-policy") {
					if p := strings.TrimSpace(v.AsString()); p != "" {
						return p, ""
					}
				}
			}
		}
	}

	if val, err := c.DoOnAddr(ctx, first.Addr, first.IsReplica, "INFO", "memory"); err == nil {
		info := ParseInfo(val.AsString())
		return strings.TrimSpace(info.MaxMemoryPolicy), strings.TrimSpace(info.Mode)
	}
	return "", ""
}

func initialHotKeyRankingMode(policy string) (string, []string) {
	if strings.Contains(strings.ToLower(policy), "lfu") {
		return "lfu", nil
	}
	policyOrUnknown := policy
	if policyOrUnknown == "" {
		policyOrUnknown = "unknown"
	}
	warn := fmt.Sprintf("maxmemory-policy is %q (not *-lfu); ranking active keys by lowest OBJECT IDLETIME instead of LFU OBJECT FREQ", policyOrUnknown)
	return "idletime", []string{warn}
}

func distributeHotKeyQuotas(targets []ScanTarget, sampleSize int) []int {
	if len(targets) == 0 {
		return nil
	}
	estKeys := make([]int64, len(targets))
	for i, t := range targets {
		estKeys[i] = t.EstDBKeys
	}
	allocated := model.AllocateShardQuotas(estKeys, sampleSize, false, maxHotKeySampleSize, minShardHotKeyFloor)
	quotas := make([]int, len(allocated))
	for i, q := range allocated {
		if q > 0 {
			quotas[i] = int(q)
		}
	}
	return quotas
}

func (c *Client) scanHotKeysAcrossShards(
	ctx context.Context,
	targets []ScanTarget,
	quotas []int,
	pattern, initialMode string,
	topN int,
) []shardHotKeyResult {
	results := make([]shardHotKeyResult, len(targets))
	sem := make(chan struct{}, hotKeyMaxConcurrency)
	var wg sync.WaitGroup

	for i, target := range targets {
		if quotas[i] <= 0 {
			continue
		}
		idx := i
		t := target
		quota := quotas[i]
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = shardHotKeyResult{err: mapNetError("context", ctx.Err())}
				return
			}
			results[idx] = c.scanHotKeysOnShard(ctx, t, quota, pattern, initialMode, topN)
		})
	}
	wg.Wait()
	return results
}

func (c *Client) scanHotKeysOnShard(
	ctx context.Context,
	target ScanTarget,
	quota int,
	pattern, initialMode string,
	topN int,
) shardHotKeyResult {
	res := shardHotKeyResult{
		lfuHeap:   model.NewTopKHeap(topN, worseLFUSample),
		idleHeap:  model.NewTopKHeap(topN, worseIdleSample),
		prefixMap: make(map[string]*hotPrefixAcc, min(quota, 256)),
	}
	var (
		cursor     = "0"
		seen       = make(map[string]struct{}, min(quota, 1024))
		pending    = make([]string, 0, hotKeyBatchSize)
		shardMode  = initialMode
		sampled    = 0
		emptyScans = 0
	)

	for sampled < quota && emptyScans < hotKeyMaxEmptyScans {
		if err := ctx.Err(); err != nil {
			res.err = mapNetError("context", err)
			return res
		}

		pageStart := time.Now()
		nextCursor, keys, err := c.scanHotKeyPage(ctx, target, cursor, pattern)
		pageDur := time.Since(pageStart)
		if err != nil {
			res.err = fmt.Errorf("SCAN failed on %s: %w", target.Addr, err)
			return res
		}

		pending, sampled, emptyScans = collectUniqueScanKeys(keys, seen, pending, sampled, quota, emptyScans)

		if len(pending) >= hotKeyBatchSize {
			if err := c.flushHotKeyBatches(ctx, target, &pending, &shardMode, initialMode, &res); err != nil {
				res.err = err
				return res
			}
		} else if len(keys) == 0 && emptyScans > 0 && emptyScans%hotKeyEmptyPaceEvery == 0 {
			if err := paceEmptyHotKeyScan(ctx, target.BaselineRTT, pageDur); err != nil {
				res.err = err
				return res
			}
		}

		cursor = nextCursor
		if cursor == "" || cursor == "0" {
			break
		}
	}

	if emptyScans >= hotKeyMaxEmptyScans && cursor != "" && cursor != "0" {
		res.warnings = append(res.warnings, "pattern scan stopped after 64 empty SCAN pages; pass a broader pattern or use keystat prefixes")
	}

	if err := c.flushHotKeyBatches(ctx, target, &pending, &shardMode, initialMode, &res); err != nil {
		res.err = err
	}
	return res
}

func collectUniqueScanKeys(
	keys []string,
	seen map[string]struct{},
	pending []string,
	sampled, quota, emptyScans int,
) ([]string, int, int) {
	added := 0
	for _, k := range keys {
		if sampled >= quota {
			break
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		pending = append(pending, k)
		sampled++
		added++
	}
	if added == 0 {
		return pending, sampled, emptyScans + 1
	}
	return pending, sampled, 0
}

func (c *Client) flushHotKeyBatches(
	ctx context.Context,
	target ScanTarget,
	pending *[]string,
	shardMode *string,
	initialMode string,
	res *shardHotKeyResult,
) error {
	for len(*pending) > 0 {
		n := min(len(*pending), hotKeyBatchSize)
		chunk := (*pending)[:n]
		*pending = (*pending)[n:]

		batchStart := time.Now()
		items, nextMode, fellBack, warn, err := c.probeHotKeyBatch(ctx, target, chunk, *shardMode)
		batchRTT := time.Since(batchStart)
		if err != nil {
			return err
		}
		*shardMode = nextMode
		if fellBack {
			res.fellBackToIdle = true
		}
		if warn != "" {
			res.warnings = append(res.warnings, warn)
		}
		recordShardHotKeySamples(items, initialMode, res)
		if err := paceHotKeyBatch(ctx, target.BaselineRTT, batchRTT); err != nil {
			return err
		}
	}
	return nil
}

func recordShardHotKeySamples(items []sampledHotKey, initialMode string, res *shardHotKeyResult) {
	for _, s := range items {
		collapsed, _ := redact.CollapseKeyPattern(s.rawKey)
		patternStr := redact.SanitizeInline(collapsed)
		if patternStr == "" {
			patternStr = redact.SanitizeInline(s.rawKey)
		}
		s.pattern = patternStr
		topPref := redact.TopPrefix(patternStr, hotKeyTopPrefixDepth)

		acc := res.prefixMap[patternStr]
		if acc == nil {
			acc = &hotPrefixAcc{
				pattern:        patternStr,
				topPrefix:      topPref,
				minIdleSeconds: -1,
			}
			res.prefixMap[patternStr] = acc
		}
		acc.sampledKeys++
		acc.sampledBytes += s.memoryBytes
		if s.freqKnown {
			res.hasLFU = true
			res.freqSamples++
			if s.freq > res.maxFreq {
				res.maxFreq = s.freq
			}
			res.freqHist[clampInt64(s.freq, 0, 255)]++
			if s.freq > acc.maxFreq {
				acc.maxFreq = s.freq
			}
			acc.freqBuckets[clampInt64(s.freq, 0, hotKeyLFUThresholdMax)]++
		}
		if s.idleKnown && s.idleSeconds >= 0 {
			if !acc.hasIdle || s.idleSeconds < acc.minIdleSeconds {
				acc.minIdleSeconds = s.idleSeconds
				acc.hasIdle = true
			}
			if s.idleSeconds < 60 {
				acc.activeUnder60s++
			}
		}

		res.sampledCount++
		if initialMode == "lfu" {
			res.lfuHeap.MaybeAdd(s)
			if s.idleKnown {
				res.idleHeap.MaybeAdd(s)
			}
		} else {
			res.idleHeap.MaybeAdd(s)
		}
	}
}

func (c *Client) scanHotKeyPage(ctx context.Context, target ScanTarget, cursor, pattern string) (string, []string, error) {
	args := make([]string, 0, 6)
	args = append(args, "SCAN", cursor)
	if pattern != "" && pattern != "*" {
		args = append(args, "MATCH", pattern)
	}
	args = append(args, "COUNT", hotKeyScanCount)

	val, err := c.DoOnAddr(ctx, target.Addr, target.IsReplica, args...)
	if err != nil {
		return "", nil, err
	}
	parts, ok := val.AsSlice()
	if !ok || len(parts) < 2 {
		return "0", nil, nil
	}
	nextCursor := parts[0].AsString()
	keys, _ := parts[1].AsStringSlice()
	return nextCursor, keys, nil
}

func (c *Client) probeHotKeyBatch(
	ctx context.Context,
	target ScanTarget,
	keys []string,
	mode string,
) (items []sampledHotKey, nextMode string, fellBack bool, warning string, err error) {
	nextMode = mode
	cmds := buildHotKeyPipelineCmds(keys, mode)
	vals, err := c.PipelineOnAddr(ctx, target.Addr, target.IsReplica, cmds)
	if err != nil {
		return nil, nextMode, false, "", fmt.Errorf("pipeline failed on %s: %w", target.Addr, err)
	}

	var lfuErrMsg string
	if mode == "lfu" {
		lfuErrMsg = detectLFUPipelineError(vals, len(keys))
	}

	var idleFallbackVals []resp.Value
	if lfuErrMsg != "" {
		nextMode = "idletime"
		fellBack = true
		warning = fmt.Sprintf("node %s rejected OBJECT FREQ (%s); falling back to OBJECT IDLETIME", target.Addr, redact.SanitizeInline(lfuErrMsg))
		idleCmds := make([][]string, len(keys))
		for i, k := range keys {
			idleCmds[i] = []string{"OBJECT", "IDLETIME", k}
		}
		idleFallbackVals, err = c.PipelineOnAddr(ctx, target.Addr, target.IsReplica, idleCmds)
		if err != nil {
			return nil, nextMode, fellBack, warning, fmt.Errorf("fallback OBJECT IDLETIME pipeline failed on %s: %w", target.Addr, err)
		}
	}

	items = parseHotKeyBatchReplies(target.Addr, keys, vals, nextMode, idleFallbackVals)
	return items, nextMode, fellBack, warning, nil
}

func buildHotKeyPipelineCmds(keys []string, mode string) [][]string {
	cmds := make([][]string, 0, len(keys)*4)
	objSub := "IDLETIME"
	if mode == "lfu" {
		objSub = "FREQ"
	}
	for _, k := range keys {
		cmds = append(cmds,
			[]string{"TYPE", k},
			[]string{"PTTL", k},
			[]string{"MEMORY", "USAGE", k, "SAMPLES", "5"},
			[]string{"OBJECT", objSub, k},
		)
	}
	return cmds
}

func detectLFUPipelineError(vals []resp.Value, keyCount int) string {
	for i := 0; i < keyCount; i++ {
		idx := i*4 + 3
		if idx >= len(vals) {
			break
		}
		if vals[idx].Kind != resp.KindError {
			continue
		}
		lower := strings.ToLower(vals[idx].Str)
		if strings.Contains(lower, "lfu") ||
			strings.Contains(lower, "noperm") ||
			strings.Contains(lower, "unknown subcommand") ||
			strings.Contains(lower, "unknown command") ||
			strings.Contains(lower, "not supported") ||
			strings.Contains(lower, "unsupported") ||
			strings.Contains(lower, "does not support") ||
			strings.Contains(lower, "not allowed") ||
			strings.Contains(lower, "disabled") ||
			strings.Contains(lower, "forbidden") {
			return vals[idx].Str
		}
	}
	return ""
}

func parseHotKeyBatchReplies(
	nodeAddr string,
	keys []string,
	vals []resp.Value,
	mode string,
	idleFallbackVals []resp.Value,
) []sampledHotKey {
	items := make([]sampledHotKey, 0, len(keys))
	for i, rawKey := range keys {
		base := i * 4
		if base+3 >= len(vals) {
			break
		}
		var fallback *resp.Value
		if i < len(idleFallbackVals) {
			fallback = &idleFallbackVals[i]
		}
		if sample, ok := parseSingleHotKeyReply(nodeAddr, rawKey, vals[base:base+4], mode, fallback); ok {
			items = append(items, sample)
		}
	}
	return items
}

func parseSingleHotKeyReply(
	nodeAddr, rawKey string,
	replies []resp.Value,
	mode string,
	idleFallback *resp.Value,
) (sampledHotKey, bool) {
	keyType := strings.TrimSpace(replies[0].AsString())
	if keyType == "" || keyType == "none" {
		return sampledHotKey{}, false
	}

	sample := sampledHotKey{
		rawKey:      rawKey,
		keyType:     keyType,
		node:        nodeAddr,
		idleSeconds: -1,
		pttlMs:      parseRespIntOrDefault(replies[1], -2),
		memoryBytes: max(parseRespIntOrDefault(replies[2], 0), 0),
	}

	if idleFallback != nil {
		if n, ok := parseNonNegativeRespInt(*idleFallback); ok {
			sample.idleSeconds = n
			sample.idleKnown = true
		}
		return sample, true
	}

	if n, ok := parseNonNegativeRespInt(replies[3]); ok {
		if mode == "lfu" {
			sample.freq = n
			sample.freqKnown = true
		} else {
			sample.idleSeconds = n
			sample.idleKnown = true
		}
	}
	return sample, true
}

func parseRespIntOrDefault(v resp.Value, fallback int64) int64 {
	if v.Kind == resp.KindError || v.IsNull() {
		return fallback
	}
	if n, ok := v.AsInt64(); ok {
		return n
	}
	return fallback
}

func parseNonNegativeRespInt(v resp.Value) (int64, bool) {
	if v.Kind == resp.KindError || v.IsNull() {
		return 0, false
	}
	n, ok := v.AsInt64()
	if !ok || n < 0 {
		return 0, false
	}
	return n, true
}

func paceEmptyHotKeyScan(ctx context.Context, baselineRTT, pageDur time.Duration) error {
	base := max(baselineRTT, hotKeyMinBaselineRTT)
	if pageDur <= 2*base {
		return nil
	}
	if err := sleepWithContext(ctx, time.Millisecond); err != nil {
		return mapNetError("context", err)
	}
	return nil
}

func paceHotKeyBatch(ctx context.Context, baselineRTT, batchRTT time.Duration) error {
	base := max(baselineRTT, hotKeyMinBaselineRTT)
	budget := max(hotKeyMinBatchBudget, 4*base)
	if batchRTT <= budget {
		return nil
	}
	sleepDur := min(batchRTT-budget, hotKeyMaxPaceSleep)
	if err := sleepWithContext(ctx, sleepDur); err != nil {
		return mapNetError("context", err)
	}
	return nil
}

func worseLFUSample(a, b sampledHotKey) bool {
	if a.freqKnown != b.freqKnown {
		return !a.freqKnown
	}
	if a.freqKnown {
		if a.freq != b.freq {
			return a.freq < b.freq
		}
	} else {
		if a.idleKnown != b.idleKnown {
			return !a.idleKnown
		}
		if a.idleKnown && a.idleSeconds != b.idleSeconds {
			return a.idleSeconds > b.idleSeconds
		}
	}
	if a.memoryBytes != b.memoryBytes {
		return a.memoryBytes < b.memoryBytes
	}
	return a.rawKey > b.rawKey
}

func worseIdleSample(a, b sampledHotKey) bool {
	if a.idleKnown != b.idleKnown {
		return !a.idleKnown
	}
	if a.idleSeconds != b.idleSeconds {
		return a.idleSeconds > b.idleSeconds
	}
	if a.memoryBytes != b.memoryBytes {
		return a.memoryBytes < b.memoryBytes
	}
	return a.rawKey > b.rawKey
}

func mergeHotKeyShardResults(
	shardResults []shardHotKeyResult,
	initialMode string,
	topN int,
) (rankingMode string, totalSampled int64, keys []HotKeyEntry, prefixes []HotPrefixEntry, warnings []string) {
	rankingMode = initialMode
	lfuShards := 0
	fellBackShards := 0

	var (
		globalHist       [256]int64
		totalFreqSamples int64
		globalMaxFreq    int64
	)

	for _, sr := range shardResults {
		if sr.err != nil {
			warnings = append(warnings, sr.err.Error())
		}
		if len(sr.warnings) > 0 {
			warnings = append(warnings, sr.warnings...)
		}
		totalSampled += sr.sampledCount
		if sr.hasLFU {
			lfuShards++
			totalFreqSamples += sr.freqSamples
			if sr.maxFreq > globalMaxFreq {
				globalMaxFreq = sr.maxFreq
			}
			for b := range globalHist {
				globalHist[b] += sr.freqHist[b]
			}
		}
		if sr.fellBackToIdle {
			fellBackShards++
		}
	}

	if rankingMode == "lfu" && fellBackShards > 0 {
		if lfuShards == 0 {
			rankingMode = "idletime"
		} else {
			warnings = append(warnings, "mixed eviction policies detected across shards: some shards rejected OBJECT FREQ and fell back to OBJECT IDLETIME; ranking LFU-tracked keys ahead of idletime-only keys")
		}
	}

	if totalSampled == 0 {
		return rankingMode, 0, []HotKeyEntry{}, []HotPrefixEntry{}, warnings
	}

	effectiveThreshold := adaptiveLFUThreshold(histogramMedian(globalHist, totalFreqSamples))
	if rankingMode == "lfu" && totalFreqSamples > 0 && globalMaxFreq <= hotKeyLFUColdMaxWarn {
		warnings = append(warnings, "all sampled keys have LFU frequency <= 5 (Valkey/Redis uses a logarithmic 0-255 LFU counter initialized to 5; keys may be cold or recently warmed up)")
	}

	worseFn := worseIdleSample
	if rankingMode == "lfu" {
		worseFn = worseLFUSample
	}
	globalHeap := model.NewTopKHeap(topN, worseFn)
	globalPrefixes := make(map[string]*hotPrefixAcc)

	for _, sr := range shardResults {
		srcHeap := sr.idleHeap
		if rankingMode == "lfu" {
			srcHeap = sr.lfuHeap
		}
		for _, item := range srcHeap.Items() {
			globalHeap.MaybeAdd(item)
		}
		mergeHotPrefixMaps(globalPrefixes, sr.prefixMap)
	}

	keys = finalizeHotKeys(globalHeap.Items(), rankingMode)
	prefixes = finalizeHotPrefixes(globalPrefixes, rankingMode, topN, effectiveThreshold)
	return rankingMode, totalSampled, keys, prefixes, warnings
}

func clampInt64(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func histogramMedian(hist [256]int64, total int64) int64 {
	if total <= 0 {
		return 0
	}
	target := (total + 1) / 2
	var seen int64
	for freq, count := range hist {
		seen += count
		if seen >= target {
			return int64(freq)
		}
	}
	return 255
}

func adaptiveLFUThreshold(medianFreq int64) int64 {
	if medianFreq <= hotKeyLFULowMedianLimit {
		return hotKeyLFULowMedianFloor
	}
	return max(int64(hotKeyLFUThresholdMin), min(int64(hotKeyLFUThresholdMax), medianFreq*3))
}

func finalizeHotKeys(winners []sampledHotKey, rankingMode string) []HotKeyEntry {
	keys := make([]HotKeyEntry, 0, len(winners))
	for _, s := range winners {
		keys = append(keys, HotKeyEntry{
			Key:         redact.RedactString(redact.SanitizeInline(s.rawKey)),
			Pattern:     s.pattern,
			Type:        redact.SanitizeInline(s.keyType),
			Node:        s.node,
			Freq:        s.freq,
			FreqKnown:   s.freqKnown,
			IdleSeconds: s.idleSeconds,
			IdleKnown:   s.idleKnown,
			MemoryBytes: s.memoryBytes,
			PTTLMs:      s.pttlMs,
		})
	}
	sortHotKeyEntries(keys, rankingMode)
	return keys
}

func finalizeHotPrefixes(globalPrefixes map[string]*hotPrefixAcc, rankingMode string, topN int, lfuThreshold int64) []HotPrefixEntry {
	prefixes := make([]HotPrefixEntry, 0, len(globalPrefixes))
	thresh := clampInt64(lfuThreshold, 0, hotKeyLFUThresholdMax)
	for _, acc := range globalPrefixes {
		minIdle := int64(-1)
		if acc.hasIdle {
			minIdle = acc.minIdleSeconds
		}
		var hotCount int64
		for f := thresh; f <= hotKeyLFUThresholdMax; f++ {
			hotCount += acc.freqBuckets[f]
		}
		prefixes = append(prefixes, HotPrefixEntry{
			Pattern:        acc.pattern,
			TopPrefix:      acc.topPrefix,
			SampledKeys:    acc.sampledKeys,
			MaxFreq:        acc.maxFreq,
			HotCount:       hotCount,
			MinIdleSeconds: minIdle,
			ActiveUnder60s: acc.activeUnder60s,
			SampledBytes:   acc.sampledBytes,
		})
	}
	sortHotPrefixEntries(prefixes, rankingMode)
	if len(prefixes) > topN {
		prefixes = prefixes[:topN]
	}
	return prefixes
}

func mergeHotPrefixMaps(dst, src map[string]*hotPrefixAcc) {
	for pat, s := range src {
		d := dst[pat]
		if d == nil {
			cp := *s
			dst[pat] = &cp
			continue
		}
		d.sampledKeys += s.sampledKeys
		d.sampledBytes += s.sampledBytes
		for i := range d.freqBuckets {
			d.freqBuckets[i] += s.freqBuckets[i]
		}
		d.activeUnder60s += s.activeUnder60s
		if s.maxFreq > d.maxFreq {
			d.maxFreq = s.maxFreq
		}
		if s.hasIdle {
			if !d.hasIdle || s.minIdleSeconds < d.minIdleSeconds {
				d.minIdleSeconds = s.minIdleSeconds
				d.hasIdle = true
			}
		}
	}
}

func sortHotKeyEntries(keys []HotKeyEntry, rankingMode string) {
	if rankingMode == "lfu" {
		slices.SortFunc(keys, compareHotKeyLFU)
		return
	}
	slices.SortFunc(keys, compareHotKeyIdle)
}

func compareHotKeyLFU(a, b HotKeyEntry) int {
	if a.FreqKnown != b.FreqKnown {
		if a.FreqKnown {
			return -1
		}
		return 1
	}
	if a.FreqKnown {
		if c := cmp.Compare(b.Freq, a.Freq); c != 0 {
			return c
		}
	} else if c := compareHotKeyIdleOrder(a, b); c != 0 {
		return c
	}
	return cmp.Or(cmp.Compare(b.MemoryBytes, a.MemoryBytes), cmp.Compare(a.Key, b.Key))
}

func compareHotKeyIdle(a, b HotKeyEntry) int {
	if c := compareHotKeyIdleOrder(a, b); c != 0 {
		return c
	}
	return cmp.Or(cmp.Compare(b.MemoryBytes, a.MemoryBytes), cmp.Compare(a.Key, b.Key))
}

func compareHotKeyIdleOrder(a, b HotKeyEntry) int {
	if a.IdleKnown != b.IdleKnown {
		if a.IdleKnown {
			return -1
		}
		return 1
	}
	if a.IdleKnown {
		return cmp.Compare(a.IdleSeconds, b.IdleSeconds)
	}
	return 0
}

func sortHotPrefixEntries(prefixes []HotPrefixEntry, rankingMode string) {
	if rankingMode == "lfu" {
		slices.SortFunc(prefixes, func(a, b HotPrefixEntry) int {
			if c := cmp.Compare(b.MaxFreq, a.MaxFreq); c != 0 {
				return c
			}
			if c := cmp.Compare(b.HotCount, a.HotCount); c != 0 {
				return c
			}
			if c := cmp.Compare(b.SampledBytes, a.SampledBytes); c != 0 {
				return c
			}
			return cmp.Compare(a.Pattern, b.Pattern)
		})
		return
	}

	slices.SortFunc(prefixes, func(a, b HotPrefixEntry) int {
		if c := cmp.Compare(b.ActiveUnder60s, a.ActiveUnder60s); c != 0 {
			return c
		}
		aKnown := a.MinIdleSeconds >= 0
		bKnown := b.MinIdleSeconds >= 0
		if aKnown != bKnown {
			if aKnown {
				return -1
			}
			return 1
		}
		if aKnown {
			if c := cmp.Compare(a.MinIdleSeconds, b.MinIdleSeconds); c != 0 {
				return c
			}
		}
		if c := cmp.Compare(b.SampledBytes, a.SampledBytes); c != 0 {
			return c
		}
		return cmp.Compare(a.Pattern, b.Pattern)
	})
}
