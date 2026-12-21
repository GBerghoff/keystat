// Package scan implements live, non-blocking, replica-preferring, RTT-paced
// keyspace prefix memory and TTL profiling across standalone and cluster nodes.
package scan

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

const (
	// MaxFullScanKeys caps the maximum number of keys profiled during a full scan.
	MaxFullScanKeys int64 = 5_000_000

	defaultSampleSize       = 5000
	defaultBatchSize        = 64
	minBatchSize            = 16
	maxBatchSize            = 256
	defaultTopN             = 50
	defaultTopKeys          = 15
	maxTopKeys              = 100
	maxShardWorkers         = 4
	minFloorPerShard        = 50
	expiringSoonWindowMs    = 300 * 1000
	minBaselineRTT          = 2 * time.Millisecond
	maxPacingSleep          = 25 * time.Millisecond
	baseKeyOverheadBytes    = 64
	maxEmptyScanIterations  = 1000
	outlierMinBytes         = 64 * 1024
	singleSampleMegaKeyMin  = 256 * 1024
	sampledScaleMin         = 1.05
	outlierBaselineMultiple = 8.0
)

// Options configures live keyspace prefix profiling.
type Options struct {
	Pattern       string
	SampleSize    int
	Full          bool
	PreferReplica bool
	BatchSize     int
	TopN          int
	TopKeysN      int
	SortBy        string
	Topology      *client.Topology
	OnProgress    func(sampled, target int64)
}

func normalizeOptions(opts Options) Options {
	opts.Pattern = strings.TrimSpace(opts.Pattern)
	if opts.Pattern == "*" {
		opts.Pattern = ""
	}
	opts.SortBy = strings.ToLower(strings.TrimSpace(opts.SortBy))
	if !opts.Full && opts.SampleSize <= 0 {
		opts.SampleSize = defaultSampleSize
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultBatchSize
	}
	if opts.BatchSize < minBatchSize {
		opts.BatchSize = minBatchSize
	}
	if opts.BatchSize > maxBatchSize {
		opts.BatchSize = maxBatchSize
	}
	if opts.TopN <= 0 {
		opts.TopN = defaultTopN
	}
	return opts
}

// Run profiles keyspace prefixes, memory usage, types, TTL coverage, and idle
// times across all discovered shards using adaptive RTT-paced SCAN pipelines.
func Run(ctx context.Context, c *client.Client, opts Options) (*model.PrefixReport, error) {
	if c == nil {
		return nil, exitcode.New(exitcode.BadRequest, "nil client", nil)
	}
	started := time.Now()
	opts = normalizeOptions(opts)

	topo := opts.Topology
	if topo == nil {
		var err error
		topo, err = c.DiscoverTopology(ctx)
		if err != nil {
			return nil, err
		}
	}

	targets, usedReplica, err := c.ScanTargetsWithTopology(ctx, topo, opts.PreferReplica)
	if err != nil {
		return nil, err
	}
	usedMemByAddr := shardUsedMemoryByAddr(topo)

	quotas := allocateShardQuotas(targets, opts.SampleSize, opts.Full)
	progressTarget := computeProgressTarget(targets, opts)

	results, err := scanAllShards(ctx, c, targets, quotas, usedMemByAddr, opts, progressTarget)
	if err != nil {
		return nil, err
	}

	return mergeShardResults(results, c, opts, usedReplica, time.Since(started)), nil
}

func shardUsedMemoryByAddr(topo *client.Topology) map[string]int64 {
	if topo == nil || len(topo.Nodes) == 0 {
		return nil
	}
	out := make(map[string]int64, len(topo.Nodes))
	for _, n := range topo.Nodes {
		if n.Addr != "" && n.Info.UsedMemory > 0 {
			out[n.Addr] = n.Info.UsedMemory
		}
	}
	return out
}

func computeProgressTarget(targets []client.ScanTarget, opts Options) int64 {
	var totalDB int64
	for _, t := range targets {
		totalDB += t.EstDBKeys
	}
	if opts.Full {
		if totalDB > 0 {
			return min(totalDB, MaxFullScanKeys)
		}
		return MaxFullScanKeys
	}
	target := int64(opts.SampleSize)
	if totalDB > 0 && opts.Pattern == "" && totalDB < target {
		return totalDB
	}
	return target
}

func allocateShardQuotas(targets []client.ScanTarget, sampleSize int, full bool) []int64 {
	estKeys := make([]int64, len(targets))
	for i, t := range targets {
		estKeys[i] = t.EstDBKeys
	}
	return model.AllocateShardQuotas(estKeys, sampleSize, full, MaxFullScanKeys, minFloorPerShard)
}

type shardPrefixAccum struct {
	pattern          string
	topPrefix        string
	types            map[string]int
	keys             int64
	bytes            int64
	minKeyBytes      int64
	maxKeyBytes      int64
	topKeyBytes      [4]int64
	noTTLKeys        int64
	expiringSoonKeys int64
	ttlCount         int64
	ttlSumSec        float64
	idle             *model.IdleReservoir
}

type shardInspectState struct {
	skipIdle       bool
	useMemFallback bool
	targetBatch    int
	fastStreak     int
}

type shardResult struct {
	target          client.ScanTarget
	usedMemory      int64
	sampledKeys     int64
	sampledBytes    int64
	largeKeyCount   int64
	largeKeyBytes   int64
	completedCursor bool
	cappedFullScan  bool
	usedMemFallback bool
	abortWarning    string
	typeCounts      map[string]int
	ttlBuckets      model.TTLBuckets
	topKeys         *model.BigKeyHeap
	prefixes        map[string]*shardPrefixAccum
}

type keySample struct {
	rawKey   string
	keyType  string
	pttlMs   int64
	memBytes int64
	elements int64
	hasIdle  bool
	idleSec  int64
}

func scanAllShards(
	ctx context.Context,
	c *client.Client,
	targets []client.ScanTarget,
	quotas []int64,
	usedMemByAddr map[string]int64,
	opts Options,
	progressTarget int64,
) ([]*shardResult, error) {
	if len(targets) == 0 {
		return nil, nil
	}

	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make([]*shardResult, len(targets))
	sem := make(chan struct{}, maxShardWorkers)

	var (
		wg            sync.WaitGroup
		globalSampled atomic.Int64
		progressMu    sync.Mutex
		errMu         sync.Mutex
		firstErr      error
	)

	reportProgress := func(n int64) {
		if opts.OnProgress == nil {
			return
		}
		progressMu.Lock()
		opts.OnProgress(n, progressTarget)
		progressMu.Unlock()
	}

	for i, target := range targets {
		wg.Add(1)
		go func(idx int, tgt client.ScanTarget, quota int64) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-scanCtx.Done():
				return
			}
			defer func() { <-sem }()

			usedMem := usedMemByAddr[tgt.Addr]
			if usedMem == 0 && tgt.PrimaryAddr != "" {
				usedMem = usedMemByAddr[tgt.PrimaryAddr]
			}
			res, err := scanShard(scanCtx, c, tgt, quota, usedMem, opts, &globalSampled, reportProgress)
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				errMu.Unlock()
				return
			}
			results[idx] = res
		}(i, target, quotas[i])
	}

	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

func scanShard(
	ctx context.Context,
	c *client.Client,
	target client.ScanTarget,
	quota int64,
	usedMemory int64,
	opts Options,
	globalSampled *atomic.Int64,
	reportProgress func(int64),
) (*shardResult, error) {
	res := &shardResult{
		target:     target,
		usedMemory: usedMemory,
		typeCounts: make(map[string]int),
		topKeys:    model.NewBigKeyHeap(opts.TopKeysN, defaultTopKeys, maxTopKeys),
		prefixes:   make(map[string]*shardPrefixAccum),
	}

	if !opts.Full && quota <= 0 {
		res.completedCursor = true
		return res, nil
	}

	seen := make(map[string]struct{})
	maxSeen := maxSeenBound(quota, opts.Full)
	cursor := "0"
	currentBatch := opts.BatchSize
	zeroProgress := 0
	emptyPages := 0
	inspectState := shardInspectState{targetBatch: opts.BatchSize}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !opts.Full && res.sampledKeys >= quota {
			break
		}
		if opts.Full && globalSampled.Load() >= MaxFullScanKeys {
			res.cappedFullScan = true
			break
		}

		scanStart := time.Now()
		nextCursor, keys, err := scanNextPage(ctx, c, target, cursor, opts.Pattern, currentBatch)
		scanPageDur := time.Since(scanStart)
		if err != nil {
			return nil, err
		}

		batchKeys, seenCapped := dedupeKeys(keys, seen, maxSeen)
		batchKeys, truncated, hitCap := trimBatchToQuota(batchKeys, res.sampledKeys, quota, opts.Full, globalSampled)
		if hitCap {
			res.cappedFullScan = true
		}

		prevSampled := res.sampledKeys
		if len(batchKeys) > 0 {
			emptyPages = 0
			nextBatch, err := processScanBatch(ctx, c, target, res, &inspectState, batchKeys, currentBatch, globalSampled, reportProgress)
			if err != nil {
				return nil, err
			}
			currentBatch = nextBatch
		}

		cursor = nextCursor
		stop, nextZero := evaluateShardProgress(res, target.Addr, cursor, truncated, seenCapped, hitCap, opts.Full, quota, maxSeen, prevSampled, zeroProgress)
		zeroProgress = nextZero
		if stop {
			break
		}
		if len(batchKeys) == 0 {
			emptyPages++
			if shouldPaceEmptyScan(target.BaselineRTT, scanPageDur, emptyPages) {
				if err := sleepContext(ctx, min(2*time.Millisecond, maxPacingSleep)); err != nil {
					return nil, err
				}
			}
		}
	}

	return res, nil
}

func processScanBatch(
	ctx context.Context,
	c *client.Client,
	target client.ScanTarget,
	res *shardResult,
	state *shardInspectState,
	batchKeys []string,
	currentBatch int,
	globalSampled *atomic.Int64,
	reportProgress func(int64),
) (int, error) {
	samples, usedFallback, nextBatch, sleepDur, err := inspectBatch(ctx, c, target, state, batchKeys, currentBatch)
	if err != nil {
		return currentBatch, err
	}
	if usedFallback {
		res.usedMemFallback = true
	}
	for _, ks := range samples {
		res.recordSample(ks)
	}
	if len(samples) > 0 {
		cur := globalSampled.Add(int64(len(samples)))
		reportProgress(cur)
	}
	if sleepDur > 0 {
		if err := sleepContext(ctx, sleepDur); err != nil {
			return nextBatch, err
		}
	}
	return nextBatch, nil
}

func evaluateShardProgress(
	res *shardResult,
	addr, cursor string,
	truncated, seenCapped, hitCap, full bool,
	quota int64,
	maxSeen int,
	prevSampled int64,
	zeroProgress int,
) (stop bool, nextZero int) {
	if cursor == "" {
		res.abortWarning = fmt.Sprintf("shard %s returned empty SCAN cursor; stopping scan", redact.SanitizeInline(addr))
		return true, zeroProgress
	}
	if cursor == "0" {
		if !truncated && !seenCapped {
			res.completedCursor = true
		}
		return true, zeroProgress
	}
	if (truncated && !full && res.sampledKeys >= quota) || hitCap {
		return true, zeroProgress
	}
	if seenCapped {
		res.abortWarning = fmt.Sprintf("shard %s scan aborted after reaching seen-key safety limit (%d keys)", redact.SanitizeInline(addr), maxSeen)
		return true, zeroProgress
	}
	if res.sampledKeys == prevSampled {
		zeroProgress++
		if zeroProgress >= maxEmptyScanIterations {
			res.abortWarning = fmt.Sprintf("shard %s scan aborted after %d consecutive zero-progress SCAN iterations", redact.SanitizeInline(addr), zeroProgress)
			return true, zeroProgress
		}
		return false, zeroProgress
	}
	return false, 0
}

func maxSeenBound(quota int64, full bool) int {
	if full {
		return int(MaxFullScanKeys)
	}
	if quota <= 0 {
		return 10000
	}
	bound := quota*4 + 10000
	if bound > MaxFullScanKeys {
		return int(MaxFullScanKeys)
	}
	return int(bound)
}

func scanNextPage(
	ctx context.Context,
	c *client.Client,
	target client.ScanTarget,
	cursor, pattern string,
	count int,
) (string, []string, error) {
	args := make([]string, 0, 6)
	args = append(args, "SCAN", cursor)
	if pattern != "" {
		args = append(args, "MATCH", pattern)
	}
	args = append(args, "COUNT", strconv.Itoa(count))

	val, err := c.DoOnAddr(ctx, target.Addr, target.IsReplica, args...)
	if err != nil {
		return "", nil, err
	}
	elems, ok := val.AsSlice()
	if !ok || len(elems) < 2 {
		return "", nil, exitcode.New(exitcode.Connection, "unexpected SCAN response shape", nil)
	}
	nextCursor := elems[0].AsString()
	keys, _ := elems[1].AsStringSlice()
	return nextCursor, keys, nil
}

func dedupeKeys(keys []string, seen map[string]struct{}, maxSeen int) (unique []string, capped bool) {
	if len(keys) == 0 {
		return nil, false
	}
	out := make([]string, 0, min(len(keys), maxBatchSize))
	for _, k := range keys {
		if _, dup := seen[k]; dup {
			continue
		}
		if maxSeen > 0 && len(seen) >= maxSeen {
			return out, true
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out, false
}

func trimBatchToQuota(
	batchKeys []string,
	shardSampled, quota int64,
	full bool,
	globalSampled *atomic.Int64,
) (keys []string, truncated, hitCap bool) {
	if len(batchKeys) == 0 {
		return nil, false, false
	}
	if full {
		rem := MaxFullScanKeys - globalSampled.Load()
		if rem <= 0 {
			return nil, true, true
		}
		if int64(len(batchKeys)) > rem {
			return batchKeys[:rem], true, true
		}
		return batchKeys, false, false
	}
	rem := quota - shardSampled
	if rem <= 0 {
		return nil, true, false
	}
	if int64(len(batchKeys)) > rem {
		return batchKeys[:rem], true, false
	}
	return batchKeys, false, false
}

func inspectBatch(
	ctx context.Context,
	c *client.Client,
	target client.ScanTarget,
	state *shardInspectState,
	keys []string,
	currentBatch int,
) (samples []keySample, usedFallback bool, nextBatch int, sleepDur time.Duration, err error) {
	nextBatch = currentBatch
	samples = make([]keySample, 0, len(keys))
	for start := 0; start < len(keys); start += maxBatchSize {
		end := min(start+maxBatchSize, len(keys))
		chunkSamples, chunkFallback, chunkNext, chunkSleep, err := inspectChunk(ctx, c, target, state, keys[start:end], nextBatch)
		if err != nil {
			return nil, false, nextBatch, sleepDur, err
		}
		samples = append(samples, chunkSamples...)
		if chunkFallback {
			usedFallback = true
		}
		nextBatch = chunkNext
		if chunkSleep > sleepDur {
			sleepDur = chunkSleep
		}
	}
	return samples, usedFallback, nextBatch, sleepDur, nil
}

func buildInspectCommands(keys []string, includeMem, includeIdle bool) ([][]string, int) {
	stride := 2
	if includeMem {
		stride++
	}
	if includeIdle {
		stride++
	}
	cmds := make([][]string, 0, len(keys)*stride)
	for _, k := range keys {
		cmds = append(cmds, []string{"TYPE", k}, []string{"PTTL", k})
		if includeMem {
			cmds = append(cmds, []string{"MEMORY", "USAGE", k, "SAMPLES", "5"})
		}
		if includeIdle {
			cmds = append(cmds, []string{"OBJECT", "IDLETIME", k})
		}
	}
	return cmds, stride
}

func isMemoryCommandUnavailable(errMsg string) bool {
	upper := strings.ToUpper(errMsg)
	return strings.Contains(upper, "NOPERM") ||
		strings.Contains(upper, "UNKNOWN COMMAND") ||
		strings.Contains(upper, "UNKNOWN SUBCOMMAND") ||
		strings.Contains(upper, "NOT SUPPORTED") ||
		strings.Contains(upper, "DISABLED")
}

func parseInspectReply(
	key string,
	slot []resp.Value,
	includeMem, includeIdle bool,
	state *shardInspectState,
) (sample keySample, live bool, needFallback bool) {
	typeVal := slot[0]
	pttlVal := slot[1]

	keyType := strings.ToLower(strings.TrimSpace(typeVal.AsString()))
	if typeVal.Kind == resp.KindError || keyType == "" || keyType == "none" {
		return keySample{}, false, false
	}

	pttlMs, okPTTL := pttlVal.AsInt64()
	if okPTTL && pttlMs == -2 {
		return keySample{}, false, false
	}
	if !okPTTL {
		pttlMs = -1
	}

	offset := 2
	var memBytes int64
	if !includeMem {
		needFallback = true
	} else {
		memVal := slot[offset]
		offset++
		switch {
		case memVal.Kind == resp.KindError:
			needFallback = true
			if isMemoryCommandUnavailable(memVal.AsString()) {
				state.useMemFallback = true
			}
		case memVal.IsNull():
			return keySample{}, false, false
		default:
			if n, ok := memVal.AsInt64(); ok && n >= 0 {
				memBytes = n
			} else {
				needFallback = true
			}
		}
	}

	var hasIdle bool
	var idleSec int64
	if includeIdle {
		idleVal := slot[offset]
		if idleVal.Kind == resp.KindError {
			state.skipIdle = true
		} else if !idleVal.IsNull() {
			if sec, ok := idleVal.AsInt64(); ok && sec >= 0 {
				hasIdle = true
				idleSec = sec
			}
		}
	}

	return keySample{
		rawKey:   key,
		keyType:  keyType,
		pttlMs:   pttlMs,
		memBytes: memBytes,
		hasIdle:  hasIdle,
		idleSec:  idleSec,
	}, true, needFallback
}

func inspectChunk(
	ctx context.Context,
	c *client.Client,
	target client.ScanTarget,
	state *shardInspectState,
	keys []string,
	currentBatch int,
) (samples []keySample, usedFallback bool, nextBatch int, sleepDur time.Duration, err error) {
	includeMem := !state.useMemFallback
	includeIdle := !state.skipIdle
	cmds, stride := buildInspectCommands(keys, includeMem, includeIdle)

	start := time.Now()
	replies, err := c.PipelineOnAddr(ctx, target.Addr, target.IsReplica, cmds)
	batchDur := time.Since(start)
	if err != nil {
		return nil, false, currentBatch, 0, err
	}

	targetBatch := max(state.targetBatch, currentBatch)
	nextBatch, sleepDur, state.fastStreak = paceBatch(target.BaselineRTT, batchDur, len(keys), currentBatch, targetBatch, state.fastStreak)
	if len(replies) < len(keys)*stride {
		return nil, false, nextBatch, sleepDur, exitcode.New(exitcode.Connection, "truncated pipeline response", nil)
	}

	samples = make([]keySample, 0, len(keys))
	var fallbackIdx []int
	for i, k := range keys {
		ks, live, needFallback := parseInspectReply(k, replies[i*stride:(i+1)*stride], includeMem, includeIdle, state)
		if !live {
			continue
		}
		samples = append(samples, ks)
		if needFallback {
			fallbackIdx = append(fallbackIdx, len(samples)-1)
		}
	}

	if len(fallbackIdx) > 0 {
		usedFallback = true
		applyFallbackMemory(ctx, c, target, samples, fallbackIdx)
	}

	return samples, usedFallback, nextBatch, sleepDur, nil
}

func paceBatch(
	baselineRTT, batchDur time.Duration,
	batchKeysLen, currentBatch, targetBatch, fastStreak int,
) (nextBatch int, sleepDur time.Duration, nextFastStreak int) {
	baseline := max(baselineRTT, minBaselineRTT)
	budget := max(15*time.Millisecond, time.Duration(max(1, batchKeysLen/8))*baseline)
	if batchDur > 2*budget {
		return max(minBatchSize, currentBatch/2), min(batchDur/2, maxPacingSleep), 0
	}
	if batchDur <= budget/2 && currentBatch < targetBatch {
		fastStreak++
		if fastStreak >= 3 {
			return min(targetBatch, currentBatch+16), 0, 0
		}
		return currentBatch, 0, fastStreak
	}
	return currentBatch, 0, 0
}

func shouldPaceEmptyScan(baselineRTT, scanPageDur time.Duration, emptyPages int) bool {
	baseline := max(baselineRTT, minBaselineRTT)
	return scanPageDur > 2*baseline || (emptyPages > 0 && emptyPages%16 == 0)
}

func applyFallbackMemory(
	ctx context.Context,
	c *client.Client,
	target client.ScanTarget,
	samples []keySample,
	indices []int,
) {
	var (
		cmds      [][]string
		cmdSample []int
	)
	for _, idx := range indices {
		ks := &samples[idx]
		if cmd := fallbackLenCommand(ks.keyType, ks.rawKey); cmd != nil {
			cmds = append(cmds, cmd)
			cmdSample = append(cmdSample, idx)
		} else {
			ks.memBytes = estimateFallbackBytes(ks.rawKey, ks.keyType, 0)
		}
	}

	if len(cmds) == 0 {
		return
	}

	replies, err := c.PipelineOnAddr(ctx, target.Addr, target.IsReplica, cmds)
	if err != nil {
		for _, idx := range cmdSample {
			ks := &samples[idx]
			ks.memBytes = estimateFallbackBytes(ks.rawKey, ks.keyType, 0)
		}
		return
	}

	for i, idx := range cmdSample {
		ks := &samples[idx]
		var length int64
		if i < len(replies) && replies[i].Kind != resp.KindError && !replies[i].IsNull() {
			if n, ok := replies[i].AsInt64(); ok && n > 0 {
				length = n
			}
		}
		if length > 0 && ks.keyType != "string" {
			ks.elements = length
		}
		ks.memBytes = estimateFallbackBytes(ks.rawKey, ks.keyType, length)
	}
}

func fallbackLenCommand(keyType, key string) []string {
	switch keyType {
	case "string":
		return []string{"STRLEN", key}
	case "hash":
		return []string{"HLEN", key}
	case "list":
		return []string{"LLEN", key}
	case "set":
		return []string{"SCARD", key}
	case "zset":
		return []string{"ZCARD", key}
	case "stream":
		return []string{"XLEN", key}
	default:
		return nil
	}
}

func estimateFallbackBytes(key, keyType string, length int64) int64 {
	base := int64(len(key)) + baseKeyOverheadBytes
	if length <= 0 {
		return base
	}
	switch keyType {
	case "string":
		return base + length
	case "hash":
		return base + length*64
	case "list", "set":
		return base + length*48
	case "zset":
		return base + length*80
	case "stream":
		return base + length*128
	default:
		return base + length
	}
}

func (sr *shardResult) recordSample(ks keySample) {
	sr.sampledKeys++
	sr.sampledBytes += ks.memBytes
	if ks.memBytes >= outlierMinBytes {
		sr.largeKeyCount++
		sr.largeKeyBytes += ks.memBytes
	}
	sr.typeCounts[ks.keyType]++

	hasTTL := ks.pttlMs >= 0
	sr.ttlBuckets.Record(ks.pttlMs)

	pattern, _ := redact.CollapseKeyPattern(ks.rawKey)
	sr.topKeys.MaybeAdd(model.BigKeyCandidate{
		RawKey:   ks.rawKey,
		Pattern:  pattern,
		Type:     ks.keyType,
		DB:       sr.target.DB,
		EstBytes: ks.memBytes,
		Elements: ks.elements,
		PTTLMs:   ks.pttlMs,
	})

	pa, ok := sr.prefixes[pattern]
	if !ok {
		pa = &shardPrefixAccum{
			pattern:   pattern,
			topPrefix: redact.TopPrefix(pattern, 2),
			types:     make(map[string]int, 2),
			idle:      model.NewIdleReservoir(),
		}
		sr.prefixes[pattern] = pa
	}

	pa.keys++
	pa.bytes += ks.memBytes
	pa.types[ks.keyType]++
	if ks.memBytes > 0 && (pa.minKeyBytes == 0 || ks.memBytes < pa.minKeyBytes) {
		pa.minKeyBytes = ks.memBytes
	}
	if ks.memBytes > pa.maxKeyBytes {
		pa.maxKeyBytes = ks.memBytes
	}
	insertTopKeyBytes(&pa.topKeyBytes, ks.memBytes)
	if hasTTL {
		if ks.pttlMs <= expiringSoonWindowMs {
			pa.expiringSoonKeys++
		}
		pa.ttlCount++
		pa.ttlSumSec += float64(ks.pttlMs) / 1000.0
	} else {
		pa.noTTLKeys++
	}
	if ks.hasIdle {
		pa.idle.Add(ks.idleSec)
	}
}

type mergedPrefix struct {
	pattern           string
	topPrefix         string
	types             map[string]int
	sampledKeys       int64
	estKeysFloat      float64
	sampledBytes      int64
	estBytesFloat     float64
	minKeyBytes       int64
	maxKeyBytes       int64
	noTTLKeys         int64
	expiringSoonKeys  int64
	weightedTTLCount  float64
	weightedTTLSumSec float64
	idle              *model.IdleReservoir
}

type mergeState struct {
	scannedNodes      []string
	engine            string
	version           string
	otherDBWarn       string
	totalDBKeys       int64
	totalSampled      int64
	totalBytes        int64
	estKeysTotalFloat float64
	estTotalFloat     float64
	outlierSkew       bool
	allCompleted      bool
	cappedFull        bool
	usedFallback      bool
	shardWarnings     []string
	typeCounts        map[string]int
	merged            map[string]*mergedPrefix
}

func insertTopKeyBytes(top *[4]int64, sz int64) {
	if sz <= top[len(top)-1] {
		return
	}
	pos := len(top) - 1
	for pos > 0 && sz > top[pos-1] {
		top[pos] = top[pos-1]
		pos--
	}
	top[pos] = sz
}

func detectPrefixOutliers(pa *shardPrefixAccum) (count int, outlierBytes int64) {
	maxK := min(len(pa.topKeyBytes), int(pa.keys)-1)
	var prefixSums [4]int64
	var acc int64
	for i := range maxK {
		acc += pa.topKeyBytes[i]
		prefixSums[i] = acc
	}
	for k := maxK; k >= 1; k-- {
		smallest := pa.topKeyBytes[k-1]
		if smallest < outlierMinBytes {
			continue
		}
		remKeys := pa.keys - int64(k)
		remBytes := pa.bytes - prefixSums[k-1]
		if remKeys <= 0 || remBytes < 0 {
			continue
		}
		baselineMean := float64(remBytes) / float64(remKeys)
		thresh := max(float64(outlierMinBytes), outlierBaselineMultiple*baselineMean)
		if float64(smallest) > thresh {
			return k, prefixSums[k-1]
		}
	}
	return 0, 0
}

func extrapolatePrefixBytes(pa *shardPrefixAccum, scale float64, shardUsedMemory int64) (float64, bool) {
	if scale <= sampledScaleMin {
		return float64(pa.bytes) * scale, false
	}
	if pa.keys >= 2 {
		if count, outlierBytes := detectPrefixOutliers(pa); count > 0 {
			nonOutlierKeys := pa.keys - int64(count)
			nonOutlierBytes := pa.bytes - outlierBytes
			estKeys := float64(pa.keys) * scale
			nonOutlierScale := max(1.0, (estKeys-float64(count))/float64(nonOutlierKeys))
			return float64(outlierBytes) + math.Round(float64(nonOutlierBytes)*nonOutlierScale), true
		}
	}
	rawEst := float64(pa.bytes) * scale
	if pa.keys == 1 && scale > 2.0 && pa.bytes >= singleSampleMegaKeyMin && shardUsedMemory > 0 && rawEst > float64(shardUsedMemory) {
		maxCopies := max(int64(1), shardUsedMemory/pa.bytes)
		return min(rawEst, float64(maxCopies*pa.bytes)), true
	}
	return rawEst, false
}

func extrapolateShardPrefixes(sr *shardResult, scale float64) (map[string]float64, float64, bool) {
	estByPattern := make(map[string]float64, len(sr.prefixes))
	var shardEstTotal float64
	var outlierSkew bool
	for pattern, pa := range sr.prefixes {
		est, damped := extrapolatePrefixBytes(pa, scale, sr.usedMemory)
		estByPattern[pattern] = est
		shardEstTotal += est
		if damped {
			outlierSkew = true
		}
	}
	if scale > sampledScaleMin && sr.usedMemory > 0 {
		capBytes := float64(max(sr.usedMemory, sr.sampledBytes))
		if shardEstTotal > capBytes && shardEstTotal > 0 {
			ratio := capBytes / shardEstTotal
			for pat, est := range estByPattern {
				estByPattern[pat] = est * ratio
			}
			shardEstTotal = capBytes
			outlierSkew = true
		}
	}
	if scale > sampledScaleMin && !outlierSkew && shardEstTotal > 0 {
		outlierSkew = detectShardOutlierSkew(sr, scale, shardEstTotal)
	}
	return estByPattern, shardEstTotal, outlierSkew
}

func detectShardOutlierSkew(sr *shardResult, scale, shardEstTotal float64) bool {
	threshold := shardEstTotal / 4.0
	for _, pa := range sr.prefixes {
		if pa.maxKeyBytes >= outlierMinBytes && float64(pa.maxKeyBytes)*scale >= threshold {
			return true
		}
	}
	if sr.largeKeyCount > 0 && sr.largeKeyCount*4 < sr.sampledKeys {
		if float64(sr.largeKeyBytes)*scale >= threshold || sr.largeKeyBytes*4 >= sr.sampledBytes {
			return true
		}
	}
	return false
}

func (ms *mergeState) foldShard(sr *shardResult, opts Options) {
	if ms.engine == "" && sr.target.Engine != "" {
		ms.engine = sr.target.Engine
		ms.version = sr.target.Version
	}
	if ms.otherDBWarn == "" && sr.target.OtherDBSummary != "" {
		ms.otherDBWarn = fmt.Sprintf(
			"selected db%d is empty; other databases contain keys (%s) - pass -n <db>",
			sr.target.DB,
			sr.target.OtherDBSummary,
		)
	}
	ms.scannedNodes = append(ms.scannedNodes, sr.target.Addr)
	ms.totalDBKeys += sr.target.EstDBKeys
	ms.totalSampled += sr.sampledKeys
	ms.totalBytes += sr.sampledBytes

	if !sr.completedCursor {
		ms.allCompleted = false
	}
	if sr.cappedFullScan {
		ms.cappedFull = true
	}
	if sr.usedMemFallback {
		ms.usedFallback = true
	}
	if sr.abortWarning != "" {
		ms.shardWarnings = append(ms.shardWarnings, sr.abortWarning)
	}

	for t, cnt := range sr.typeCounts {
		ms.typeCounts[t] += cnt
	}

	scale := shardScaleFactor(sr, opts)
	ms.estKeysTotalFloat += float64(sr.sampledKeys) * scale
	estByPattern, shardEstTotal, shardOutlier := extrapolateShardPrefixes(sr, scale)
	ms.estTotalFloat += shardEstTotal
	if shardOutlier {
		ms.outlierSkew = true
	}
	ms.foldShardPrefixes(sr.prefixes, estByPattern, scale)
}

func (ms *mergeState) foldShardPrefixes(prefixes map[string]*shardPrefixAccum, estByPattern map[string]float64, scale float64) {
	for pattern, pa := range prefixes {
		mp, ok := ms.merged[pattern]
		if !ok {
			mp = &mergedPrefix{
				pattern:   pa.pattern,
				topPrefix: pa.topPrefix,
				types:     make(map[string]int, len(pa.types)),
				idle:      model.NewIdleReservoir(),
			}
			ms.merged[pattern] = mp
		}
		for t, cnt := range pa.types {
			mp.types[t] += cnt
		}
		mp.sampledKeys += pa.keys
		mp.estKeysFloat += float64(pa.keys) * scale
		mp.sampledBytes += pa.bytes
		mp.estBytesFloat += estByPattern[pattern]
		if pa.minKeyBytes > 0 && (mp.minKeyBytes == 0 || pa.minKeyBytes < mp.minKeyBytes) {
			mp.minKeyBytes = pa.minKeyBytes
		}
		if pa.maxKeyBytes > mp.maxKeyBytes {
			mp.maxKeyBytes = pa.maxKeyBytes
		}
		mp.noTTLKeys += int64(math.Round(float64(pa.noTTLKeys) * scale))
		mp.expiringSoonKeys += int64(math.Round(float64(pa.expiringSoonKeys) * scale))
		mp.weightedTTLCount += float64(pa.ttlCount) * scale
		mp.weightedTTLSumSec += pa.ttlSumSec * scale
		mp.idle.Merge(pa.idle)
	}
}

func mergeShardResults(
	results []*shardResult,
	c *client.Client,
	opts Options,
	usedReplica bool,
	elapsed time.Duration,
) *model.PrefixReport {
	ms := mergeState{
		scannedNodes: make([]string, 0, len(results)),
		allCompleted: true,
		typeCounts:   make(map[string]int),
		merged:       make(map[string]*mergedPrefix),
	}
	for _, sr := range results {
		if sr != nil {
			ms.foldShard(sr, opts)
		}
	}

	if ms.totalDBKeys < ms.totalSampled {
		ms.totalDBKeys = ms.totalSampled
	}
	estTotalBytes := int64(math.Round(ms.estTotalFloat))

	exact := ms.allCompleted && !ms.cappedFull
	confidencePct := computeKeyShareMarginPct(exact, opts.Pattern, ms.totalSampled, ms.totalDBKeys)

	prefixes := buildPrefixStats(ms.merged, estTotalBytes, opts)
	ttlBuckets := mergeTTLBuckets(results, opts, exact)
	topKeys := mergeTopKeys(results, opts.TopKeysN)

	noTTLKeys := ttlBuckets.NoTTL
	denomKeys := int64(math.Round(ms.estKeysTotalFloat))
	if opts.Pattern == "" && ms.totalDBKeys > 0 && noTTLKeys > ms.totalDBKeys {
		noTTLKeys = ms.totalDBKeys
	}

	warnings := buildScanWarnings(&ms, opts, exact)

	report := &model.PrefixReport{
		Source:         "live",
		Target:         redact.SanitizeInline(c.DisplayTarget()),
		Pattern:        opts.Pattern,
		Engine:         ms.engine,
		Version:        ms.version,
		Exact:          exact,
		UsedReplica:    usedReplica,
		ScannedNodes:   ms.scannedNodes,
		TotalDBKeys:    ms.totalDBKeys,
		SampledKeys:    ms.totalSampled,
		SampledBytes:   ms.totalBytes,
		EstTotalBytes:  estTotalBytes,
		NoTTLKeys:      noTTLKeys,
		NoTTLPct:       model.Pct(noTTLKeys, denomKeys),
		ConfidencePct:  confidencePct,
		DurationMillis: elapsed.Milliseconds(),
		GeneratedAt:    time.Now().UTC(),
		TTLBuckets:     ttlBuckets,
		Prefixes:       prefixes,
		TopKeys:        topKeys,
		Warnings:       warnings,
	}
	if len(ms.typeCounts) > 0 {
		report.TypeCounts = ms.typeCounts
	}
	return report
}

func computeKeyShareMarginPct(exact bool, pattern string, sampled, totalDB int64) float64 {
	if exact || pattern != "" || sampled <= 0 || totalDB <= sampled {
		return 0
	}
	n := float64(sampled)
	bigN := float64(totalDB)
	moe := 100.0 * 1.96 * 0.5 / math.Sqrt(n)
	if bigN > 1 {
		moe *= math.Sqrt((bigN - n) / (bigN - 1))
	}
	return model.Round2(moe)
}

func buildScanWarnings(ms *mergeState, opts Options, exact bool) []string {
	var warnings []string
	if ms.totalDBKeys == 0 && ms.otherDBWarn != "" {
		warnings = append(warnings, ms.otherDBWarn)
	}
	if ms.usedFallback {
		warnings = append(warnings, "MEMORY USAGE unavailable on one or more nodes; estimated sizes from key lengths")
	}
	if ms.cappedFull {
		warnings = append(warnings, fmt.Sprintf("full scan stopped at safety limit of %d keys", MaxFullScanKeys))
	}
	if opts.Pattern != "" && !ms.allCompleted {
		warnings = append(warnings, "pattern scan stopped at sample limit before completing keyspace traversal; counts and bytes reflect matched sample only")
	}
	if !exact && opts.Pattern == "" && ms.outlierSkew {
		warnings = append(warnings, "large outlier key sampled; key_share_margin_pct bounds key-count share while extrapolated byte totals carry higher variance")
	}
	return append(warnings, ms.shardWarnings...)
}

func mergeTTLBuckets(results []*shardResult, opts Options, exact bool) model.TTLBuckets {
	var out model.TTLBuckets
	for _, sr := range results {
		if sr == nil {
			continue
		}
		scale := 1.0
		if !exact {
			scale = shardScaleFactor(sr, opts)
		}
		out.AddScaled(sr.ttlBuckets, scale)
	}
	return out
}

func mergeTopKeys(results []*shardResult, topKeysN int) []model.BigKey {
	if topKeysN < 0 {
		return nil
	}
	global := model.NewBigKeyHeap(topKeysN, defaultTopKeys, maxTopKeys)
	for _, sr := range results {
		if sr == nil {
			continue
		}
		global.Merge(sr.topKeys)
	}
	return global.Finalize(func(s string) string {
		return redact.RedactString(redact.SanitizeInline(s))
	}, redact.SanitizeInline)
}

func shardScaleFactor(sr *shardResult, opts Options) float64 {
	if !opts.Full && !sr.completedCursor && sr.sampledKeys > 0 && sr.target.EstDBKeys > sr.sampledKeys && opts.Pattern == "" {
		return float64(sr.target.EstDBKeys) / float64(sr.sampledKeys)
	}
	return 1.0
}

func buildPrefixStats(merged map[string]*mergedPrefix, estTotalBytes int64, opts Options) []model.PrefixStat {
	all := make([]model.PrefixStat, 0, len(merged))
	for _, mp := range merged {
		p50, p95 := mp.idle.Percentiles()
		var avgTTL int64
		if mp.weightedTTLCount > 0 {
			avgTTL = int64(math.Round(mp.weightedTTLSumSec / mp.weightedTTLCount))
		}
		estKeys := int64(math.Round(mp.estKeysFloat))
		estBytes := int64(math.Round(mp.estBytesFloat))
		noTTL := min(mp.noTTLKeys, estKeys)
		expiringSoon := min(mp.expiringSoonKeys, estKeys)
		all = append(all, model.PrefixStat{
			Pattern:          mp.pattern,
			TopPrefix:        mp.topPrefix,
			DominantType:     model.DominantType(mp.types),
			Types:            mp.types,
			SampledKeys:      mp.sampledKeys,
			EstKeys:          estKeys,
			SampledBytes:     mp.sampledBytes,
			EstBytes:         estBytes,
			MemorySharePct:   model.Pct(estBytes, estTotalBytes),
			MinKeyBytes:      mp.minKeyBytes,
			MaxKeyBytes:      mp.maxKeyBytes,
			NoTTLKeys:        noTTL,
			NoTTLPct:         model.Pct(noTTL, estKeys),
			ExpiringSoonKeys: expiringSoon,
			AvgTTLSeconds:    avgTTL,
			IdleP50Seconds:   p50,
			IdleP95Seconds:   p95,
		})
	}

	model.SortPrefixes(all, opts.SortBy)
	if len(all) > opts.TopN {
		all = all[:opts.TopN]
	}
	for i := range all {
		all[i].ExampleKey = redact.RedactString(all[i].Pattern)
	}
	return all
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
