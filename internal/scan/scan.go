// Package scan implements live, non-blocking, replica-preferring, RTT-paced
// keyspace prefix memory and TTL profiling across standalone and cluster nodes.
package scan

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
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

	defaultSampleSize      = 5000
	defaultBatchSize       = 64
	minBatchSize           = 16
	maxBatchSize           = 256
	defaultTopN            = 50
	maxShardWorkers        = 4
	minFloorPerShard       = 50
	expiringSoonWindowMs   = 300 * 1000
	maxIdleSamples         = 512
	reservoirSeed          = 0x9e3779b97f4a7c15
	minBaselineRTT         = 2 * time.Millisecond
	maxPacingSleep         = 25 * time.Millisecond
	baseKeyOverheadBytes   = 64
	maxEmptyScanIterations = 1000
)

// Options configures live keyspace prefix profiling.
type Options struct {
	Pattern       string
	SampleSize    int
	Full          bool
	PreferReplica bool
	BatchSize     int
	TopN          int
	SortBy        string
	OnProgress    func(sampled, target int64)
}

type normalizedOpts struct {
	pattern       string
	sampleSize    int
	full          bool
	preferReplica bool
	batchSize     int
	topN          int
	sortBy        string
	onProgress    func(sampled, target int64)
}

func normalizeOptions(opts Options) normalizedOpts {
	n := normalizedOpts{
		pattern:       strings.TrimSpace(opts.Pattern),
		sampleSize:    opts.SampleSize,
		full:          opts.Full,
		preferReplica: opts.PreferReplica,
		batchSize:     opts.BatchSize,
		topN:          opts.TopN,
		sortBy:        strings.TrimSpace(opts.SortBy),
		onProgress:    opts.OnProgress,
	}
	if !n.full && n.sampleSize <= 0 {
		n.sampleSize = defaultSampleSize
	}
	if n.batchSize <= 0 {
		n.batchSize = defaultBatchSize
	}
	if n.batchSize < minBatchSize {
		n.batchSize = minBatchSize
	}
	if n.batchSize > maxBatchSize {
		n.batchSize = maxBatchSize
	}
	if n.topN <= 0 {
		n.topN = defaultTopN
	}
	return n
}

// Run profiles keyspace prefixes, memory usage, types, TTL coverage, and idle
// times across all discovered shards using adaptive RTT-paced SCAN pipelines.
func Run(ctx context.Context, c *client.Client, opts Options) (*model.PrefixReport, error) {
	if c == nil {
		return nil, exitcode.New(exitcode.BadRequest, "nil client", nil)
	}
	started := time.Now()
	nopts := normalizeOptions(opts)

	targets, usedReplica, err := c.ScanTargets(ctx, nopts.preferReplica)
	if err != nil {
		return nil, err
	}

	quotas := allocateShardQuotas(targets, nopts.sampleSize, nopts.full)
	progressTarget := computeProgressTarget(targets, nopts)

	results, err := scanAllShards(ctx, c, targets, quotas, nopts, progressTarget)
	if err != nil {
		return nil, err
	}

	return mergeShardResults(results, c, nopts, usedReplica, time.Since(started)), nil
}

func computeProgressTarget(targets []client.ScanTarget, opts normalizedOpts) int64 {
	var totalDB int64
	for _, t := range targets {
		totalDB += t.EstDBKeys
	}
	if opts.full {
		if totalDB > 0 {
			return min(totalDB, MaxFullScanKeys)
		}
		return MaxFullScanKeys
	}
	target := int64(opts.sampleSize)
	if totalDB > 0 && opts.pattern == "" && totalDB < target {
		return totalDB
	}
	return target
}

func allocateShardQuotas(targets []client.ScanTarget, sampleSize int, full bool) []int64 {
	n := len(targets)
	if n == 0 {
		return nil
	}
	quotas := make([]int64, n)
	if full {
		for i := range quotas {
			quotas[i] = MaxFullScanKeys
		}
		return quotas
	}
	if n == 1 {
		quotas[0] = int64(sampleSize)
		return quotas
	}

	var totalKeys int64
	nonEmpty := 0
	for _, t := range targets {
		if t.EstDBKeys > 0 {
			totalKeys += t.EstDBKeys
			nonEmpty++
		}
	}

	if totalKeys == 0 || nonEmpty == 0 {
		base := int64(sampleSize) / int64(n)
		rem := int64(sampleSize) % int64(n)
		for i := range quotas {
			quotas[i] = max(int64(1), base)
			if int64(i) < rem {
				quotas[i]++
			}
		}
		return quotas
	}

	floorCap := min(int64(minFloorPerShard), max(int64(1), int64(sampleSize)/int64(nonEmpty*2)))
	var used int64
	for i, t := range targets {
		if t.EstDBKeys <= 0 {
			continue
		}
		fl := min(floorCap, t.EstDBKeys)
		quotas[i] = fl
		used += fl
	}

	remaining := int64(sampleSize) - used
	if remaining <= 0 {
		return quotas
	}

	var allocatedRem int64
	for i, t := range targets {
		if t.EstDBKeys <= 0 {
			continue
		}
		share := int64(float64(remaining) * float64(t.EstDBKeys) / float64(totalKeys))
		quotas[i] += share
		allocatedRem += share
	}

	leftover := remaining - allocatedRem
	if leftover > 0 {
		order := make([]int, 0, nonEmpty)
		for i, t := range targets {
			if t.EstDBKeys > 0 {
				order = append(order, i)
			}
		}
		slices.SortFunc(order, func(a, b int) int {
			return cmp.Compare(targets[b].EstDBKeys, targets[a].EstDBKeys)
		})
		for i := 0; int64(i) < leftover; i++ {
			quotas[order[i%len(order)]]++
		}
	}
	return quotas
}

type idleReservoir struct {
	samples []int64
	seen    uint64
	rng     uint64
}

func (ir *idleReservoir) add(sec int64) {
	if ir.rng == 0 {
		ir.rng = reservoirSeed
	}
	ir.seen++
	if len(ir.samples) < maxIdleSamples {
		ir.samples = append(ir.samples, sec)
		return
	}
	idx := ir.nextRand() % ir.seen
	if idx < maxIdleSamples {
		ir.samples[idx] = sec
	}
}

func (ir *idleReservoir) merge(other *idleReservoir) {
	for _, s := range other.samples {
		ir.add(s)
	}
}

func (ir *idleReservoir) nextRand() uint64 {
	x := ir.rng
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	ir.rng = x
	return x
}

func (ir *idleReservoir) percentiles() (p50, p95 int64) {
	if len(ir.samples) == 0 {
		return 0, 0
	}
	cp := slices.Clone(ir.samples)
	slices.Sort(cp)
	return nearestRank(cp, 0.50), nearestRank(cp, 0.95)
}

func nearestRank(sorted []int64, p float64) int64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(n))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= n {
		idx = n - 1
	}
	return sorted[idx]
}

type shardPrefixAccum struct {
	pattern          string
	topPrefix        string
	types            map[string]int
	keys             int64
	bytes            int64
	maxKeyBytes      int64
	exampleKey       string
	noTTLKeys        int64
	expiringSoonKeys int64
	ttlCount         int64
	ttlSumSec        float64
	idle             idleReservoir
}

type shardResult struct {
	target          client.ScanTarget
	sampledKeys     int64
	sampledBytes    int64
	noTTLKeys       int64
	completedCursor bool
	cappedFullScan  bool
	usedMemFallback bool
	abortWarning    string
	typeCounts      map[string]int
	prefixes        map[string]*shardPrefixAccum
}

type keySample struct {
	rawKey   string
	keyType  string
	pttlMs   int64
	memBytes int64
	hasIdle  bool
	idleSec  int64
}

func scanAllShards(
	ctx context.Context,
	c *client.Client,
	targets []client.ScanTarget,
	quotas []int64,
	opts normalizedOpts,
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
		if opts.onProgress == nil {
			return
		}
		progressMu.Lock()
		opts.onProgress(n, progressTarget)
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

			res, err := scanShard(scanCtx, c, tgt, quota, opts, &globalSampled, reportProgress)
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
	opts normalizedOpts,
	globalSampled *atomic.Int64,
	reportProgress func(int64),
) (*shardResult, error) {
	res := &shardResult{
		target:     target,
		typeCounts: make(map[string]int),
		prefixes:   make(map[string]*shardPrefixAccum),
	}

	if !opts.full && quota <= 0 {
		res.completedCursor = true
		return res, nil
	}

	seen := make(map[string]struct{})
	maxSeen := maxSeenBound(quota, opts.full)
	cursor := "0"
	currentBatch := opts.batchSize
	zeroProgress := 0

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !opts.full && res.sampledKeys >= quota {
			break
		}
		if opts.full && globalSampled.Load() >= MaxFullScanKeys {
			res.cappedFullScan = true
			break
		}

		nextCursor, keys, err := scanNextPage(ctx, c, target, cursor, opts.pattern, currentBatch)
		if err != nil {
			return nil, err
		}

		batchKeys, seenCapped := dedupeKeys(keys, seen, maxSeen)
		batchKeys, truncated, hitCap := trimBatchToQuota(batchKeys, res.sampledKeys, quota, opts.full, globalSampled)
		if hitCap {
			res.cappedFullScan = true
		}

		prevSampled := res.sampledKeys
		if len(batchKeys) > 0 {
			nextBatch, err := processScanBatch(ctx, c, target, res, batchKeys, currentBatch, globalSampled, reportProgress)
			if err != nil {
				return nil, err
			}
			currentBatch = nextBatch
		}

		cursor = nextCursor
		stop, nextZero := evaluateShardProgress(res, target.Addr, cursor, truncated, seenCapped, hitCap, opts.full, quota, maxSeen, prevSampled, zeroProgress)
		zeroProgress = nextZero
		if stop {
			break
		}
	}

	return res, nil
}

func processScanBatch(
	ctx context.Context,
	c *client.Client,
	target client.ScanTarget,
	res *shardResult,
	batchKeys []string,
	currentBatch int,
	globalSampled *atomic.Int64,
	reportProgress func(int64),
) (int, error) {
	samples, usedFallback, nextBatch, sleepDur, err := inspectBatch(ctx, c, target, batchKeys, currentBatch)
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
	keys []string,
	currentBatch int,
) (samples []keySample, usedFallback bool, nextBatch int, sleepDur time.Duration, err error) {
	nextBatch = currentBatch
	samples = make([]keySample, 0, len(keys))
	for start := 0; start < len(keys); start += maxBatchSize {
		end := min(start+maxBatchSize, len(keys))
		chunkSamples, chunkFallback, chunkNext, chunkSleep, err := inspectChunk(ctx, c, target, keys[start:end], nextBatch)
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

func inspectChunk(
	ctx context.Context,
	c *client.Client,
	target client.ScanTarget,
	keys []string,
	currentBatch int,
) (samples []keySample, usedFallback bool, nextBatch int, sleepDur time.Duration, err error) {
	cmds := make([][]string, 0, len(keys)*4)
	for _, k := range keys {
		cmds = append(cmds,
			[]string{"TYPE", k},
			[]string{"PTTL", k},
			[]string{"MEMORY", "USAGE", k, "SAMPLES", "5"},
			[]string{"OBJECT", "IDLETIME", k},
		)
	}

	start := time.Now()
	replies, err := c.PipelineOnAddr(ctx, target.Addr, target.IsReplica, cmds)
	batchDur := time.Since(start)
	if err != nil {
		return nil, false, currentBatch, 0, err
	}

	nextBatch, sleepDur = paceBatch(target.BaselineRTT, batchDur, currentBatch)
	if len(replies) < len(keys)*4 {
		return nil, false, nextBatch, sleepDur, exitcode.New(exitcode.Connection, "truncated pipeline response", nil)
	}

	samples = make([]keySample, 0, len(keys))
	var fallbackIdx []int

	for i, k := range keys {
		typeVal := replies[i*4]
		pttlVal := replies[i*4+1]
		memVal := replies[i*4+2]
		idleVal := replies[i*4+3]

		keyType := strings.ToLower(strings.TrimSpace(typeVal.AsString()))
		if typeVal.Kind == resp.KindError || keyType == "" || keyType == "none" {
			continue
		}

		pttlMs, okPTTL := pttlVal.AsInt64()
		if okPTTL && pttlMs == -2 {
			continue
		}
		if !okPTTL {
			pttlMs = -1
		}

		var memBytes int64
		needFallback := false
		switch {
		case memVal.Kind == resp.KindError:
			needFallback = true
		case memVal.IsNull():
			continue
		default:
			if n, ok := memVal.AsInt64(); ok && n >= 0 {
				memBytes = n
			} else {
				needFallback = true
			}
		}

		var hasIdle bool
		var idleSec int64
		if idleVal.Kind != resp.KindError && !idleVal.IsNull() {
			if sec, ok := idleVal.AsInt64(); ok && sec >= 0 {
				hasIdle = true
				idleSec = sec
			}
		}

		samples = append(samples, keySample{
			rawKey:   k,
			keyType:  keyType,
			pttlMs:   pttlMs,
			memBytes: memBytes,
			hasIdle:  hasIdle,
			idleSec:  idleSec,
		})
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

func paceBatch(baselineRTT, batchDur time.Duration, currentBatch int) (nextBatch int, sleepDur time.Duration) {
	base := max(baselineRTT, minBaselineRTT)
	// Compare batchDur > 2.5 * base using exact integer multiplication.
	if batchDur*2 > base*5 {
		nextBatch = max(minBatchSize, currentBatch/2)
		sleepDur = min(batchDur, maxPacingSleep)
		return nextBatch, sleepDur
	}
	return currentBatch, 0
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
	sr.typeCounts[ks.keyType]++

	hasTTL := ks.pttlMs >= 0
	if !hasTTL {
		sr.noTTLKeys++
	}

	pattern, collapsed := redact.CollapseKeyPattern(ks.rawKey)
	pa, ok := sr.prefixes[pattern]
	if !ok {
		pa = &shardPrefixAccum{
			pattern:   pattern,
			topPrefix: redact.TopPrefix(pattern, 2),
			types:     make(map[string]int, 2),
		}
		sr.prefixes[pattern] = pa
	}

	pa.keys++
	pa.bytes += ks.memBytes
	pa.types[ks.keyType]++
	if ks.memBytes > pa.maxKeyBytes || pa.exampleKey == "" {
		pa.maxKeyBytes = ks.memBytes
		pa.exampleKey = safeExampleKey(ks.rawKey, pattern, collapsed)
	}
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
		pa.idle.add(ks.idleSec)
	}
}

type mergedPrefix struct {
	pattern          string
	topPrefix        string
	types            map[string]int
	sampledKeys      int64
	estKeysFloat     float64
	sampledBytes     int64
	estBytesFloat    float64
	maxKeyBytes      int64
	exampleKey       string
	noTTLKeys        int64
	expiringSoonKeys int64
	ttlCount         int64
	ttlSumSec        float64
	idle             idleReservoir
}

func mergeShardResults(
	results []*shardResult,
	c *client.Client,
	opts normalizedOpts,
	usedReplica bool,
	elapsed time.Duration,
) *model.PrefixReport {
	var (
		scannedNodes  = make([]string, 0, len(results))
		totalDBKeys   int64
		totalSampled  int64
		totalBytes    int64
		estTotalFloat float64
		totalNoTTL    int64
		allCompleted  = true
		cappedFull    bool
		usedFallback  bool
		shardWarnings []string
		typeCounts    = make(map[string]int)
		merged        = make(map[string]*mergedPrefix)
	)

	for _, sr := range results {
		if sr == nil {
			continue
		}
		scannedNodes = append(scannedNodes, sr.target.Addr)
		totalDBKeys += sr.target.EstDBKeys
		totalSampled += sr.sampledKeys
		totalBytes += sr.sampledBytes
		totalNoTTL += sr.noTTLKeys

		if !sr.completedCursor {
			allCompleted = false
		}
		if sr.cappedFullScan {
			cappedFull = true
		}
		if sr.usedMemFallback {
			usedFallback = true
		}
		if sr.abortWarning != "" {
			shardWarnings = append(shardWarnings, sr.abortWarning)
		}

		for t, cnt := range sr.typeCounts {
			typeCounts[t] += cnt
		}

		scale := shardScaleFactor(sr, opts)
		estTotalFloat += float64(sr.sampledBytes) * scale

		for pattern, pa := range sr.prefixes {
			mp, ok := merged[pattern]
			if !ok {
				mp = &mergedPrefix{
					pattern:   pa.pattern,
					topPrefix: pa.topPrefix,
					types:     make(map[string]int, len(pa.types)),
				}
				merged[pattern] = mp
			}
			for t, cnt := range pa.types {
				mp.types[t] += cnt
			}
			mp.sampledKeys += pa.keys
			mp.estKeysFloat += float64(pa.keys) * scale
			mp.sampledBytes += pa.bytes
			mp.estBytesFloat += float64(pa.bytes) * scale
			if pa.maxKeyBytes > mp.maxKeyBytes || mp.exampleKey == "" {
				mp.maxKeyBytes = pa.maxKeyBytes
				mp.exampleKey = pa.exampleKey
			}
			mp.noTTLKeys += pa.noTTLKeys
			mp.expiringSoonKeys += pa.expiringSoonKeys
			mp.ttlCount += pa.ttlCount
			mp.ttlSumSec += pa.ttlSumSec
			mp.idle.merge(&pa.idle)
		}
	}

	if totalDBKeys < totalSampled {
		totalDBKeys = totalSampled
	}
	estTotalBytes := int64(math.Round(estTotalFloat))

	exact := allCompleted && !cappedFull
	var confidencePct float64
	if !exact && totalSampled > 0 {
		confidencePct = math.Round((100.0*1.96/math.Sqrt(float64(totalSampled)))*100) / 100
	}

	prefixes := buildPrefixStats(merged, estTotalBytes, opts)

	var warnings []string
	if usedFallback {
		warnings = append(warnings, "MEMORY USAGE unavailable on one or more nodes; estimated sizes from key lengths")
	}
	if cappedFull {
		warnings = append(warnings, fmt.Sprintf("full scan stopped at safety limit of %d keys", MaxFullScanKeys))
	}
	warnings = append(warnings, shardWarnings...)

	targetDisplay := c.Target().DisplayURL
	if targetDisplay == "" {
		targetDisplay = redact.SanitizeInline(c.Target().Addr)
	}

	report := &model.PrefixReport{
		Source:         "live",
		Target:         targetDisplay,
		Exact:          exact,
		UsedReplica:    usedReplica,
		ScannedNodes:   scannedNodes,
		TotalDBKeys:    totalDBKeys,
		SampledKeys:    totalSampled,
		SampledBytes:   totalBytes,
		EstTotalBytes:  estTotalBytes,
		NoTTLKeys:      totalNoTTL,
		NoTTLPct:       pct(totalNoTTL, totalSampled),
		ConfidencePct:  confidencePct,
		DurationMillis: elapsed.Milliseconds(),
		GeneratedAt:    time.Now().UTC(),
		Prefixes:       prefixes,
		Warnings:       warnings,
	}
	if len(typeCounts) > 0 {
		report.TypeCounts = typeCounts
	}
	return report
}

func shardScaleFactor(sr *shardResult, opts normalizedOpts) float64 {
	if !opts.full && !sr.completedCursor && sr.sampledKeys > 0 && sr.target.EstDBKeys > sr.sampledKeys && opts.pattern == "" {
		return float64(sr.target.EstDBKeys) / float64(sr.sampledKeys)
	}
	return 1.0
}

func buildPrefixStats(merged map[string]*mergedPrefix, estTotalBytes int64, opts normalizedOpts) []model.PrefixStat {
	all := make([]model.PrefixStat, 0, len(merged))
	for _, mp := range merged {
		p50, p95 := mp.idle.percentiles()
		var avgTTL int64
		if mp.ttlCount > 0 {
			avgTTL = int64(math.Round(mp.ttlSumSec / float64(mp.ttlCount)))
		}
		estKeys := int64(math.Round(mp.estKeysFloat))
		estBytes := int64(math.Round(mp.estBytesFloat))
		all = append(all, model.PrefixStat{
			Pattern:          mp.pattern,
			TopPrefix:        mp.topPrefix,
			DominantType:     dominantType(mp.types),
			Types:            mp.types,
			SampledKeys:      mp.sampledKeys,
			EstKeys:          estKeys,
			SampledBytes:     mp.sampledBytes,
			EstBytes:         estBytes,
			MemorySharePct:   pct(estBytes, estTotalBytes),
			MaxKeyBytes:      mp.maxKeyBytes,
			ExampleKey:       mp.exampleKey,
			NoTTLKeys:        mp.noTTLKeys,
			NoTTLPct:         pct(mp.noTTLKeys, mp.sampledKeys),
			ExpiringSoonKeys: mp.expiringSoonKeys,
			AvgTTLSeconds:    avgTTL,
			IdleP50Seconds:   p50,
			IdleP95Seconds:   p95,
		})
	}

	sortPrefixes(all, opts.sortBy)
	if len(all) > opts.topN {
		all = all[:opts.topN]
	}
	return all
}

func dominantType(counts map[string]int) string {
	var best string
	var bestCount int
	for t, cnt := range counts {
		if cnt > bestCount || (cnt == bestCount && (best == "" || t < best)) {
			best = t
			bestCount = cnt
		}
	}
	return best
}

func sortPrefixes(prefixes []model.PrefixStat, sortBy string) {
	mode := strings.ToLower(strings.TrimSpace(sortBy))
	slices.SortFunc(prefixes, func(a, b model.PrefixStat) int {
		switch mode {
		case "keys":
			if c := cmp.Compare(b.EstKeys, a.EstKeys); c != 0 {
				return c
			}
			if c := cmp.Compare(b.EstBytes, a.EstBytes); c != 0 {
				return c
			}
		case "nottl":
			if c := cmp.Compare(b.NoTTLKeys, a.NoTTLKeys); c != 0 {
				return c
			}
			if c := cmp.Compare(b.EstBytes, a.EstBytes); c != 0 {
				return c
			}
		case "idle":
			if c := cmp.Compare(b.IdleP95Seconds, a.IdleP95Seconds); c != 0 {
				return c
			}
			if c := cmp.Compare(b.IdleP50Seconds, a.IdleP50Seconds); c != 0 {
				return c
			}
			if c := cmp.Compare(b.EstBytes, a.EstBytes); c != 0 {
				return c
			}
		default: // "mem"
			if c := cmp.Compare(b.EstBytes, a.EstBytes); c != 0 {
				return c
			}
			if c := cmp.Compare(b.EstKeys, a.EstKeys); c != 0 {
				return c
			}
		}
		return cmp.Compare(a.Pattern, b.Pattern)
	})
}

func safeExampleKey(rawKey, pattern string, collapsed bool) string {
	if collapsed {
		return redact.RedactString(pattern)
	}
	return redact.RedactString(redact.SanitizeInline(rawKey))
}

func pct(part, total int64) float64 {
	if total <= 0 || part <= 0 {
		return 0
	}
	return math.Round(float64(part)*10000/float64(total)) / 100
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
