package model

import (
	"cmp"
	"math"
	"slices"
)

const (
	ttl5mMs  int64 = 5 * 60 * 1000
	ttl1hMs  int64 = 60 * 60 * 1000
	ttl24hMs int64 = 24 * 60 * 60 * 1000
	ttl7dMs  int64 = 7 * 24 * 60 * 60 * 1000

	maxIdleSamples = 512
	reservoirSeed  = 0x9e3779b97f4a7c15
)

// Record increments the appropriate TTL expiry bucket for pttlMs (< 0 means no TTL).
func (b *TTLBuckets) Record(pttlMs int64) {
	switch {
	case pttlMs < 0:
		b.NoTTL++
	case pttlMs < ttl5mMs:
		b.Under5m++
	case pttlMs < ttl1hMs:
		b.Under1h++
	case pttlMs < ttl24hMs:
		b.Under24h++
	case pttlMs < ttl7dMs:
		b.Under7d++
	default:
		b.Over7d++
	}
}

// AddScaled adds other's bucket counts scaled by scale into b.
func (b *TTLBuckets) AddScaled(other TTLBuckets, scale float64) {
	if scale <= 1.0 {
		b.NoTTL += other.NoTTL
		b.Under5m += other.Under5m
		b.Under1h += other.Under1h
		b.Under24h += other.Under24h
		b.Under7d += other.Under7d
		b.Over7d += other.Over7d
		return
	}
	b.NoTTL += int64(math.Round(float64(other.NoTTL) * scale))
	b.Under5m += int64(math.Round(float64(other.Under5m) * scale))
	b.Under1h += int64(math.Round(float64(other.Under1h) * scale))
	b.Under24h += int64(math.Round(float64(other.Under24h) * scale))
	b.Under7d += int64(math.Round(float64(other.Under7d) * scale))
	b.Over7d += int64(math.Round(float64(other.Over7d) * scale))
}

// TopKHeap maintains the best K items in O(N log K) time using a bounded min-heap
// ordered by worse(a, b), where worse(a, b) reports whether a should be evicted before b.
type TopKHeap[T any] struct {
	cap   int
	worse func(a, b T) bool
	items []T
}

// NewTopKHeap constructs a bounded top-K heap. A non-positive cap disables retention.
func NewTopKHeap[T any](cap int, worse func(a, b T) bool) *TopKHeap[T] {
	if cap <= 0 || worse == nil {
		return &TopKHeap[T]{cap: 0, worse: worse}
	}
	return &TopKHeap[T]{
		cap:   cap,
		worse: worse,
		items: make([]T, 0, cap),
	}
}

// Cap returns the configured maximum retention capacity.
func (h *TopKHeap[T]) Cap() int {
	if h == nil {
		return 0
	}
	return h.cap
}

// MaybeAdd inserts item if capacity remains or if item is better than the worst retained item.
func (h *TopKHeap[T]) MaybeAdd(item T) {
	if h == nil || h.cap <= 0 {
		return
	}
	if len(h.items) < h.cap {
		h.items = append(h.items, item)
		h.siftUp(len(h.items) - 1)
		return
	}
	if h.worse(h.items[0], item) {
		h.items[0] = item
		h.siftDown(0)
	}
}

// Items returns a copy of the retained items sorted from best to worst.
func (h *TopKHeap[T]) Items() []T {
	if h == nil || len(h.items) == 0 {
		return nil
	}
	out := slices.Clone(h.items)
	slices.SortFunc(out, func(a, b T) int {
		if h.worse(a, b) {
			return 1
		}
		if h.worse(b, a) {
			return -1
		}
		return 0
	})
	return out
}

func (h *TopKHeap[T]) siftUp(i int) {
	for i > 0 {
		p := (i - 1) / 2
		if !h.worse(h.items[i], h.items[p]) {
			break
		}
		h.items[i], h.items[p] = h.items[p], h.items[i]
		i = p
	}
}

func (h *TopKHeap[T]) siftDown(i int) {
	n := len(h.items)
	for {
		smallest := i
		l := 2*i + 1
		r := 2*i + 2
		if l < n && h.worse(h.items[l], h.items[smallest]) {
			smallest = l
		}
		if r < n && h.worse(h.items[r], h.items[smallest]) {
			smallest = r
		}
		if smallest == i {
			break
		}
		h.items[i], h.items[smallest] = h.items[smallest], h.items[i]
		i = smallest
	}
}

// BigKeyCandidate holds raw unredacted key metadata prior to top-K finalization
// so secret redaction runs only on the K winning keys.
type BigKeyCandidate struct {
	RawKey   string
	Pattern  string
	Type     string
	DB       int
	EstBytes int64
	Elements int64
	PTTLMs   int64
}

func worseBigKeyCandidate(a, b BigKeyCandidate) bool {
	if a.EstBytes != b.EstBytes {
		return a.EstBytes < b.EstBytes
	}
	return a.RawKey > b.RawKey
}

// BigKeyHeap tracks the K largest individual keys across live scans or RDB streams.
type BigKeyHeap struct {
	inner *TopKHeap[BigKeyCandidate]
}

// NewBigKeyHeap creates a BigKeyHeap honoring topKeysN (0 -> defaultCap, <0 -> disabled, >maxCap -> maxCap).
func NewBigKeyHeap(topKeysN, defaultCap, maxCap int) *BigKeyHeap {
	capN := topKeysN
	switch {
	case capN < 0:
		capN = 0
	case capN == 0:
		capN = defaultCap
	case maxCap > 0 && capN > maxCap:
		capN = maxCap
	}
	return &BigKeyHeap{inner: NewTopKHeap(capN, worseBigKeyCandidate)}
}

// WouldAccept reports whether a key of estBytes could enter the top-K heap.
// Equal-size keys return true so lexicographic tie-breaking can still apply.
func (h *BigKeyHeap) WouldAccept(estBytes int64) bool {
	if h == nil || h.inner == nil || h.inner.cap <= 0 {
		return false
	}
	if len(h.inner.items) < h.inner.cap {
		return true
	}
	return estBytes >= h.inner.items[0].EstBytes
}

// WouldAcceptBytes reports whether rawKey with estBytes would enter the top-K heap,
// resolving equal-size tie-breaks against the heap root without allocating a string.
func (h *BigKeyHeap) WouldAcceptBytes(estBytes int64, rawKey []byte) bool {
	if h == nil || h.inner == nil || h.inner.cap <= 0 {
		return false
	}
	if len(h.inner.items) < h.inner.cap {
		return true
	}
	worst := h.inner.items[0]
	if estBytes != worst.EstBytes {
		return estBytes > worst.EstBytes
	}
	return string(rawKey) < worst.RawKey
}

// MaybeAdd considers c for retention in the top-K largest keys.
func (h *BigKeyHeap) MaybeAdd(c BigKeyCandidate) {
	if h == nil || h.inner == nil {
		return
	}
	h.inner.MaybeAdd(c)
}

// Merge folds all retained candidates from other into h.
func (h *BigKeyHeap) Merge(other *BigKeyHeap) {
	if h == nil || h.inner == nil || other == nil || other.inner == nil {
		return
	}
	for _, item := range other.inner.items {
		h.inner.MaybeAdd(item)
	}
}

// Finalize sanitizes/redacts only the retained keys and sorts them by EstBytes desc, Key asc.
func (h *BigKeyHeap) Finalize(redactKey, sanitizeInline func(string) string) []BigKey {
	if h == nil || h.inner == nil || len(h.inner.items) == 0 {
		return nil
	}
	out := make([]BigKey, 0, len(h.inner.items))
	for _, c := range h.inner.items {
		k := c.RawKey
		if redactKey != nil {
			k = redactKey(k)
		}
		pat := c.Pattern
		expType := c.Type
		if sanitizeInline != nil {
			pat = sanitizeInline(pat)
			expType = sanitizeInline(expType)
		}
		pttl := c.PTTLMs
		if pttl < 0 {
			pttl = -1
		}
		out = append(out, BigKey{
			Key:      k,
			Pattern:  pat,
			Type:     expType,
			DB:       c.DB,
			EstBytes: c.EstBytes,
			Elements: c.Elements,
			PTTLMs:   pttl,
		})
	}
	slices.SortFunc(out, func(a, b BigKey) int {
		return cmp.Or(
			cmp.Compare(b.EstBytes, a.EstBytes),
			cmp.Compare(a.Key, b.Key),
			cmp.Compare(a.DB, b.DB),
		)
	})
	return out
}

// IdleReservoir maintains a deterministic 512-sample reservoir of key idle durations
// with population-weighted multi-shard merging.
type IdleReservoir struct {
	samples []int64
	seen    uint64
	state   uint64
}

// NewIdleReservoir returns an initialized deterministic reservoir.
func NewIdleReservoir() *IdleReservoir {
	return &IdleReservoir{state: reservoirSeed}
}

func (ir *IdleReservoir) nextRand() uint64 {
	x := ir.state
	if x == 0 {
		x = reservoirSeed
	}
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	ir.state = x
	return x * 0x2545F4914F6CDD1D
}

// Seen returns the total population count observed by this reservoir.
func (ir *IdleReservoir) Seen() uint64 {
	if ir == nil {
		return 0
	}
	return ir.seen
}

// Add records a single non-negative idle duration sample in seconds.
func (ir *IdleReservoir) Add(v int64) {
	if ir == nil || v < 0 {
		return
	}
	if ir.state == 0 {
		ir.state = reservoirSeed
	}
	ir.seen++
	if len(ir.samples) < maxIdleSamples {
		ir.samples = append(ir.samples, v)
		return
	}
	idx := ir.nextRand() % ir.seen
	if idx < uint64(maxIdleSamples) {
		ir.samples[idx] = v
	}
}

// Merge combines other into ir weighted proportionally by ir.seen vs other.seen
// so small shards do not skew cluster-wide p50/p95 idle percentiles.
func (ir *IdleReservoir) Merge(other *IdleReservoir) {
	if ir == nil || other == nil || len(other.samples) == 0 {
		return
	}
	if len(ir.samples) == 0 {
		ir.samples = slices.Clone(other.samples)
		ir.seen = other.seen
		if ir.state == 0 {
			ir.state = reservoirSeed
		}
		return
	}
	if ir.state == 0 {
		ir.state = reservoirSeed
	}
	totalSeen := ir.seen + other.seen
	if len(ir.samples)+len(other.samples) <= maxIdleSamples && ir.seen == uint64(len(ir.samples)) && other.seen == uint64(len(other.samples)) {
		ir.samples = append(ir.samples, other.samples...)
		ir.seen = totalSeen
		return
	}
	targetLen := min(maxIdleSamples, len(ir.samples)+len(other.samples))
	merged := make([]int64, targetLen)
	for i := range targetLen {
		pickA := ir.nextRand()%totalSeen < ir.seen
		if pickA {
			merged[i] = ir.samples[ir.nextRand()%uint64(len(ir.samples))]
		} else {
			merged[i] = other.samples[ir.nextRand()%uint64(len(other.samples))]
		}
	}
	ir.samples = merged
	ir.seen = totalSeen
}

// Percentiles returns the nearest-rank p50 and p95 values from the reservoir.
func (ir *IdleReservoir) Percentiles() (p50, p95 int64) {
	if ir == nil || len(ir.samples) == 0 {
		return 0, 0
	}
	sorted := slices.Clone(ir.samples)
	slices.Sort(sorted)
	return nearestRankInt64(sorted, 0.50), nearestRankInt64(sorted, 0.95)
}

func nearestRankInt64(sorted []int64, p float64) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := min(max(int(math.Ceil(p*float64(len(sorted))))-1, 0), len(sorted)-1)
	return sorted[idx]
}

// PercentileFloat64 returns the nearest-rank percentile p in [0, 1] from a pre-sorted slice.
func PercentileFloat64(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := min(max(int(math.Ceil(p*float64(len(sorted))))-1, 0), len(sorted)-1)
	return sorted[idx]
}

// DominantType returns the most frequent Redis/Valkey type name in types (tie-broken lexicographically).
func DominantType(types map[string]int) string {
	bestType := "unknown"
	bestCount := -1
	for typ, cnt := range types {
		if cnt > bestCount || (cnt == bestCount && typ < bestType) {
			bestType = typ
			bestCount = cnt
		}
	}
	return bestType
}

// SortPrefixes orders prefixes in place by "mem" (default), "keys", "nottl", or "idle".
func SortPrefixes(prefixes []PrefixStat, sortBy string) {
	slices.SortFunc(prefixes, func(a, b PrefixStat) int {
		var c int
		switch sortBy {
		case "keys":
			c = cmp.Or(cmp.Compare(b.EstKeys, a.EstKeys), cmp.Compare(b.EstBytes, a.EstBytes))
		case "nottl":
			c = cmp.Or(cmp.Compare(b.NoTTLKeys, a.NoTTLKeys), cmp.Compare(b.EstBytes, a.EstBytes))
		case "idle":
			c = cmp.Or(cmp.Compare(b.IdleP95Seconds, a.IdleP95Seconds), cmp.Compare(b.IdleP50Seconds, a.IdleP50Seconds), cmp.Compare(b.EstBytes, a.EstBytes))
		default:
			c = cmp.Or(cmp.Compare(b.EstBytes, a.EstBytes), cmp.Compare(b.EstKeys, a.EstKeys))
		}
		if c != 0 {
			return c
		}
		return cmp.Compare(a.Pattern, b.Pattern)
	})
}

// Pct returns (part / whole) * 100 rounded to 2 decimal places, or 0 when whole <= 0.
func Pct(part, whole int64) float64 {
	if whole <= 0 || part <= 0 {
		return 0
	}
	if part >= whole {
		return 100
	}
	return Round2(float64(part) * 100.0 / float64(whole))
}

// Round2 rounds v to 2 decimal places.
func Round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// AllocateShardQuotas distributes sampleSize (or maxFull in full-scan mode) proportionally
// across shards by estKeys, enforcing minFloor per shard without exceeding the total budget.
func AllocateShardQuotas(estKeys []int64, sampleSize int, full bool, maxFull, minFloor int64) []int64 {
	n := len(estKeys)
	if n == 0 {
		return nil
	}
	quotas := make([]int64, n)
	var totalKeys int64
	for _, k := range estKeys {
		if k > 0 {
			totalKeys += k
		}
	}

	budget := int64(sampleSize)
	if full {
		budget = maxFull
	}
	if budget <= 0 {
		return quotas
	}

	if totalKeys == 0 {
		base := max(int64(1), budget/int64(n))
		rem := budget - base*int64(n)
		for i := range n {
			quotas[i] = base
			if int64(i) < rem {
				quotas[i]++
			}
		}
		return quotas
	}

	if full && totalKeys <= maxFull {
		for i := range n {
			quotas[i] = max(estKeys[i], minFloor)
		}
		return quotas
	}

	// Effective floor cannot exceed budget / activeShards, preventing 32-shard overflow.
	active := 0
	for _, k := range estKeys {
		if k > 0 {
			active++
		}
	}
	effFloor := minFloor
	if active > 0 && effFloor*int64(active) > budget {
		effFloor = max(int64(1), budget/int64(active))
	}

	var assigned int64
	for i, k := range estKeys {
		if k <= 0 {
			continue
		}
		share := int64(math.Round(float64(budget) * (float64(k) / float64(totalKeys))))
		q := min(k, max(share, min(k, effFloor)))
		quotas[i] = q
		assigned += q
	}

	rebalanceShardQuotas(quotas, estKeys, assigned, budget)
	return quotas
}

func rebalanceShardQuotas(quotas, estKeys []int64, assigned, budget int64) {
	for assigned > budget {
		maxIdx := -1
		for i, q := range quotas {
			if q > 1 && (maxIdx < 0 || q > quotas[maxIdx]) {
				maxIdx = i
			}
		}
		if maxIdx < 0 {
			break
		}
		quotas[maxIdx]--
		assigned--
	}

	for assigned < budget {
		bestIdx := -1
		var bestGap int64
		for i, k := range estKeys {
			gap := k - quotas[i]
			if gap > bestGap {
				bestGap = gap
				bestIdx = i
			}
		}
		if bestIdx < 0 {
			break
		}
		quotas[bestIdx]++
		assigned++
	}
}
