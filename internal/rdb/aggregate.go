package rdb

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
)

const (
	defaultTopN          = 50
	expiringSoonWindowMs = 300 * 1000
	maxIdleSamples       = 512
	maxExampleKeyBytes   = 512
	reservoirSeed        = 0x9e3779b97f4a7c15
)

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
	slices.Sort(ir.samples)
	return nearestRank(ir.samples, 0.50), nearestRank(ir.samples, 0.95)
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

type prefixAccum struct {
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

type keyMeta struct {
	db         int
	rawKey     string
	redisType  string
	memBytes   int64
	hasExpire  bool
	expireAtMs int64
	hasIdle    bool
	idleSec    int64
}

type aggregator struct {
	opts           Options
	now            time.Time
	nowMs          int64
	engine         string
	version        string
	rdbVersion     int
	dbs            map[int]*model.DBStat
	prefixes       map[string]*prefixAccum
	typeCounts     map[string]int
	totalDBKeys    int64
	sampledKeys    int64
	sampledBytes   int64
	noTTLKeys      int64
	expiredSkipped int64
}

func newAggregator(opts Options, now time.Time) *aggregator {
	return &aggregator{
		opts:       opts,
		now:        now,
		nowMs:      now.UnixMilli(),
		engine:     "redis",
		dbs:        make(map[int]*model.DBStat),
		prefixes:   make(map[string]*prefixAccum),
		typeCounts: make(map[string]int),
	}
}

func (a *aggregator) recordAux(key, val string) {
	switch key {
	case "valkey-ver":
		a.engine = "valkey"
		a.version = redact.SanitizeInline(val)
	case "redis-ver":
		if a.engine != "valkey" {
			a.engine = "redis"
			a.version = redact.SanitizeInline(val)
		}
	}
}

func (a *aggregator) recordKey(km keyMeta) {
	if a.opts.DB >= 0 && km.db != a.opts.DB {
		return
	}
	if km.hasExpire && km.expireAtMs > 0 && km.expireAtMs <= a.nowMs {
		a.expiredSkipped++
		return
	}

	a.totalDBKeys++
	dbStat := a.dbStatFor(km.db)
	dbStat.TotalKeys++
	dbStat.EstBytes += km.memBytes
	hasActiveTTL := km.hasExpire && km.expireAtMs > a.nowMs
	if hasActiveTTL {
		dbStat.ExpiresKeys++
	} else {
		dbStat.NoTTLKeys++
	}

	pattern, collapsed := redact.CollapseKeyPattern(km.rawKey)
	if a.opts.Pattern != "" && !matchGlob(a.opts.Pattern, km.rawKey) && !matchGlob(a.opts.Pattern, pattern) {
		return
	}

	a.sampledKeys++
	a.sampledBytes += km.memBytes
	a.typeCounts[km.redisType]++
	if !hasActiveTTL {
		a.noTTLKeys++
	}

	pa := a.prefixFor(pattern)
	pa.keys++
	pa.bytes += km.memBytes
	pa.types[km.redisType]++
	if km.memBytes > pa.maxKeyBytes || pa.exampleKey == "" {
		pa.maxKeyBytes = km.memBytes
		pa.exampleKey = safeExampleKey(km.rawKey, pattern, collapsed)
	}
	if hasActiveTTL {
		remMs := km.expireAtMs - a.nowMs
		if remMs <= expiringSoonWindowMs {
			pa.expiringSoonKeys++
		}
		pa.ttlCount++
		pa.ttlSumSec += float64(remMs) / 1000.0
	} else {
		pa.noTTLKeys++
	}
	if km.hasIdle {
		pa.idle.add(km.idleSec)
	}
}

func (a *aggregator) dbStatFor(db int) *model.DBStat {
	st, ok := a.dbs[db]
	if !ok {
		st = &model.DBStat{DB: db}
		a.dbs[db] = st
	}
	return st
}

func (a *aggregator) prefixFor(pattern string) *prefixAccum {
	pa, ok := a.prefixes[pattern]
	if !ok {
		pa = &prefixAccum{
			pattern:   pattern,
			topPrefix: redact.TopPrefix(pattern, 2),
			types:     make(map[string]int, 2),
		}
		a.prefixes[pattern] = pa
	}
	return pa
}

func (a *aggregator) buildReport(targetName string, elapsed time.Duration) *model.PrefixReport {
	report := &model.PrefixReport{
		Source:         "rdb",
		Target:         redact.RedactString(redact.SanitizeInline(targetName)),
		Engine:         a.engine,
		Version:        a.version,
		RDBVersion:     a.rdbVersion,
		Exact:          true,
		TotalDBKeys:    a.totalDBKeys,
		SampledKeys:    a.sampledKeys,
		SampledBytes:   a.sampledBytes,
		EstTotalBytes:  a.sampledBytes,
		NoTTLKeys:      a.noTTLKeys,
		NoTTLPct:       pct(a.noTTLKeys, a.sampledKeys),
		DurationMillis: elapsed.Milliseconds(),
		GeneratedAt:    a.now.UTC(),
		Databases:      a.buildDBStats(),
		Prefixes:       a.buildPrefixStats(),
	}
	if len(a.typeCounts) > 0 {
		report.TypeCounts = a.typeCounts
	}
	if a.expiredSkipped > 0 {
		report.Warnings = append(report.Warnings, formatCountWarning(a.expiredSkipped))
	}
	return report
}

func (a *aggregator) buildDBStats() []model.DBStat {
	if len(a.dbs) == 0 {
		return nil
	}
	out := make([]model.DBStat, 0, len(a.dbs))
	for _, st := range a.dbs {
		out = append(out, *st)
	}
	slices.SortFunc(out, func(x, y model.DBStat) int {
		return cmp.Compare(x.DB, y.DB)
	})
	return out
}

func (a *aggregator) buildPrefixStats() []model.PrefixStat {
	all := make([]model.PrefixStat, 0, len(a.prefixes))
	for _, pa := range a.prefixes {
		p50, p95 := pa.idle.percentiles()
		var avgTTL int64
		if pa.ttlCount > 0 {
			avgTTL = int64(math.Round(pa.ttlSumSec / float64(pa.ttlCount)))
		}
		all = append(all, model.PrefixStat{
			Pattern:          pa.pattern,
			TopPrefix:        pa.topPrefix,
			DominantType:     dominantType(pa.types),
			Types:            pa.types,
			SampledKeys:      pa.keys,
			EstKeys:          pa.keys,
			SampledBytes:     pa.bytes,
			EstBytes:         pa.bytes,
			MemorySharePct:   pct(pa.bytes, a.sampledBytes),
			MaxKeyBytes:      pa.maxKeyBytes,
			ExampleKey:       pa.exampleKey,
			NoTTLKeys:        pa.noTTLKeys,
			NoTTLPct:         pct(pa.noTTLKeys, pa.keys),
			ExpiringSoonKeys: pa.expiringSoonKeys,
			AvgTTLSeconds:    avgTTL,
			IdleP50Seconds:   p50,
			IdleP95Seconds:   p95,
		})
	}
	sortPrefixes(all, a.opts.SortBy)
	topN := a.opts.TopN
	if topN <= 0 {
		topN = defaultTopN
	}
	if len(all) > topN {
		all = all[:topN]
	}
	return all
}

func dominantType(counts map[string]int) string {
	var best string
	var bestCount int
	for t, c := range counts {
		if c > bestCount || (c == bestCount && (best == "" || t < best)) {
			best = t
			bestCount = c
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
	var out string
	if collapsed {
		out = redact.RedactString(pattern)
	} else {
		out = redact.RedactString(redact.SanitizeInline(rawKey))
	}
	return truncateExampleKey(out)
}

func truncateExampleKey(s string) string {
	if len(s) <= maxExampleKeyBytes {
		return s
	}
	end := maxExampleKeyBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func pct(part, total int64) float64 {
	if total <= 0 || part <= 0 {
		return 0
	}
	return math.Round(float64(part)*10000/float64(total)) / 100
}

// matchGlob matches pattern (supporting '*' and '?') against s.
func matchGlob(pattern, s string) bool {
	p := []rune(pattern)
	t := []rune(s)
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			starIdx = pi
			matchIdx = ti
			pi++
		case starIdx != -1:
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
