package rdb

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
)

const (
	defaultTopN          = 50
	defaultTopKeys       = 15
	maxTopKeys           = 100
	expiringSoonWindowMs = 300 * 1000
	maxExampleKeyBytes   = 512
)

type prefixAccum struct {
	pattern          string
	topPrefix        string
	firstType        string
	firstTypeCount   int
	types            map[string]int
	keys             int64
	bytes            int64
	minKeyBytes      int64
	maxKeyBytes      int64
	noTTLKeys        int64
	expiringSoonKeys int64
	ttlCount         int64
	ttlSumSec        float64
	idle             *model.IdleReservoir
}

func (pa *prefixAccum) recordType(redisType string) {
	if pa.types != nil {
		pa.types[redisType]++
		return
	}
	if pa.firstType == "" || pa.firstType == redisType {
		pa.firstType = redisType
		pa.firstTypeCount++
		return
	}
	pa.types = make(map[string]int, 2)
	pa.types[pa.firstType] = pa.firstTypeCount
	pa.types[redisType]++
}

func (pa *prefixAccum) typeMap() map[string]int {
	if pa.types != nil {
		return pa.types
	}
	if pa.firstType == "" {
		return nil
	}
	return map[string]int{pa.firstType: pa.firstTypeCount}
}

type keyMeta struct {
	db         int
	rawKey     []byte
	redisType  string
	memBytes   int64
	elements   int64
	hasExpire  bool
	expireAtMs int64
	hasIdle    bool
	idleSec    int64
}

type aggregator struct {
	opts            Options
	explicitNow     bool
	now             time.Time
	nowMs           int64
	engine          string
	version         string
	rdbVersion      int
	dbs             map[int]*model.DBStat
	lastDB          int
	lastDBStat      *model.DBStat
	prefixes        map[string]*prefixAccum
	patternBuf      []byte
	stringCount     int
	hashCount       int
	listCount       int
	setCount        int
	zsetCount       int
	streamCount     int
	extraTypes      map[string]int
	ttlBuckets      model.TTLBuckets
	topKeys         *model.BigKeyHeap
	totalDBKeys     int64
	sampledKeys     int64
	sampledBytes    int64
	noTTLKeys       int64
	expiredSkipped  int64
	expiredIncluded int64
}

func newAggregator(opts Options, now time.Time) *aggregator {
	explicitNow := !opts.Now.IsZero()
	opts.Pattern = strings.TrimSpace(opts.Pattern)
	return &aggregator{
		opts:        opts,
		explicitNow: explicitNow,
		now:         now,
		nowMs:       now.UnixMilli(),
		engine:      "redis",
		dbs:         make(map[int]*model.DBStat),
		prefixes:    make(map[string]*prefixAccum),
		topKeys:     model.NewBigKeyHeap(opts.TopKeysN, defaultTopKeys, maxTopKeys),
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
		} else if a.version == "" {
			a.version = redact.SanitizeInline(val)
		}
	case "ctime":
		if !a.explicitNow {
			if sec, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil && sec > 0 {
				a.now = time.Unix(sec, 0).UTC()
				a.nowMs = a.now.UnixMilli()
			}
		}
	}
}

func (a *aggregator) recordKey(km keyMeta) {
	if a.opts.DB >= 0 && km.db != a.opts.DB {
		return
	}
	isExpired := km.hasExpire && km.expireAtMs > 0 && km.expireAtMs <= a.nowMs
	if isExpired {
		if !a.opts.IncludeExpired {
			a.expiredSkipped++
			return
		}
		a.expiredIncluded++
	}

	a.totalDBKeys++
	dbStat := a.dbStatFor(km.db)
	dbStat.TotalKeys++
	dbStat.EstBytes += km.memBytes
	hasTTL := km.hasExpire && (km.expireAtMs > a.nowMs || (a.opts.IncludeExpired && km.expireAtMs > 0))
	if hasTTL {
		dbStat.ExpiresKeys++
	} else {
		dbStat.NoTTLKeys++
	}

	a.patternBuf, _ = redact.AppendCollapsedKeyPattern(a.patternBuf[:0], km.rawKey)
	if a.opts.Pattern != "" && !matchGlob(a.opts.Pattern, string(km.rawKey)) && !matchGlob(a.opts.Pattern, string(a.patternBuf)) {
		return
	}

	a.sampledKeys++
	a.sampledBytes += km.memBytes
	a.recordTypeCount(km.redisType)

	pttlMs := int64(-1)
	if hasTTL {
		pttlMs = max(km.expireAtMs-a.nowMs, int64(0))
	} else {
		a.noTTLKeys++
	}
	a.ttlBuckets.Record(pttlMs)

	pa := a.prefixForBytes(a.patternBuf)
	if a.topKeys.WouldAcceptBytes(km.memBytes, km.rawKey) {
		a.topKeys.MaybeAdd(model.BigKeyCandidate{
			RawKey:   string(km.rawKey),
			Pattern:  pa.pattern,
			Type:     km.redisType,
			DB:       km.db,
			EstBytes: km.memBytes,
			Elements: km.elements,
			PTTLMs:   pttlMs,
		})
	}
	pa.keys++
	pa.bytes += km.memBytes
	pa.recordType(km.redisType)
	if km.memBytes > 0 && (pa.minKeyBytes == 0 || km.memBytes < pa.minKeyBytes) {
		pa.minKeyBytes = km.memBytes
	}
	if km.memBytes > pa.maxKeyBytes {
		pa.maxKeyBytes = km.memBytes
	}
	if pttlMs >= 0 {
		if pttlMs <= expiringSoonWindowMs {
			pa.expiringSoonKeys++
		}
		pa.ttlCount++
		pa.ttlSumSec += float64(pttlMs) / 1000.0
	} else {
		pa.noTTLKeys++
	}
	if km.hasIdle {
		pa.idle.Add(km.idleSec)
	}
}

func (a *aggregator) dbStatFor(db int) *model.DBStat {
	if a.lastDBStat != nil && a.lastDB == db {
		return a.lastDBStat
	}
	st, ok := a.dbs[db]
	if !ok {
		st = &model.DBStat{DB: db}
		a.dbs[db] = st
	}
	a.lastDB = db
	a.lastDBStat = st
	return st
}

func (a *aggregator) recordTypeCount(redisType string) {
	switch redisType {
	case "string":
		a.stringCount++
	case "hash":
		a.hashCount++
	case "list":
		a.listCount++
	case "set":
		a.setCount++
	case "zset":
		a.zsetCount++
	case "stream":
		a.streamCount++
	default:
		if a.extraTypes == nil {
			a.extraTypes = make(map[string]int, 2)
		}
		a.extraTypes[redisType]++
	}
}

func (a *aggregator) buildTypeCounts() map[string]int {
	out := make(map[string]int, 6+len(a.extraTypes))
	if a.stringCount > 0 {
		out["string"] = a.stringCount
	}
	if a.hashCount > 0 {
		out["hash"] = a.hashCount
	}
	if a.listCount > 0 {
		out["list"] = a.listCount
	}
	if a.setCount > 0 {
		out["set"] = a.setCount
	}
	if a.zsetCount > 0 {
		out["zset"] = a.zsetCount
	}
	if a.streamCount > 0 {
		out["stream"] = a.streamCount
	}
	for k, v := range a.extraTypes {
		out[k] = v
	}
	return out
}

func (a *aggregator) prefixForBytes(pattern []byte) *prefixAccum {
	pa, ok := a.prefixes[string(pattern)]
	if !ok {
		patStr := string(pattern)
		pa = &prefixAccum{
			pattern:   patStr,
			topPrefix: redact.TopPrefix(patStr, 2),
			idle:      model.NewIdleReservoir(),
		}
		a.prefixes[patStr] = pa
	}
	return pa
}

func (a *aggregator) buildReport(targetName string, elapsed time.Duration) *model.PrefixReport {
	report := &model.PrefixReport{
		Source:         "rdb",
		Target:         redact.RedactString(redact.SanitizeInline(targetName)),
		Pattern:        a.opts.Pattern,
		Engine:         a.engine,
		Version:        a.version,
		RDBVersion:     a.rdbVersion,
		Exact:          true,
		TotalDBKeys:    a.totalDBKeys,
		SampledKeys:    a.sampledKeys,
		SampledBytes:   a.sampledBytes,
		EstTotalBytes:  a.sampledBytes,
		NoTTLKeys:      a.noTTLKeys,
		NoTTLPct:       model.Pct(a.noTTLKeys, a.sampledKeys),
		DurationMillis: elapsed.Milliseconds(),
		GeneratedAt:    a.now.UTC(),
		TTLBuckets:     a.ttlBuckets,
		Databases:      a.buildDBStats(),
		Prefixes:       a.buildPrefixStats(),
		TopKeys: a.topKeys.Finalize(func(s string) string {
			return redact.RedactString(redact.SanitizeInline(s))
		}, redact.SanitizeInline),
	}
	if typeCounts := a.buildTypeCounts(); len(typeCounts) > 0 {
		report.TypeCounts = typeCounts
	}
	if a.expiredSkipped > 0 {
		report.Warnings = append(report.Warnings, formatCountWarning(a.expiredSkipped))
	}
	if a.expiredIncluded > 0 {
		report.Warnings = append(report.Warnings, formatIncludedExpiredWarning(a.expiredIncluded))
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
		p50, p95 := pa.idle.Percentiles()
		var avgTTL int64
		if pa.ttlCount > 0 {
			avgTTL = int64(math.Round(pa.ttlSumSec / float64(pa.ttlCount)))
		}
		types := pa.typeMap()
		all = append(all, model.PrefixStat{
			Pattern:          pa.pattern,
			TopPrefix:        pa.topPrefix,
			DominantType:     model.DominantType(types),
			Types:            types,
			SampledKeys:      pa.keys,
			EstKeys:          pa.keys,
			SampledBytes:     pa.bytes,
			EstBytes:         pa.bytes,
			MemorySharePct:   model.Pct(pa.bytes, a.sampledBytes),
			MinKeyBytes:      pa.minKeyBytes,
			MaxKeyBytes:      pa.maxKeyBytes,
			NoTTLKeys:        pa.noTTLKeys,
			NoTTLPct:         model.Pct(pa.noTTLKeys, pa.keys),
			ExpiringSoonKeys: pa.expiringSoonKeys,
			AvgTTLSeconds:    avgTTL,
			IdleP50Seconds:   p50,
			IdleP95Seconds:   p95,
		})
	}
	model.SortPrefixes(all, strings.ToLower(strings.TrimSpace(a.opts.SortBy)))
	topN := a.opts.TopN
	if topN <= 0 {
		topN = defaultTopN
	}
	if len(all) > topN {
		all = all[:topN]
	}
	for i := range all {
		all[i].ExampleKey = truncateExampleKey(redact.RedactString(all[i].Pattern))
	}
	return all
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
