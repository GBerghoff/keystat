// Package model defines shared keyspace prefix, memory, and TTL report types
// produced by both live keyspace scanning and offline RDB snapshot analysis.
package model

import "time"

// PrefixStat aggregates key count, memory usage, type distribution, TTL coverage,
// and idle-time percentiles for one collapsed key pattern (e.g. `sess:v2:<uuid>`).
type PrefixStat struct {
	Pattern          string         `json:"pattern"`
	TopPrefix        string         `json:"top_prefix"`
	DominantType     string         `json:"type"`
	Types            map[string]int `json:"types,omitempty"`
	SampledKeys      int64          `json:"sampled_keys"`
	EstKeys          int64          `json:"est_keys"`
	SampledBytes     int64          `json:"sampled_bytes"`
	EstBytes         int64          `json:"est_bytes"`
	MemorySharePct   float64        `json:"memory_share_pct"`
	MinKeyBytes      int64          `json:"min_key_bytes,omitempty"`
	MaxKeyBytes      int64          `json:"max_key_bytes"`
	ExampleKey       string         `json:"example_key,omitempty"`
	NoTTLKeys        int64          `json:"no_ttl_keys"`
	NoTTLPct         float64        `json:"no_ttl_pct"`
	ExpiringSoonKeys int64          `json:"expiring_soon_keys,omitempty"`
	AvgTTLSeconds    int64          `json:"avg_ttl_seconds,omitempty"`
	IdleP50Seconds   int64          `json:"idle_p50_seconds,omitempty"`
	IdleP95Seconds   int64          `json:"idle_p95_seconds,omitempty"`
}

// DBStat summarizes key count, expiry count, and estimated bytes for one logical database.
type DBStat struct {
	DB          int   `json:"db"`
	TotalKeys   int64 `json:"total_keys"`
	ExpiresKeys int64 `json:"expires_keys"`
	NoTTLKeys   int64 `json:"no_ttl_keys"`
	EstBytes    int64 `json:"est_bytes"`
}

// BigKey identifies an individual high-memory outlier key discovered during
// live keyspace sampling or offline RDB streaming.
type BigKey struct {
	Key      string `json:"key"`
	Pattern  string `json:"pattern"`
	Type     string `json:"type"`
	DB       int    `json:"db"`
	EstBytes int64  `json:"est_bytes"`
	Elements int64  `json:"elements,omitempty"`
	PTTLMs   int64  `json:"pttl_ms"`
}

// TTLBuckets groups sampled or exact key expiry horizons into six operational buckets
// to surface missing-TTL leaks and synchronized cache expiration stampede cliffs.
type TTLBuckets struct {
	NoTTL    int64 `json:"no_ttl"`
	Under5m  int64 `json:"under_5m"`
	Under1h  int64 `json:"5m_to_1h"`
	Under24h int64 `json:"1h_to_24h"`
	Under7d  int64 `json:"1d_to_7d"`
	Over7d   int64 `json:"over_7d"`
}

// HasExpiring reports whether any key in the distribution has a positive TTL.
func (b TTLBuckets) HasExpiring() bool {
	return b.Under5m > 0 || b.Under1h > 0 || b.Under24h > 0 || b.Under7d > 0 || b.Over7d > 0
}

// Total returns the total number of keys counted across all six TTL buckets.
func (b TTLBuckets) Total() int64 {
	return b.NoTTL + b.Under5m + b.Under1h + b.Under24h + b.Under7d + b.Over7d
}

// PrefixReport is the unified output of live `keystat prefixes` and offline `keystat rdb`.
type PrefixReport struct {
	Source         string         `json:"source"` // "live" or "rdb"
	Target         string         `json:"target"` // redacted display URL or RDB file path
	Pattern        string         `json:"pattern,omitempty"`
	Engine         string         `json:"engine,omitempty"`
	Version        string         `json:"version,omitempty"`
	RDBVersion     int            `json:"rdb_version,omitempty"`
	Exact          bool           `json:"exact"` // true for RDB or full scan, false for sampled scan
	UsedReplica    bool           `json:"used_replica,omitempty"`
	ScannedNodes   []string       `json:"scanned_nodes,omitempty"`
	TotalDBKeys    int64          `json:"total_db_keys"`
	SampledKeys    int64          `json:"sampled_keys"`
	SampledBytes   int64          `json:"sampled_bytes"`
	EstTotalBytes  int64          `json:"est_total_bytes"`
	NoTTLKeys      int64          `json:"no_ttl_keys"`
	NoTTLPct       float64        `json:"no_ttl_pct"`
	ConfidencePct  float64        `json:"key_share_margin_pct,omitempty"`
	DurationMillis int64          `json:"duration_ms"`
	GeneratedAt    time.Time      `json:"generated_at"`
	TypeCounts     map[string]int `json:"type_counts,omitempty"`
	TTLBuckets     TTLBuckets     `json:"ttl_buckets"`
	Databases      []DBStat       `json:"databases,omitempty"`
	Prefixes       []PrefixStat   `json:"prefixes"`
	TopKeys        []BigKey       `json:"top_keys,omitempty"`
	Warnings       []string       `json:"warnings,omitempty"`
}
