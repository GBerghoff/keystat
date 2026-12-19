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

// PrefixReport is the unified output of live `keystat prefixes` and offline `keystat rdb`.
type PrefixReport struct {
	Source         string         `json:"source"` // "live" or "rdb"
	Target         string         `json:"target"` // redacted display URL or RDB file path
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
	ConfidencePct  float64        `json:"confidence_margin_pct,omitempty"`
	DurationMillis int64          `json:"duration_ms"`
	GeneratedAt    time.Time      `json:"generated_at"`
	TypeCounts     map[string]int `json:"type_counts,omitempty"`
	Databases      []DBStat       `json:"databases,omitempty"`
	Prefixes       []PrefixStat   `json:"prefixes"`
	Warnings       []string       `json:"warnings,omitempty"`
}
