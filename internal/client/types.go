package client

import "time"

// DBKeyspace summarizes key and expiry statistics for a single logical database.
type DBKeyspace struct {
	Keys     int64 `json:"keys"`
	Expires  int64 `json:"expires"`
	AvgTTLMs int64 `json:"avg_ttl_ms"`
}

// ServerInfo holds parsed fields from a Valkey or Redis INFO response.
type ServerInfo struct {
	Engine                   string             `json:"engine,omitempty"`
	Version                  string             `json:"version,omitempty"`
	Mode                     string             `json:"mode,omitempty"`
	Role                     string             `json:"role,omitempty"`
	UptimeSeconds            int64              `json:"uptime_seconds,omitempty"`
	ConnectedClients         int64              `json:"connected_clients"`
	BlockedClients           int64              `json:"blocked_clients"`
	MaxClients               int64              `json:"max_clients,omitempty"`
	RejectedConnections      int64              `json:"rejected_connections"`
	UsedMemory               int64              `json:"used_memory"`
	UsedMemoryRSS            int64              `json:"used_memory_rss"`
	UsedMemoryPeak           int64              `json:"used_memory_peak"`
	MaxMemory                int64              `json:"max_memory"`
	TotalSystemMemory        int64              `json:"total_system_memory,omitempty"`
	MaxMemoryPolicy          string             `json:"maxmemory_policy,omitempty"`
	MemFragmentationRatio    float64            `json:"mem_fragmentation_ratio"`
	EvictedKeys              int64              `json:"evicted_keys"`
	ExpiredKeys              int64              `json:"expired_keys"`
	KeyspaceHits             int64              `json:"keyspace_hits"`
	KeyspaceMisses           int64              `json:"keyspace_misses"`
	HitRatePct               float64            `json:"hit_rate_pct"`
	InstantaneousOpsPerSec   int64              `json:"instantaneous_ops_per_sec"`
	InstantaneousInputKbps   float64            `json:"instantaneous_input_kbps"`
	InstantaneousOutputKbps  float64            `json:"instantaneous_output_kbps"`
	TotalCommandsProcessed   int64              `json:"total_commands_processed,omitempty"`
	TotalConnectionsReceived int64              `json:"total_connections_received,omitempty"`
	TotalNetInputBytes       int64              `json:"total_net_input_bytes,omitempty"`
	TotalNetOutputBytes      int64              `json:"total_net_output_bytes,omitempty"`
	RDBLastBgsaveStatus      string             `json:"rdb_last_bgsave_status,omitempty"`
	RDBChangesSinceLastSave  int64              `json:"rdb_changes_since_last_save"`
	RDBCurrentBgsaveTimeSec  int64              `json:"rdb_current_bgsave_time_sec"`
	RDBBgsaveInProgress      bool               `json:"rdb_bgsave_in_progress,omitempty"`
	AOFEnabled               bool               `json:"aof_enabled"`
	AOFLastWriteStatus       string             `json:"aof_last_write_status,omitempty"`
	AOFLastBgrewriteStatus   string             `json:"aof_last_bgrewrite_status,omitempty"`
	AOFRewriteInProgress     bool               `json:"aof_rewrite_in_progress,omitempty"`
	AOFCurrentRewriteTimeSec int64              `json:"aof_current_rewrite_time_sec,omitempty"`
	LatestForkUsec           int64              `json:"latest_fork_usec,omitempty"`
	MasterHost               string             `json:"master_host,omitempty"`
	MasterPort               int                `json:"master_port,omitempty"`
	MasterLinkStatus         string             `json:"master_link_status,omitempty"`
	MasterLastIOSecondsAgo   int64              `json:"master_last_io_seconds_ago,omitempty"`
	MasterSyncInProgress     bool               `json:"master_sync_in_progress,omitempty"`
	ConnectedSlaves          int                `json:"connected_slaves"`
	MasterReplOffset         int64              `json:"master_repl_offset,omitempty"`
	SlaveReplOffset          int64              `json:"slave_repl_offset,omitempty"`
	SyncFull                 int64              `json:"sync_full,omitempty"`
	SyncPartialErr           int64              `json:"sync_partial_err,omitempty"`
	ReplBacklogActive        bool               `json:"repl_backlog_active,omitempty"`
	ReplBacklogSize          int64              `json:"repl_backlog_size,omitempty"`
	UsedCPUSys               float64            `json:"used_cpu_sys"`
	UsedCPUUser              float64            `json:"used_cpu_user"`
	PubSubChannels           int64              `json:"pubsub_channels,omitempty"`
	PubSubPatterns           int64              `json:"pubsub_patterns,omitempty"`
	PubSubShardChannels      int64              `json:"pubsub_shard_channels,omitempty"`
	ClusterEnabled           bool               `json:"cluster_enabled"`
	Keyspace                 map[int]DBKeyspace `json:"keyspace,omitempty"`
	Raw                      map[string]string  `json:"-"`
}

// TotalKeys sums keys across all logical databases reported in Keyspace.
func (s ServerInfo) TotalKeys() int64 {
	var total int64
	for _, db := range s.Keyspace {
		total += db.Keys
	}
	return total
}

// SlotRange represents an inclusive cluster hash slot range [Start, End].
type SlotRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// NodeSnapshot captures live health, role, slot ownership, and INFO metrics for one node.
type NodeSnapshot struct {
	ID            string      `json:"id,omitempty"`
	Addr          string      `json:"addr"`
	Role          string      `json:"role"`
	MasterID      string      `json:"master_id,omitempty"`
	ShardIndex    int         `json:"shard_index"`
	Slots         []SlotRange `json:"slots,omitempty"`
	SlotCount     int         `json:"slot_count,omitempty"`
	LinkState     string      `json:"link_state,omitempty"`
	PingRTTMillis float64     `json:"ping_rtt_ms"`
	TotalKeys     int64       `json:"total_keys"`
	Info          ServerInfo  `json:"info"`
	Err           string      `json:"error,omitempty"`
	rawErr        error
}

// Topology describes the discovered standalone, sentinel, or cluster deployment.
type Topology struct {
	Mode            string         `json:"mode"`
	ClusterState    string         `json:"cluster_state,omitempty"`
	SlotsAssigned   int            `json:"slots_assigned,omitempty"`
	SlotsOk         int            `json:"slots_ok,omitempty"`
	SlotsPFail      int            `json:"slots_pfail,omitempty"`
	SlotsFail       int            `json:"slots_fail,omitempty"`
	KnownNodes      int            `json:"known_nodes,omitempty"`
	ClusterSize     int            `json:"cluster_size,omitempty"`
	UnassignedSlots int            `json:"unassigned_slots,omitempty"`
	MigratingSlots  int            `json:"migrating_slots,omitempty"`
	ImportingSlots  int            `json:"importing_slots,omitempty"`
	Nodes           []NodeSnapshot `json:"nodes"`
}

// HasClusterSlots reports whether t represents a cluster deployment or carries slot assignments.
func (t *Topology) HasClusterSlots() bool {
	if t == nil {
		return false
	}
	if t.Mode == "cluster" || t.SlotsAssigned > 0 {
		return true
	}
	for _, n := range t.Nodes {
		if n.SlotCount > 0 || len(n.Slots) > 0 {
			return true
		}
	}
	return false
}

// PrimaryAddrs returns the addresses of all reachable primary nodes in t.
func (t *Topology) PrimaryAddrs() []string {
	if t == nil {
		return nil
	}
	var addrs []string
	for _, n := range t.Nodes {
		if n.Role == "primary" && n.Err == "" {
			addrs = append(addrs, n.Addr)
		}
	}
	return addrs
}

// ScanTarget identifies the chosen endpoint and baseline metrics for scanning one shard.
type ScanTarget struct {
	ShardIndex     int           `json:"shard_index"`
	Addr           string        `json:"addr"`
	IsReplica      bool          `json:"is_replica"`
	PrimaryAddr    string        `json:"primary_addr"`
	DB             int           `json:"db"`
	EstDBKeys      int64         `json:"est_db_keys"`
	BaselineRTT    time.Duration `json:"baseline_rtt"`
	Engine         string        `json:"engine,omitempty"`
	Version        string        `json:"version,omitempty"`
	OtherDBSummary string        `json:"other_db_summary,omitempty"`
}

// SlowlogEntry represents a single redacted entry returned by SLOWLOG GET.
type SlowlogEntry struct {
	Node       string    `json:"node"`
	ID         int64     `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	DurationUs int64     `json:"duration_us"`
	Args       []string  `json:"args"`
	ClientAddr string    `json:"client_addr,omitempty"`
	ClientName string    `json:"client_name,omitempty"`
}

// LatencyEvent represents an entry returned by LATENCY LATEST.
type LatencyEvent struct {
	Node      string    `json:"node"`
	Event     string    `json:"event"`
	Timestamp time.Time `json:"timestamp"`
	LatestMs  int64     `json:"latest_ms"`
	MaxMs     int64     `json:"max_ms"`
}

// ClientConn describes an active client connection from CLIENT LIST.
type ClientConn struct {
	Node      string `json:"node"`
	ID        string `json:"id"`
	Addr      string `json:"addr"`
	Name      string `json:"name,omitempty"`
	User      string `json:"user,omitempty"`
	DB        int    `json:"db"`
	AgeSec    int64  `json:"age_sec"`
	IdleSec   int64  `json:"idle_sec"`
	Flags     string `json:"flags,omitempty"`
	Cmd       string `json:"cmd,omitempty"`
	QBufBytes int64  `json:"qbuf_bytes"`
	OMemBytes int64  `json:"omem_bytes"`
	Sub       int64  `json:"sub,omitempty"`
	PSub      int64  `json:"psub,omitempty"`
	SSub      int64  `json:"ssub,omitempty"`
}

// ModuleInfo describes a loaded Valkey or Redis module from MODULE LIST.
type ModuleInfo struct {
	Node    string `json:"node"`
	Name    string `json:"name"`
	Version int64  `json:"version"`
	Path    string `json:"path,omitempty"`
}

// StreamConsumerInfo summarizes unacknowledged pending messages and idle duration for one consumer.
type StreamConsumerInfo struct {
	Name    string `json:"name"`
	Pending int64  `json:"pending"`
	IdleMs  int64  `json:"idle_ms,omitempty"`
}

// StreamGroupInfo captures consumer group backlog and lag details for a stream.
type StreamGroupInfo struct {
	Name             string               `json:"name"`
	Consumers        int64                `json:"consumers"`
	Pending          int64                `json:"pending"`
	Lag              int64                `json:"lag"`
	LagUnknown       bool                 `json:"lag_unknown,omitempty"`
	LastDeliveredID  string               `json:"last_delivered_id,omitempty"`
	EntriesRead      int64                `json:"entries_read,omitempty"`
	PendingMinID     string               `json:"pending_min_id,omitempty"`
	PendingMaxID     string               `json:"pending_max_id,omitempty"`
	PendingConsumers []StreamConsumerInfo `json:"pending_consumers,omitempty"`
}

// StreamInfo summarizes metadata and consumer groups for a single stream key.
type StreamInfo struct {
	Node            string            `json:"node"`
	Key             string            `json:"key"`
	Length          int64             `json:"length"`
	GroupsCount     int64             `json:"groups_count"`
	LastGeneratedID string            `json:"last_generated_id,omitempty"`
	FirstEntryID    string            `json:"first_entry_id,omitempty"`
	LastEntryID     string            `json:"last_entry_id,omitempty"`
	RadixTreeKeys   int64             `json:"radix_tree_keys,omitempty"`
	RadixTreeNodes  int64             `json:"radix_tree_nodes,omitempty"`
	TotalPending    int64             `json:"total_pending"`
	MaxLag          int64             `json:"max_lag"`
	MaxLagUnknown   bool              `json:"max_lag_unknown,omitempty"`
	Groups          []StreamGroupInfo `json:"groups,omitempty"`
}

// HashField holds a single sampled field-value pair from a hash key.
type HashField struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// ZSetMember holds a sampled sorted set member and its score.
type ZSetMember struct {
	Member string  `json:"member"`
	Score  float64 `json:"score"`
}

// StreamEntry holds a sampled stream entry ID and its redacted fields.
type StreamEntry struct {
	ID     string            `json:"id"`
	Fields map[string]string `json:"fields"`
}

// KeyInspection contains bounded metadata and value previews for a single key.
type KeyInspection struct {
	Key           string            `json:"key"`
	Exists        bool              `json:"exists"`
	Type          string            `json:"type"`
	Encoding      string            `json:"encoding,omitempty"`
	PTTLMs        int64             `json:"pttl_ms"`
	MemoryBytes   int64             `json:"memory_bytes,omitempty"`
	IdleSeconds   int64             `json:"idle_seconds,omitempty"`
	IdleUnknown   bool              `json:"idle_unknown,omitempty"`
	Length        int64             `json:"length"`
	LengthUnknown bool              `json:"length_unknown,omitempty"`
	Truncated     bool              `json:"truncated,omitempty"`
	IsBinary      bool              `json:"is_binary,omitempty"`
	IsVector      bool              `json:"is_vector,omitempty"`
	VectorDims    int               `json:"vector_dims,omitempty"`
	StringPreview string            `json:"string_preview,omitempty"`
	JSONKeys      []string          `json:"json_keys,omitempty"`
	HashFields    []HashField       `json:"hash_fields,omitempty"`
	ListItems     []string          `json:"list_items,omitempty"`
	SetMembers    []string          `json:"set_members,omitempty"`
	ZSetMembers   []ZSetMember      `json:"zset_members,omitempty"`
	StreamEntries []StreamEntry     `json:"stream_entries,omitempty"`
	StreamGroups  []StreamGroupInfo `json:"stream_groups,omitempty"`
	Warnings      []string          `json:"warnings,omitempty"`
}
