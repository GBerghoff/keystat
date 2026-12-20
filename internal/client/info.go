package client

import (
	"strconv"
	"strings"
)

// ParseInfo parses a Valkey or Redis INFO payload into structured metrics and raw key-value fields.
func ParseInfo(raw string) ServerInfo {
	info := ServerInfo{
		Keyspace: make(map[int]DBKeyspace),
		Raw:      make(map[string]string),
	}

	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		info.Raw[k] = v
		applyInfoField(&info, k, v)
	}

	detectEngine(&info)
	if total := info.KeyspaceHits + info.KeyspaceMisses; total > 0 {
		info.HitRatePct = float64(info.KeyspaceHits) * 100.0 / float64(total)
	}
	return info
}

func detectEngine(info *ServerInfo) {
	switch {
	case info.Raw["valkey_version"] != "":
		info.Engine = "valkey"
		info.Version = info.Raw["valkey_version"]
	case info.Raw["dragonfly_version"] != "":
		info.Engine = "dragonfly"
		info.Version = info.Raw["dragonfly_version"]
	case info.Raw["kvrocks_version"] != "":
		info.Engine = "kvrocks"
		info.Version = info.Raw["kvrocks_version"]
	case strings.TrimSpace(info.Raw["server_name"]) != "":
		info.Engine = strings.ToLower(strings.TrimSpace(info.Raw["server_name"]))
		info.Version = info.Raw["redis_version"]
	case info.Raw["redis_version"] != "":
		info.Engine = "redis"
		info.Version = info.Raw["redis_version"]
	}
	if info.Mode == "" {
		if m := info.Raw["server_mode"]; m != "" {
			info.Mode = m
		}
	}
}

var infoFieldSetters = map[string]func(*ServerInfo, string){
	"redis_mode":                   func(i *ServerInfo, v string) { i.Mode = v },
	"role":                         func(i *ServerInfo, v string) { i.Role = v },
	"uptime_in_seconds":            func(i *ServerInfo, v string) { i.UptimeSeconds = parseInt64(v) },
	"connected_clients":            func(i *ServerInfo, v string) { i.ConnectedClients = parseInt64(v) },
	"blocked_clients":              func(i *ServerInfo, v string) { i.BlockedClients = parseInt64(v) },
	"maxclients":                   func(i *ServerInfo, v string) { i.MaxClients = parseInt64(v) },
	"rejected_connections":         func(i *ServerInfo, v string) { i.RejectedConnections = parseInt64(v) },
	"used_memory":                  func(i *ServerInfo, v string) { i.UsedMemory = parseInt64(v) },
	"used_memory_rss":              func(i *ServerInfo, v string) { i.UsedMemoryRSS = parseInt64(v) },
	"used_memory_peak":             func(i *ServerInfo, v string) { i.UsedMemoryPeak = parseInt64(v) },
	"maxmemory":                    func(i *ServerInfo, v string) { i.MaxMemory = parseInt64(v) },
	"total_system_memory":          func(i *ServerInfo, v string) { i.TotalSystemMemory = parseInt64(v) },
	"maxmemory_policy":             func(i *ServerInfo, v string) { i.MaxMemoryPolicy = v },
	"mem_fragmentation_ratio":      func(i *ServerInfo, v string) { i.MemFragmentationRatio = parseFloat64(v) },
	"evicted_keys":                 func(i *ServerInfo, v string) { i.EvictedKeys = parseInt64(v) },
	"expired_keys":                 func(i *ServerInfo, v string) { i.ExpiredKeys = parseInt64(v) },
	"keyspace_hits":                func(i *ServerInfo, v string) { i.KeyspaceHits = parseInt64(v) },
	"keyspace_misses":              func(i *ServerInfo, v string) { i.KeyspaceMisses = parseInt64(v) },
	"instantaneous_ops_per_sec":    func(i *ServerInfo, v string) { i.InstantaneousOpsPerSec = parseInt64(v) },
	"instantaneous_input_kbps":     func(i *ServerInfo, v string) { i.InstantaneousInputKbps = parseFloat64(v) },
	"instantaneous_output_kbps":    func(i *ServerInfo, v string) { i.InstantaneousOutputKbps = parseFloat64(v) },
	"total_commands_processed":     func(i *ServerInfo, v string) { i.TotalCommandsProcessed = parseInt64(v) },
	"total_connections_received":   func(i *ServerInfo, v string) { i.TotalConnectionsReceived = parseInt64(v) },
	"total_net_input_bytes":        func(i *ServerInfo, v string) { i.TotalNetInputBytes = parseInt64(v) },
	"total_net_output_bytes":       func(i *ServerInfo, v string) { i.TotalNetOutputBytes = parseInt64(v) },
	"rdb_last_bgsave_status":       func(i *ServerInfo, v string) { i.RDBLastBgsaveStatus = v },
	"rdb_changes_since_last_save":  func(i *ServerInfo, v string) { i.RDBChangesSinceLastSave = parseInt64(v) },
	"rdb_current_bgsave_time_sec":  func(i *ServerInfo, v string) { i.RDBCurrentBgsaveTimeSec = parseInt64(v) },
	"rdb_bgsave_in_progress":       func(i *ServerInfo, v string) { i.RDBBgsaveInProgress = v == "1" },
	"aof_enabled":                  func(i *ServerInfo, v string) { i.AOFEnabled = v == "1" },
	"aof_last_write_status":        func(i *ServerInfo, v string) { i.AOFLastWriteStatus = v },
	"aof_last_bgrewrite_status":    func(i *ServerInfo, v string) { i.AOFLastBgrewriteStatus = v },
	"aof_rewrite_in_progress":      func(i *ServerInfo, v string) { i.AOFRewriteInProgress = v == "1" },
	"aof_current_rewrite_time_sec": func(i *ServerInfo, v string) { i.AOFCurrentRewriteTimeSec = parseInt64(v) },
	"latest_fork_usec":             func(i *ServerInfo, v string) { i.LatestForkUsec = parseInt64(v) },
	"master_host":                  func(i *ServerInfo, v string) { i.MasterHost = v },
	"master_port":                  func(i *ServerInfo, v string) { i.MasterPort = parseInt(v) },
	"master_link_status":           func(i *ServerInfo, v string) { i.MasterLinkStatus = v },
	"master_last_io_seconds_ago":   func(i *ServerInfo, v string) { i.MasterLastIOSecondsAgo = parseInt64(v) },
	"master_sync_in_progress":      func(i *ServerInfo, v string) { i.MasterSyncInProgress = v == "1" },
	"connected_slaves":             func(i *ServerInfo, v string) { i.ConnectedSlaves = parseInt(v) },
	"master_repl_offset":           func(i *ServerInfo, v string) { i.MasterReplOffset = parseInt64(v) },
	"slave_repl_offset":            func(i *ServerInfo, v string) { i.SlaveReplOffset = parseInt64(v) },
	"sync_full":                    func(i *ServerInfo, v string) { i.SyncFull = parseInt64(v) },
	"sync_partial_err":             func(i *ServerInfo, v string) { i.SyncPartialErr = parseInt64(v) },
	"repl_backlog_active":          func(i *ServerInfo, v string) { i.ReplBacklogActive = v == "1" },
	"repl_backlog_size":            func(i *ServerInfo, v string) { i.ReplBacklogSize = parseInt64(v) },
	"used_cpu_sys":                 func(i *ServerInfo, v string) { i.UsedCPUSys = parseFloat64(v) },
	"used_cpu_user":                func(i *ServerInfo, v string) { i.UsedCPUUser = parseFloat64(v) },
	"pubsub_channels":              func(i *ServerInfo, v string) { i.PubSubChannels = parseInt64(v) },
	"pubsub_patterns":              func(i *ServerInfo, v string) { i.PubSubPatterns = parseInt64(v) },
	"pubsub_shardchannels":         func(i *ServerInfo, v string) { i.PubSubShardChannels = parseInt64(v) },
	"cluster_enabled":              func(i *ServerInfo, v string) { i.ClusterEnabled = v == "1" },
}

func applyInfoField(info *ServerInfo, k, v string) {
	if fn, ok := infoFieldSetters[k]; ok {
		fn(info, v)
		return
	}
	if strings.HasPrefix(k, "db") && len(k) > 2 {
		if dbIdx, err := strconv.Atoi(k[2:]); err == nil && dbIdx >= 0 {
			info.Keyspace[dbIdx] = parseDBKeyspace(v)
		}
	}
}

func parseDBKeyspace(v string) DBKeyspace {
	var ks DBKeyspace
	for part := range strings.SplitSeq(v, ",") {
		pk, pv, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(pk) {
		case "keys":
			ks.Keys = parseInt64(pv)
		case "expires":
			ks.Expires = parseInt64(pv)
		case "avg_ttl":
			ks.AvgTTLMs = parseInt64(pv)
		}
	}
	return ks
}

func parseInt(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}

func parseInt64(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func parseFloat64(s string) float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0
	}
	return f
}
