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
	case info.Raw["redis_version"] != "":
		info.Engine = "redis"
		info.Version = info.Raw["redis_version"]
	default:
		if sn := strings.ToLower(info.Raw["server_name"]); sn != "" {
			info.Engine = sn
		}
	}
	if info.Mode == "" {
		if m := info.Raw["server_mode"]; m != "" {
			info.Mode = m
		}
	}
}

func applyInfoField(info *ServerInfo, k, v string) {
	switch k {
	case "redis_mode":
		info.Mode = v
	case "role":
		info.Role = v
	case "uptime_in_seconds":
		info.UptimeSeconds = parseInt64(v)
	case "connected_clients":
		info.ConnectedClients = parseInt64(v)
	case "blocked_clients":
		info.BlockedClients = parseInt64(v)
	case "maxclients":
		info.MaxClients = parseInt64(v)
	case "rejected_connections":
		info.RejectedConnections = parseInt64(v)
	case "used_memory":
		info.UsedMemory = parseInt64(v)
	case "used_memory_rss":
		info.UsedMemoryRSS = parseInt64(v)
	case "used_memory_peak":
		info.UsedMemoryPeak = parseInt64(v)
	case "maxmemory":
		info.MaxMemory = parseInt64(v)
	case "total_system_memory":
		info.TotalSystemMemory = parseInt64(v)
	case "maxmemory_policy":
		info.MaxMemoryPolicy = v
	case "mem_fragmentation_ratio":
		info.MemFragmentationRatio = parseFloat64(v)
	case "evicted_keys":
		info.EvictedKeys = parseInt64(v)
	case "expired_keys":
		info.ExpiredKeys = parseInt64(v)
	case "keyspace_hits":
		info.KeyspaceHits = parseInt64(v)
	case "keyspace_misses":
		info.KeyspaceMisses = parseInt64(v)
	case "instantaneous_ops_per_sec":
		info.InstantaneousOpsPerSec = parseInt64(v)
	case "instantaneous_input_kbps":
		info.InstantaneousInputKbps = parseFloat64(v)
	case "instantaneous_output_kbps":
		info.InstantaneousOutputKbps = parseFloat64(v)
	case "rdb_last_bgsave_status":
		info.RDBLastBgsaveStatus = v
	case "rdb_changes_since_last_save":
		info.RDBChangesSinceLastSave = parseInt64(v)
	case "rdb_current_bgsave_time_sec":
		info.RDBCurrentBgsaveTimeSec = parseInt64(v)
	case "aof_enabled":
		info.AOFEnabled = v == "1"
	case "aof_last_write_status":
		info.AOFLastWriteStatus = v
	case "master_host":
		info.MasterHost = v
	case "master_port":
		info.MasterPort = parseInt(v)
	case "master_link_status":
		info.MasterLinkStatus = v
	case "master_last_io_seconds_ago":
		info.MasterLastIOSecondsAgo = parseInt64(v)
	case "master_sync_in_progress":
		info.MasterSyncInProgress = v == "1"
	case "connected_slaves":
		info.ConnectedSlaves = parseInt(v)
	case "master_repl_offset":
		info.MasterReplOffset = parseInt64(v)
	case "repl_backlog_active":
		info.ReplBacklogActive = v == "1"
	case "repl_backlog_size":
		info.ReplBacklogSize = parseInt64(v)
	case "used_cpu_sys":
		info.UsedCPUSys = parseFloat64(v)
	case "used_cpu_user":
		info.UsedCPUUser = parseFloat64(v)
	case "cluster_enabled":
		info.ClusterEnabled = v == "1"
	default:
		if strings.HasPrefix(k, "db") && len(k) > 2 {
			if dbIdx, err := strconv.Atoi(k[2:]); err == nil && dbIdx >= 0 {
				info.Keyspace[dbIdx] = parseDBKeyspace(v)
			}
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
