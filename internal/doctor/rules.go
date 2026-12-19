package doctor

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/model"
)

const (
	mib = 1 << 20

	skewMinMemBytes  = 32 * mib
	skewMinKeys      = 1000
	skewMinOpsPerSec = 500

	swapMinUsedBytes = 32 * mib
	fragMinUsedBytes = 64 * mib
	clientOMemLimit  = 32 * mib

	slowDangerousUs  = 50_000
	latencySpikeMs   = 100
	replLagWarnSec   = 15
	noTTLMinEstKeys  = 100
	noTTLMinSharePct = 35.0
	noTTLMinPct      = 95.0
)

func evaluateRules(in diagnosticInput) []Finding {
	findings := make([]Finding, 0, 8)
	if in.topo != nil {
		findings = append(findings, checkClusterState(in.topo)...)
		findings = append(findings, checkUnreachableNodes(in.topo)...)
		findings = append(findings, checkSlotMigrations(in.topo)...)
		findings = append(findings, checkShardSkew(in.topo)...)
		findings = append(findings, checkMemoryPressure(in.topo, in.cfg)...)
		findings = append(findings, checkUnboundedMaxMemory(in.topo)...)
		findings = append(findings, checkMemoryFragmentation(in.topo)...)
		findings = append(findings, checkPersistence(in.topo, in.cfg)...)
		findings = append(findings, checkReplication(in.topo)...)
		findings = append(findings, checkClientConnections(in.topo, in.clients)...)
	}
	findings = append(findings, checkSlowlogAndLatency(in.slowlog, in.latency)...)
	findings = append(findings, checkMissingTTLDominantPrefix(in.prefixRep)...)
	findings = append(findings, checkUnprotectedDefaultUser(in.target, in.acls)...)
	return findings
}

func checkClusterState(topo *client.Topology) []Finding {
	if topo.Mode != "cluster" {
		return nil
	}
	if topo.ClusterState != "fail" && topo.SlotsFail <= 0 && topo.UnassignedSlots <= 0 {
		return nil
	}
	var affected []string
	for _, n := range topo.Nodes {
		if n.Err != "" || n.LinkState == "disconnected" || n.LinkState == "fail" {
			affected = append(affected, n.Addr)
		}
	}
	return []Finding{{
		Code:     "CLUSTER_STATE_FAIL",
		Severity: SeverityCritical,
		Title:    "Cluster state is failed or hash slots are uncovered",
		Explanation: fmt.Sprintf(
			"cluster_state=%q with %d failed slots and %d unassigned slots; commands routed to uncovered slots will fail with CLUSTERDOWN.",
			topo.ClusterState, topo.SlotsFail, topo.UnassignedSlots,
		),
		Fix:   "Inspect node health with 'keystat nodes' and 'CLUSTER NODES', promote healthy replicas via CLUSTER FAILOVER, or repair uncovered slots with 'valkey-cli --cluster fix'.",
		Nodes: uniqueSorted(affected),
	}}
}

func checkUnreachableNodes(topo *client.Topology) []Finding {
	var primaries, replicas []string
	for _, n := range topo.Nodes {
		if n.Err == "" {
			continue
		}
		if n.Role == "replica" {
			replicas = append(replicas, n.Addr)
		} else {
			primaries = append(primaries, n.Addr)
		}
	}
	var out []Finding
	if len(primaries) > 0 {
		out = append(out, Finding{
			Code:        "NODE_UNREACHABLE",
			Severity:    SeverityCritical,
			Title:       "One or more primary nodes are unreachable",
			Explanation: fmt.Sprintf("%d primary node(s) failed health probes, leaving their keyspace unavailable or risking failover.", len(primaries)),
			Fix:         "Verify process health, network reachability, firewall rules, and TLS/ACL credentials for the affected primary endpoints.",
			Nodes:       uniqueSorted(primaries),
		})
	}
	if len(replicas) > 0 {
		out = append(out, Finding{
			Code:        "NODE_UNREACHABLE",
			Severity:    SeverityWarning,
			Title:       "One or more replica nodes are unreachable",
			Explanation: fmt.Sprintf("%d replica node(s) failed health probes, reducing read capacity and failover redundancy.", len(replicas)),
			Fix:         "Check replica process logs, network connectivity, and authentication settings so replication redundancy is restored.",
			Nodes:       uniqueSorted(replicas),
		})
	}
	return out
}

func checkSlotMigrations(topo *client.Topology) []Finding {
	if topo.MigratingSlots <= 0 && topo.ImportingSlots <= 0 {
		return nil
	}
	return []Finding{{
		Code:        "STUCK_SLOT_MIGRATION",
		Severity:    SeverityWarning,
		Title:       "Cluster hash slot migration is in progress or stuck",
		Explanation: fmt.Sprintf("Detected %d migrating slot(s) and %d importing slot(s); stuck migrations cause extra ASK redirects and block further resharding.", topo.MigratingSlots, topo.ImportingSlots),
		Fix:         "Check active resharding jobs via 'CLUSTER NODES'; if no migration is running, clear stuck state with 'CLUSTER SETSLOT <slot> STABLE' or 'valkey-cli --cluster fix'.",
	}}
}

func checkShardSkew(topo *client.Topology) []Finding {
	if topo.Mode != "cluster" {
		return nil
	}
	var primaries []client.NodeSnapshot
	for _, n := range topo.Nodes {
		if n.Role == "primary" && n.Err == "" {
			primaries = append(primaries, n)
		}
	}
	if len(primaries) < 2 {
		return nil
	}

	mems := make([]int64, len(primaries))
	keys := make([]int64, len(primaries))
	ops := make([]int64, len(primaries))
	for i, p := range primaries {
		mems[i] = p.Info.UsedMemory
		keys[i] = p.TotalKeys
		ops[i] = p.Info.InstantaneousOpsPerSec
	}

	medMem := medianInt64(mems)
	medKeys := medianInt64(keys)
	medOps := medianInt64(ops)

	var reasons []string
	var hotNodes []string

	if addr, val, ok := findSkewedMax(primaries, func(n client.NodeSnapshot) int64 { return n.Info.UsedMemory }, medMem, skewMinMemBytes); ok {
		reasons = append(reasons, fmt.Sprintf("memory %.1f MiB vs %.1f MiB median", float64(val)/mib, float64(medMem)/mib))
		hotNodes = append(hotNodes, addr)
	}
	if addr, val, ok := findSkewedMax(primaries, func(n client.NodeSnapshot) int64 { return n.TotalKeys }, medKeys, skewMinKeys); ok {
		reasons = append(reasons, fmt.Sprintf("%d keys vs %d median", val, medKeys))
		hotNodes = append(hotNodes, addr)
	}
	if addr, val, ok := findSkewedMax(primaries, func(n client.NodeSnapshot) int64 { return n.Info.InstantaneousOpsPerSec }, medOps, skewMinOpsPerSec); ok {
		reasons = append(reasons, fmt.Sprintf("%d ops/s vs %d median", val, medOps))
		hotNodes = append(hotNodes, addr)
	}

	if len(reasons) == 0 {
		return nil
	}
	return []Finding{{
		Code:        "SHARD_SKEW",
		Severity:    SeverityWarning,
		Title:       "Cluster shards are unevenly balanced (hot shard detected)",
		Explanation: fmt.Sprintf("Hottest primary exceeds 2.0x cluster median (%s). This is commonly caused by overusing {hashtag} key pinning, unbalanced slot distribution, or a single giant collection.", strings.Join(reasons, "; ")),
		Fix:         "Run 'keystat nodes' to inspect per-shard slot/memory distribution and 'keystat prefixes' to identify hot {hashtag} prefixes or oversized keys.",
		Nodes:       uniqueSorted(hotNodes),
	}}
}

func findSkewedMax(nodes []client.NodeSnapshot, metric func(client.NodeSnapshot) int64, median, minVal int64) (string, int64, bool) {
	var bestAddr string
	var bestVal int64
	for _, n := range nodes {
		v := metric(n)
		if v > bestVal {
			bestVal = v
			bestAddr = n.Addr
		}
	}
	if bestVal <= minVal {
		return "", 0, false
	}
	if median == 0 || float64(bestVal) > 2.0*float64(median) {
		return bestAddr, bestVal, true
	}
	return "", 0, false
}

func checkMemoryPressure(topo *client.Topology, cfg map[string]string) []Finding {
	var (
		oomNodes      []string
		pressureNodes []string
		evictNodes    []string
		totalEvicted  int64
	)

	cfgPolicy := strings.ToLower(strings.TrimSpace(cfg["maxmemory-policy"]))

	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		if n.Info.EvictedKeys > 0 {
			evictNodes = append(evictNodes, n.Addr)
			totalEvicted += n.Info.EvictedKeys
		}
		if n.Info.MaxMemory <= 0 {
			continue
		}
		ratio := float64(n.Info.UsedMemory) / float64(n.Info.MaxMemory)
		policy := strings.ToLower(strings.TrimSpace(n.Info.MaxMemoryPolicy))
		if policy == "" {
			policy = cfgPolicy
		}
		if ratio >= 0.90 && policy == "noeviction" {
			oomNodes = append(oomNodes, n.Addr)
		} else if ratio >= 0.80 {
			pressureNodes = append(pressureNodes, n.Addr)
		}
	}

	var out []Finding
	if len(oomNodes) > 0 {
		out = append(out, Finding{
			Code:        "NOEVICTION_NEAR_OOM",
			Severity:    SeverityCritical,
			Title:       "Memory at >=90% of maxmemory with noeviction policy",
			Explanation: "One or more nodes are within 10% of maxmemory while maxmemory-policy is 'noeviction'; incoming writes will start failing with -OOM errors.",
			Fix:         "Run 'keystat prefixes' to reclaim bloated or TTL-less keys, raise maxmemory/scale out shards, or switch to an eviction policy (e.g. allkeys-lru or volatile-lru) if cache eviction is acceptable.",
			Nodes:       uniqueSorted(oomNodes),
		})
	}
	if len(pressureNodes) > 0 {
		out = append(out, Finding{
			Code:        "HIGH_MEMORY_PRESSURE",
			Severity:    SeverityWarning,
			Title:       "Memory usage is at or above 80% of maxmemory",
			Explanation: "High memory utilization leaves little headroom for traffic bursts, replication buffers, and client output buffers.",
			Fix:         "Audit top memory-consuming prefixes with 'keystat prefixes', add TTLs to transient data, or increase memory capacity.",
			Nodes:       uniqueSorted(pressureNodes),
		})
	}
	if len(evictNodes) > 0 {
		out = append(out, Finding{
			Code:        "ACTIVE_EVICTIONS",
			Severity:    SeverityWarning,
			Title:       "Keys are being evicted due to maxmemory pressure",
			Explanation: fmt.Sprintf("Observed %d evicted key(s) across %d node(s), indicating working set size exceeds configured maxmemory.", totalEvicted, len(evictNodes)),
			Fix:         "Inspect cache hit rate and largest prefixes via 'keystat prefixes'; expand memory capacity or trim oversized key prefixes if evictions are unintended.",
			Nodes:       uniqueSorted(evictNodes),
		})
	}
	return out
}

func checkUnboundedMaxMemory(topo *client.Topology) []Finding {
	var nodes []string
	for _, n := range topo.Nodes {
		if n.Err != "" || n.Role != "primary" {
			continue
		}
		if n.Info.MaxMemory == 0 {
			nodes = append(nodes, n.Addr)
		}
	}
	if len(nodes) == 0 {
		return nil
	}
	return []Finding{{
		Code:        "UNBOUNDED_MAXMEMORY",
		Severity:    SeverityWarning,
		Title:       "Primary node has no maxmemory limit configured",
		Explanation: "With maxmemory=0, memory can grow without bound until the Linux OOM killer abruptly terminates the server process.",
		Fix:         "Configure an explicit 'maxmemory' ceiling (typically 70-80% of host RAM, or ~50% when RDB/AOF fork persistence is enabled) and an intentional 'maxmemory-policy'.",
		Nodes:       uniqueSorted(nodes),
	}}
}

func checkMemoryFragmentation(topo *client.Topology) []Finding {
	var swapNodes, fragNodes []string
	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		ratio := n.Info.MemFragmentationRatio
		if ratio > 0 && ratio < 0.90 && n.Info.UsedMemory > swapMinUsedBytes {
			swapNodes = append(swapNodes, n.Addr)
		} else if ratio > 1.50 && n.Info.UsedMemory > fragMinUsedBytes {
			fragNodes = append(fragNodes, n.Addr)
		}
	}
	var out []Finding
	if len(swapNodes) > 0 {
		out = append(out, Finding{
			Code:        "MEMORY_SWAP_DETECTED",
			Severity:    SeverityCritical,
			Title:       "Memory fragmentation ratio <0.90 indicates OS swapping",
			Explanation: "Resident memory (RSS) is significantly below allocated memory, meaning pages have been swapped to disk and causing severe latency spikes.",
			Fix:         "Reduce memory usage or add RAM immediately, lower maxmemory below physical memory, and disable swap or tune vm.swappiness on the host.",
			Nodes:       uniqueSorted(swapNodes),
		})
	}
	if len(fragNodes) > 0 {
		out = append(out, Finding{
			Code:        "HIGH_MEM_FRAGMENTATION",
			Severity:    SeverityWarning,
			Title:       "High allocator memory fragmentation (>1.50x)",
			Explanation: "RSS substantially exceeds active data size, wasting host RAM and raising OOM risk during spikes or forks.",
			Fix:         "Enable 'activedefrag yes' (if supported by jemalloc) or schedule a rolling restart / failover of affected nodes during low traffic.",
			Nodes:       uniqueSorted(fragNodes),
		})
	}
	return out
}

func checkPersistence(topo *client.Topology, cfg map[string]string) []Finding {
	var errNodes, cowNodes []string
	saveVal, hasSaveCfg := cfg["save"]
	saveEnabledByCfg := hasSaveCfg && strings.TrimSpace(saveVal) != ""

	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		rdbFailed := n.Info.RDBLastBgsaveStatus != "" && n.Info.RDBLastBgsaveStatus != "ok"
		aofFailed := n.Info.AOFEnabled && n.Info.AOFLastWriteStatus != "" && n.Info.AOFLastWriteStatus != "ok"
		if rdbFailed || aofFailed {
			errNodes = append(errNodes, n.Addr)
		}

		persistenceActive := n.Info.AOFEnabled || saveEnabledByCfg ||
			(!hasSaveCfg && (n.Info.RDBCurrentBgsaveTimeSec >= 0 || n.Info.RDBChangesSinceLastSave > 0 || n.Info.RDBLastBgsaveStatus != ""))
		if persistenceActive && n.Info.TotalSystemMemory > 0 && float64(n.Info.UsedMemory) > 0.55*float64(n.Info.TotalSystemMemory) {
			cowNodes = append(cowNodes, n.Addr)
		}
	}

	var out []Finding
	if len(errNodes) > 0 {
		out = append(out, Finding{
			Code:        "PERSISTENCE_ERROR",
			Severity:    SeverityCritical,
			Title:       "Background RDB snapshot or AOF write failed",
			Explanation: "Persistence errors risk data loss and, with stop-writes-on-bgsave-error enabled, block all subsequent writes.",
			Fix:         "Check server logs, free disk space, verify directory permissions, and ensure vm.overcommit_memory=1 so fork() succeeds.",
			Nodes:       uniqueSorted(errNodes),
		})
	}
	if len(cowNodes) > 0 {
		out = append(out, Finding{
			Code:        "FORK_COW_OOM_RISK",
			Severity:    SeverityWarning,
			Title:       "Used memory exceeds 55% of host RAM with persistence enabled",
			Explanation: "During BGSAVE or AOF rewrite, copy-on-write (CoW) page duplication can nearly double memory consumption and trigger the OOM killer.",
			Fix:         "Keep used_memory <= 50% of host RAM when persistence is active, scale out/up memory, or offload snapshots to dedicated replicas.",
			Nodes:       uniqueSorted(cowNodes),
		})
	}
	return out
}

func checkReplication(topo *client.Topology) []Finding {
	healthyReplicasPerShard := make(map[int]int)
	var downReplicas []client.NodeSnapshot
	var lagNodes []string

	for _, n := range topo.Nodes {
		if n.Role != "replica" || n.Err != "" {
			continue
		}
		linkDown := strings.EqualFold(n.Info.MasterLinkStatus, "down") || strings.EqualFold(n.LinkState, "disconnected")
		if linkDown {
			downReplicas = append(downReplicas, n)
			continue
		}
		healthyReplicasPerShard[n.ShardIndex]++
		if n.Info.MasterLastIOSecondsAgo > replLagWarnSec {
			lagNodes = append(lagNodes, n.Addr)
		}
	}

	var out []Finding
	if len(downReplicas) > 0 {
		var critNodes, warnNodes []string
		for _, r := range downReplicas {
			if healthyReplicasPerShard[r.ShardIndex] == 0 {
				critNodes = append(critNodes, r.Addr)
			} else {
				warnNodes = append(warnNodes, r.Addr)
			}
		}
		if len(critNodes) > 0 {
			out = append(out, Finding{
				Code:        "REPLICA_LINK_DOWN",
				Severity:    SeverityCritical,
				Title:       "Replica link to primary is down with no healthy fallback replica",
				Explanation: "Replication link is disconnected on a shard with zero remaining healthy replicas, eliminating high availability for that shard.",
				Fix:         "Inspect replica logs for network drops, masterauth mismatches, or client-output-buffer-limit disconnects, and verify repl-backlog-size.",
				Nodes:       uniqueSorted(critNodes),
			})
		}
		if len(warnNodes) > 0 {
			out = append(out, Finding{
				Code:        "REPLICA_LINK_DOWN",
				Severity:    SeverityWarning,
				Title:       "Replica link to primary is down",
				Explanation: "One or more replicas have lost synchronization with their primary, reducing read scaling and failover redundancy.",
				Fix:         "Check replica logs, network health, masterauth credentials, and replication buffer limits.",
				Nodes:       uniqueSorted(warnNodes),
			})
		}
	}
	if len(lagNodes) > 0 {
		out = append(out, Finding{
			Code:        "REPLICATION_LAG_HIGH",
			Severity:    SeverityWarning,
			Title:       "Replica last I/O lag exceeds 15 seconds",
			Explanation: "Replicas have not received recent replication heartbeats or updates from their primary, serving stale reads and risking full resyncs.",
			Fix:         "Investigate primary CPU saturation, slow commands, or network congestion between primary and replica nodes.",
			Nodes:       uniqueSorted(lagNodes),
		})
	}
	return out
}

func checkClientConnections(topo *client.Topology, clients []client.ClientConn) []Finding {
	var out []Finding

	var hogNodes []string
	var maxOMem int64
	for _, cc := range clients {
		if cc.OMemBytes >= clientOMemLimit {
			hogNodes = append(hogNodes, cc.Node)
			if cc.OMemBytes > maxOMem {
				maxOMem = cc.OMemBytes
			}
		}
	}
	if len(hogNodes) > 0 {
		out = append(out, Finding{
			Code:        "CLIENT_OUTPUT_BUFFER_HOG",
			Severity:    SeverityWarning,
			Title:       "Client connection holds >=32 MiB in output buffer",
			Explanation: fmt.Sprintf("Largest client output buffer is %.1f MiB; slow Pub/Sub subscribers or giant responses can rapidly exhaust server memory.", float64(maxOMem)/mib),
			Fix:         "Inspect offending clients with 'keystat clients', enforce client-output-buffer-limit for pubsub/normal clients, and paginate large reads.",
			Nodes:       uniqueSorted(hogNodes),
		})
	}

	var rejectedNodes, saturatedNodes []string
	var totalRejected int64
	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		if n.Info.RejectedConnections > 0 {
			rejectedNodes = append(rejectedNodes, n.Addr)
			totalRejected += n.Info.RejectedConnections
		} else if n.Info.MaxClients > 0 && float64(n.Info.ConnectedClients) >= 0.80*float64(n.Info.MaxClients) {
			saturatedNodes = append(saturatedNodes, n.Addr)
		}
	}
	if len(rejectedNodes) > 0 {
		out = append(out, Finding{
			Code:        "CLIENT_CONNECTION_SATURATION",
			Severity:    SeverityCritical,
			Title:       "Server has rejected client connections due to maxclients limit",
			Explanation: fmt.Sprintf("Recorded %d rejected connection(s); new application clients are being refused.", totalRejected),
			Fix:         "Audit idle or leaked connections via 'keystat clients', configure connection pooling and 'timeout', or raise 'maxclients' and OS file descriptor limits.",
			Nodes:       uniqueSorted(rejectedNodes),
		})
	} else if len(saturatedNodes) > 0 {
		out = append(out, Finding{
			Code:        "CLIENT_CONNECTION_SATURATION",
			Severity:    SeverityWarning,
			Title:       "Connected clients reached >=80% of maxclients",
			Explanation: "Connection count is approaching maxclients; further traffic spikes may cause rejected connections.",
			Fix:         "Verify client connection pooling, set an idle client timeout, or increase maxclients and ulimit -n.",
			Nodes:       uniqueSorted(saturatedNodes),
		})
	}
	return out
}

func checkSlowlogAndLatency(slowlog []client.SlowlogEntry, latency []client.LatencyEvent) []Finding {
	var out []Finding

	var badCmds []string
	var slowNodes []string
	for _, e := range slowlog {
		if len(e.Args) == 0 {
			continue
		}
		cmd := strings.ToUpper(strings.TrimSpace(e.Args[0]))
		if isDangerousSlowlog(cmd, e.DurationUs) {
			badCmds = append(badCmds, cmd)
			if e.Node != "" {
				slowNodes = append(slowNodes, e.Node)
			}
		}
	}
	if len(badCmds) > 0 {
		out = append(out, Finding{
			Code:        "DANGEROUS_SLOWLOG_COMMAND",
			Severity:    SeverityWarning,
			Title:       "Blocking or O(N) command observed in slowlog",
			Explanation: fmt.Sprintf("Detected risky slowlog commands (%s) that can stall the single-threaded event loop.", strings.Join(uniqueSorted(badCmds), ", ")),
			Fix:         "Replace KEYS with SCAN, paginate SMEMBERS/HGETALL/LRANGE with SSCAN/HSCAN or bounded slices, optimize Lua scripts, and disable dangerous commands via ACLs.",
			Nodes:       uniqueSorted(slowNodes),
		})
	}

	var latNodes []string
	var worstMs int64
	for _, ev := range latency {
		if ev.LatestMs >= latencySpikeMs {
			if ev.Node != "" {
				latNodes = append(latNodes, ev.Node)
			}
			if ev.LatestMs > worstMs {
				worstMs = ev.LatestMs
			}
		}
	}
	if len(latNodes) > 0 || worstMs >= latencySpikeMs {
		out = append(out, Finding{
			Code:        "LATENCY_SPIKE",
			Severity:    SeverityWarning,
			Title:       "Recent server latency spike >=100ms recorded",
			Explanation: fmt.Sprintf("LATENCY LATEST reports a recent event spike of %dms, indicating event-loop stalls (fork, AOF fsync, slow commands, or big-key deletion).", worstMs),
			Fix:         "Run 'LATENCY DOCTOR' and inspect 'keystat slowlog', enable lazyfree-* options for async deletion, and check disk I/O / fork latency.",
			Nodes:       uniqueSorted(latNodes),
		})
	}
	return out
}

func isDangerousSlowlog(cmd string, durationUs int64) bool {
	switch cmd {
	case "KEYS", "FLUSHALL", "FLUSHDB", "DEBUG":
		return true
	case "SMEMBERS", "HGETALL", "LRANGE", "EVAL", "EVALSHA":
		return durationUs >= slowDangerousUs
	default:
		return false
	}
}

func checkMissingTTLDominantPrefix(rep *model.PrefixReport) []Finding {
	if rep == nil || len(rep.Prefixes) == 0 {
		return nil
	}
	var matching []string
	for _, p := range rep.Prefixes {
		if p.EstKeys >= noTTLMinEstKeys && p.MemorySharePct >= noTTLMinSharePct && p.NoTTLPct >= noTTLMinPct {
			matching = append(matching, p.Pattern)
		}
	}
	if len(matching) == 0 {
		return nil
	}
	return []Finding{{
		Code:        "MISSING_TTL_DOMINANT_PREFIX",
		Severity:    SeverityWarning,
		Title:       "Dominant keyspace prefix lacks TTL expiration",
		Explanation: fmt.Sprintf("%d prefix(es) hold >=35%% of estimated memory with >=95%% of keys having no TTL, risking unbounded memory growth.", len(matching)),
		Fix:         "Review application write paths for these prefixes and set explicit EX/PX expirations (or migrate stale keys with TTLs) via 'keystat prefixes'.",
		Prefixes:    uniqueSorted(matching),
	}}
}

func checkUnprotectedDefaultUser(target *config.ResolvedTarget, acls []string) []Finding {
	if len(acls) == 0 || isLoopbackTarget(target) {
		return nil
	}
	if !hasUnprotectedDefaultACL(acls) {
		return nil
	}
	return []Finding{{
		Code:        "UNPROTECTED_DEFAULT_USER",
		Severity:    SeverityWarning,
		Title:       "Default ACL user is enabled without a password on a remote endpoint",
		Explanation: "ACL LIST contains 'user default on nopass' on a non-loopback target, allowing unauthenticated network clients full default access.",
		Fix:         "Set a strong password on the default user or disable it ('ACL SETUSER default off') and provision least-privilege named ACL users.",
	}}
}

func hasUnprotectedDefaultACL(acls []string) bool {
	for _, line := range acls {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.EqualFold(fields[0], "user") || fields[1] != "default" {
			continue
		}
		var hasOn, hasNoPass bool
		for _, tok := range fields[2:] {
			switch tok {
			case "on":
				hasOn = true
			case "nopass":
				hasNoPass = true
			}
		}
		if hasOn && hasNoPass {
			return true
		}
	}
	return false
}

func isLoopbackTarget(target *config.ResolvedTarget) bool {
	if target == nil {
		return false
	}
	if target.Network == "unix" {
		return true
	}
	host, _, err := net.SplitHostPort(target.Addr)
	if err != nil {
		host = target.Addr
	}
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func medianInt64(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := slices.Clone(vals)
	slices.Sort(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func uniqueSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	cp := slices.Clone(items)
	slices.Sort(cp)
	return slices.Compact(cp)
}
