package doctor

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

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
	pubsubOMemWarn   = 8 * mib

	pubsubPatternsWarn = 500
	pubsubPatternsCrit = 5000

	noEvictOOMRatio        = 0.90
	volatileNoTTLWarnRatio = 0.85
	volatileNoTTLCritRatio = 0.90
	volatileNoTTLMinKeys   = 100
	defaultMemWarnRatio    = 0.80
	allkeysMemWarnRatio    = 0.95

	connWarnRatio = 0.75
	connCritRatio = 0.90

	slowDangerousUs     = 50_000
	latencySpikeMs      = 100
	latencyRecentWindow = time.Hour
	replLagWarnSec      = 15
	stuckBgsaveSec      = 300
	stuckAOFRewriteSec  = 600
	slowForkUsec        = 250_000

	noTTLMinPct          = 95.0
	noTTLMinEstKeys      = 100
	noTTLMinKeySharePct  = 25.0
	noTTLMinEstBytes     = mib
	noTTLMinByteSharePct = 20.0
	noTTLNoEvictWarnPct  = 70.0
	noTTLNoEvictCritPct  = 85.0
)

func evaluateRules(in diagnosticInput, summary Summary) []Finding {
	findings := make([]Finding, 0, 12)
	if in.topo != nil {
		findings = append(findings, checkClusterState(in.topo)...)
		findings = append(findings, checkUnreachableNodes(in.topo)...)
		findings = append(findings, checkSlotMigrations(in.topo)...)
		findings = append(findings, checkShardSkew(in.topo)...)
		findings = append(findings, checkCrossShardConfigDrift(in.topo)...)
		findings = append(findings, checkMemoryPressure(in.topo, in.cfg)...)
		findings = append(findings, checkUnboundedMaxMemory(in.topo)...)
		findings = append(findings, checkMemoryFragmentation(in.topo)...)
		findings = append(findings, checkPersistence(in.topo, in.cfg)...)
		findings = append(findings, checkReplication(in.topo)...)
		findings = append(findings, checkClientConnections(in.topo, in.clients)...)
		findings = append(findings, checkPubSubFootprint(in.topo, in.clients)...)
		findings = append(findings, checkSelectedDBEmpty(in.target, in.topo)...)
	}
	findings = append(findings, checkSlowlogAndLatency(in.slowlog, in.latency)...)
	findings = append(findings, checkMissingTTLDominantPrefix(in, summary)...)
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

type skewResult struct {
	addr     string
	reason   string
	critical bool
}

func checkShardSkew(topo *client.Topology) []Finding {
	if topo.Mode != "cluster" {
		return nil
	}
	primaries := reachablePrimaries(topo)
	if len(primaries) < 2 {
		return nil
	}

	var reasons []string
	var hotNodes []string
	isCrit := false

	appendSkew := func(res skewResult, ok bool) {
		if !ok {
			return
		}
		reasons = append(reasons, res.reason)
		hotNodes = append(hotNodes, res.addr)
		if res.critical {
			isCrit = true
		}
	}

	appendSkew(evaluateShardMetricSkew(
		primaries,
		func(n client.NodeSnapshot) int64 { return n.Info.UsedMemory },
		skewMinMemBytes,
		func(best, ref int64, twoShard bool, sharePct float64) string {
			if twoShard {
				return fmt.Sprintf("memory %.1f MiB vs %.1f MiB peer (%.1f%% of cluster)", float64(best)/mib, float64(ref)/mib, sharePct)
			}
			return fmt.Sprintf("memory %.1f MiB vs %.1f MiB median", float64(best)/mib, float64(ref)/mib)
		},
	))
	appendSkew(evaluateShardMetricSkew(
		primaries,
		func(n client.NodeSnapshot) int64 { return n.TotalKeys },
		skewMinKeys,
		func(best, ref int64, twoShard bool, sharePct float64) string {
			if twoShard {
				return fmt.Sprintf("%d keys vs %d peer (%.1f%% of cluster)", best, ref, sharePct)
			}
			return fmt.Sprintf("%d keys vs %d median", best, ref)
		},
	))
	appendSkew(evaluateShardMetricSkew(
		primaries,
		func(n client.NodeSnapshot) int64 { return n.Info.InstantaneousOpsPerSec },
		skewMinOpsPerSec,
		func(best, ref int64, twoShard bool, sharePct float64) string {
			if twoShard {
				return fmt.Sprintf("%d ops/s vs %d peer (%.1f%% of cluster)", best, ref, sharePct)
			}
			return fmt.Sprintf("%d ops/s vs %d median", best, ref)
		},
	))
	if slotReason, slotNode := detectSlotAssignmentSkew(topo, primaries); slotReason != "" {
		reasons = append(reasons, slotReason)
		hotNodes = append(hotNodes, slotNode)
	}

	if len(reasons) == 0 {
		return nil
	}
	sev := SeverityWarning
	if isCrit {
		sev = SeverityCritical
	}
	expl := fmt.Sprintf("Hottest primary exceeds 2.0x cluster median (%s). This is commonly caused by overusing {hashtag} key pinning, unbalanced slot distribution, or a single giant collection.", strings.Join(reasons, "; "))
	if len(primaries) == 2 {
		expl = fmt.Sprintf("Hottest primary holds an outsized share of the 2-shard cluster (%s). This is commonly caused by overusing {hashtag} key pinning, unbalanced slot distribution, or a single giant collection.", strings.Join(reasons, "; "))
	}
	return []Finding{{
		Code:        "SHARD_SKEW",
		Severity:    sev,
		Title:       "Cluster shards are unevenly balanced (hot shard detected)",
		Explanation: expl,
		Fix:         "Run 'keystat nodes' to inspect per-shard slot/memory distribution and 'keystat prefixes' to identify hot {hashtag} prefixes or oversized keys.",
		Nodes:       uniqueSorted(hotNodes),
	}}
}

func evaluateShardMetricSkew(
	primaries []client.NodeSnapshot,
	metric func(client.NodeSnapshot) int64,
	minVal int64,
	formatReason func(best, ref int64, twoShard bool, sharePct float64) string,
) (skewResult, bool) {
	if len(primaries) < 2 {
		return skewResult{}, false
	}
	if len(primaries) == 2 {
		return evaluateTwoShardMetricSkew(primaries, metric, minVal, formatReason)
	}

	vals := make([]int64, len(primaries))
	var bestAddr string
	var bestVal int64
	for i, n := range primaries {
		v := metric(n)
		vals[i] = v
		if v > bestVal {
			bestVal = v
			bestAddr = n.Addr
		}
	}
	if bestVal <= minVal {
		return skewResult{}, false
	}
	med := medianInt64(vals)
	if med == 0 || float64(bestVal) > 2.0*float64(med) {
		return skewResult{
			addr:   bestAddr,
			reason: formatReason(bestVal, med, false, 0),
		}, true
	}
	return skewResult{}, false
}

func evaluateTwoShardMetricSkew(
	primaries []client.NodeSnapshot,
	metric func(client.NodeSnapshot) int64,
	minVal int64,
	formatReason func(best, ref int64, twoShard bool, sharePct float64) string,
) (skewResult, bool) {
	v0 := metric(primaries[0])
	v1 := metric(primaries[1])
	bestAddr := primaries[0].Addr
	bestVal, otherVal := v0, v1
	if v1 > v0 {
		bestAddr = primaries[1].Addr
		bestVal, otherVal = v1, v0
	}
	total := bestVal + otherVal
	if bestVal <= minVal || total <= minVal {
		return skewResult{}, false
	}
	if bestVal <= 2*otherVal {
		return skewResult{}, false
	}
	sharePct := float64(bestVal) * 100.0 / float64(total)
	return skewResult{
		addr:     bestAddr,
		reason:   formatReason(bestVal, otherVal, true, sharePct),
		critical: bestVal >= 4*otherVal,
	}, true
}

func checkCrossShardConfigDrift(topo *client.Topology) []Finding {
	primaries := reachablePrimaries(topo)
	if len(primaries) <= 1 {
		return nil
	}

	maxMems := make(map[int64]struct{})
	policies := make(map[string]struct{})
	versions := make(map[string]struct{})
	addrs := make([]string, 0, len(primaries))

	for _, p := range primaries {
		addrs = append(addrs, p.Addr)
		if p.Info.MaxMemory > 0 {
			maxMems[p.Info.MaxMemory] = struct{}{}
		}
		if pol := strings.ToLower(strings.TrimSpace(p.Info.MaxMemoryPolicy)); pol != "" {
			policies[pol] = struct{}{}
		}
		if ver := strings.TrimSpace(p.Info.Version); ver != "" {
			versions[ver] = struct{}{}
		}
	}

	var reasons []string
	if len(maxMems) > 1 {
		reasons = append(reasons, "maxmemory differs across primaries")
	}
	if len(policies) > 1 {
		reasons = append(reasons, fmt.Sprintf("maxmemory-policy differs (%s)", strings.Join(sortedMapKeys(policies), " vs ")))
	}
	if len(versions) > 1 {
		reasons = append(reasons, fmt.Sprintf("server version differs (%s)", strings.Join(sortedMapKeys(versions), " vs ")))
	}
	if len(reasons) == 0 {
		return nil
	}

	return []Finding{{
		Code:        "CROSS_SHARD_CONFIG_DRIFT",
		Severity:    SeverityWarning,
		Title:       "Primary shards have inconsistent memory, policy, or version settings",
		Explanation: fmt.Sprintf("Detected configuration drift across %d primary shards: %s.", len(primaries), strings.Join(reasons, "; ")),
		Fix:         "Align maxmemory, maxmemory-policy, and server versions across all primary shards to prevent uneven eviction or failover surprises.",
		Nodes:       uniqueSorted(addrs),
	}}
}

func detectSlotAssignmentSkew(topo *client.Topology, primaries []client.NodeSnapshot) (string, string) {
	if topo.SlotsAssigned <= 0 || len(primaries) < 2 {
		return "", ""
	}
	slots := make([]int64, len(primaries))
	var emptyAddr, maxAddr string
	var maxSlots int64
	for i, p := range primaries {
		sc := int64(p.SlotCount)
		slots[i] = sc
		if sc == 0 && emptyAddr == "" {
			emptyAddr = p.Addr
		}
		if sc > maxSlots {
			maxSlots = sc
			maxAddr = p.Addr
		}
	}
	if emptyAddr != "" && maxSlots > 0 {
		return fmt.Sprintf("0 hash slots assigned on primary %s", emptyAddr), emptyAddr
	}
	medSlots := medianInt64(slots)
	if medSlots > 0 && float64(maxSlots) >= 1.5*float64(medSlots) {
		return fmt.Sprintf("%d hash slots vs %d median", maxSlots, medSlots), maxAddr
	}
	return "", ""
}

func checkPubSubFootprint(topo *client.Topology, clients []client.ClientConn) []Finding {
	var out []Finding
	if f := checkPubSubPatternFanout(topo); f != nil {
		out = append(out, *f)
	}
	if f := checkPubSubSubscriberBuffers(clients); f != nil {
		out = append(out, *f)
	}
	return out
}

func checkPubSubPatternFanout(topo *client.Topology) *Finding {
	var critNodes, warnNodes []string
	var maxPatterns int64
	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		p := n.Info.PubSubPatterns
		if p > maxPatterns {
			maxPatterns = p
		}
		switch {
		case p >= pubsubPatternsCrit:
			critNodes = append(critNodes, n.Addr)
		case p >= pubsubPatternsWarn:
			warnNodes = append(warnNodes, n.Addr)
		}
	}
	if len(critNodes) == 0 && len(warnNodes) == 0 {
		return nil
	}
	sev := SeverityWarning
	nodes := warnNodes
	if len(critNodes) > 0 {
		sev = SeverityCritical
		nodes = append(critNodes, warnNodes...)
	}
	return &Finding{
		Code:        "PUBSUB_PATTERN_FANOUT",
		Severity:    sev,
		Title:       "High PSUBSCRIBE pattern count adds O(N) CPU work per PUBLISH",
		Explanation: fmt.Sprintf("Observed up to %d active PSUBSCRIBE pattern(s) on a single node; Valkey and Redis evaluate every active glob pattern linearly on the main thread for each PUBLISH.", maxPatterns),
		Fix:         "Replace per-entity PSUBSCRIBE wildcards with exact SUBSCRIBE channel names or Valkey/Redis 7+ sharded Pub/Sub (SSUBSCRIBE / SPUBLISH).",
		Nodes:       uniqueSorted(nodes),
	}
}

func checkPubSubSubscriberBuffers(clients []client.ClientConn) *Finding {
	var slowNodes []string
	var maxOMem int64
	for _, cc := range clients {
		if !isPubSubClient(cc) {
			continue
		}
		if cc.OMemBytes >= pubsubOMemWarn && cc.OMemBytes < clientOMemLimit {
			slowNodes = append(slowNodes, cc.Node)
			if cc.OMemBytes > maxOMem {
				maxOMem = cc.OMemBytes
			}
		}
	}
	if len(slowNodes) == 0 {
		return nil
	}
	return &Finding{
		Code:        "PUBSUB_SUBSCRIBER_BACKPRESSURE",
		Severity:    SeverityWarning,
		Title:       "Pub/Sub subscriber output buffer reached >=8 MiB soft disconnect threshold",
		Explanation: fmt.Sprintf("Largest Pub/Sub subscriber buffer is %.1f MiB; default 'client-output-buffer-limit pubsub 32mb 8mb 60' disconnects subscribers holding >=8 MiB for 60 seconds, dropping messages.", float64(maxOMem)/mib),
		Fix:         "Inspect slow subscribers via 'keystat clients', increase consumer drain throughput, or tune 'client-output-buffer-limit pubsub'.",
		Nodes:       uniqueSorted(slowNodes),
	}
}

func isPubSubClient(cc client.ClientConn) bool {
	return strings.ContainsRune(cc.Flags, 'P') || cc.Sub > 0 || cc.PSub > 0 || cc.SSub > 0
}

type memoryPressureState struct {
	oomNodes         []string
	volatileCrit     []string
	volatileWarn     []string
	volatilePolicy   string
	volatileMinExpPc float64
	hasVolatileExp   bool
	pressureNodes    []string
	warnEvictNodes   []string
	infoEvictNodes   []string
	warnEvicted      int64
	infoEvicted      int64
}

func checkMemoryPressure(topo *client.Topology, cfg map[string]string) []Finding {
	var st memoryPressureState
	cfgPolicy := strings.ToLower(strings.TrimSpace(cfg["maxmemory-policy"]))
	hasPrimary := len(reachablePrimaries(topo)) > 0

	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		collectNodeMemoryPressure(&st, n, cfgPolicy, hasPrimary)
	}

	return buildMemoryPressureFindings(st)
}

func collectNodeMemoryPressure(st *memoryPressureState, n client.NodeSnapshot, cfgPolicy string, hasPrimary bool) {
	policy := nodeMaxMemoryPolicy(n, cfgPolicy)
	var ratio float64
	if n.Info.MaxMemory > 0 {
		ratio = float64(n.Info.UsedMemory) / float64(n.Info.MaxMemory)
	}

	if n.Info.EvictedKeys > 0 {
		if strings.HasPrefix(policy, "volatile-") || ratio >= 0.90 {
			st.warnEvictNodes = append(st.warnEvictNodes, n.Addr)
			st.warnEvicted += n.Info.EvictedKeys
		} else {
			st.infoEvictNodes = append(st.infoEvictNodes, n.Addr)
			st.infoEvicted += n.Info.EvictedKeys
		}
	}

	if n.Info.MaxMemory <= 0 {
		return
	}
	isPrimaryOrFallback := n.Role == "primary" || !hasPrimary
	if isPrimaryOrFallback && ratio >= noEvictOOMRatio && policy == "noeviction" {
		st.oomNodes = append(st.oomNodes, n.Addr)
		return
	}
	if isPrimaryOrFallback && isVolatilePolicy(policy) && ratio >= volatileNoTTLWarnRatio {
		if expPct, risky := isVolatileLowTTLRisk(n.Info); risky {
			if st.volatilePolicy == "" {
				st.volatilePolicy = policy
			}
			if !st.hasVolatileExp || expPct < st.volatileMinExpPc {
				st.volatileMinExpPc = expPct
				st.hasVolatileExp = true
			}
			if ratio >= volatileNoTTLCritRatio {
				st.volatileCrit = append(st.volatileCrit, n.Addr)
			} else {
				st.volatileWarn = append(st.volatileWarn, n.Addr)
			}
			return
		}
	}
	if exceedsPressureThreshold(policy, ratio) {
		st.pressureNodes = append(st.pressureNodes, n.Addr)
	}
}

func isVolatilePolicy(policy string) bool {
	switch policy {
	case "volatile-lru", "volatile-lfu", "volatile-ttl", "volatile-random":
		return true
	default:
		return false
	}
}

func isVolatileLowTTLRisk(info client.ServerInfo) (expPct float64, risky bool) {
	var totalKeys, totalExpires int64
	for _, ks := range info.Keyspace {
		totalKeys += ks.Keys
		totalExpires += ks.Expires
	}
	if totalKeys < volatileNoTTLMinKeys || totalExpires*20 >= totalKeys {
		return 0, false
	}
	return float64(totalExpires) * 100.0 / float64(totalKeys), true
}

func exceedsPressureThreshold(policy string, ratio float64) bool {
	if strings.HasPrefix(policy, "allkeys-") {
		return ratio >= allkeysMemWarnRatio
	}
	return ratio >= defaultMemWarnRatio
}

func buildMemoryPressureFindings(st memoryPressureState) []Finding {
	var out []Finding
	if len(st.oomNodes) > 0 {
		out = append(out, Finding{
			Code:        "NOEVICTION_NEAR_OOM",
			Severity:    SeverityCritical,
			Title:       "Memory at >=90% of maxmemory with noeviction policy",
			Explanation: "One or more primary nodes are within 10% of maxmemory while maxmemory-policy is 'noeviction'; incoming writes will start failing with -OOM errors.",
			Fix:         "Run 'keystat prefixes' to reclaim bloated or TTL-less keys, raise maxmemory/scale out shards, or switch to an eviction policy (e.g. allkeys-lru or volatile-lru) if cache eviction is acceptable.",
			Nodes:       uniqueSorted(st.oomNodes),
		})
	}
	if len(st.volatileCrit) > 0 || len(st.volatileWarn) > 0 {
		sev := SeverityWarning
		title := "Memory at >=85% of maxmemory under volatile-* policy with <5% expiring keys"
		nodes := st.volatileWarn
		if len(st.volatileCrit) > 0 {
			sev = SeverityCritical
			title = "Memory at >=90% of maxmemory under volatile-* policy with <5% expiring keys"
			nodes = append(st.volatileCrit, st.volatileWarn...)
		}
		pol := st.volatilePolicy
		if pol == "" {
			pol = "volatile-*"
		}
		out = append(out, Finding{
			Code:        "VOLATILE_POLICY_NO_TTL_OOM",
			Severity:    sev,
			Title:       title,
			Explanation: fmt.Sprintf("maxmemory-policy is '%s' but only %.1f%% of keys have a TTL; volatile-* policies cannot evict keys without expirations and will fail writes with 'OOM command not allowed' once memory fills.", pol, st.volatileMinExpPc),
			Fix:         "Add explicit EX/PX TTLs to cache keys, switch maxmemory-policy to an allkeys-* policy (e.g. allkeys-lru or allkeys-lfu), or expand maxmemory capacity.",
			Nodes:       uniqueSorted(nodes),
		})
	}
	if len(st.pressureNodes) > 0 {
		out = append(out, Finding{
			Code:        "HIGH_MEMORY_PRESSURE",
			Severity:    SeverityWarning,
			Title:       "Memory usage is near configured maxmemory limit",
			Explanation: "High memory utilization (>=80% for volatile/noeviction or >=95% for allkeys-* caches) leaves little headroom for traffic bursts, replication buffers, and client output buffers.",
			Fix:         "Audit top memory-consuming prefixes with 'keystat prefixes', add TTLs to transient data, or increase memory capacity.",
			Nodes:       uniqueSorted(st.pressureNodes),
		})
	}
	if len(st.warnEvictNodes) > 0 {
		out = append(out, Finding{
			Code:        "ACTIVE_EVICTIONS",
			Severity:    SeverityWarning,
			Title:       "Keys are being evicted due to maxmemory pressure",
			Explanation: fmt.Sprintf("Observed %d evicted key(s) across %d node(s) under volatile eviction or >=90%% memory utilization, indicating working set pressure.", st.warnEvicted, len(st.warnEvictNodes)),
			Fix:         "Inspect cache hit rate and largest prefixes via 'keystat prefixes'; expand memory capacity or trim oversized key prefixes if evictions are unintended.",
			Nodes:       uniqueSorted(st.warnEvictNodes),
		})
	}
	if len(st.infoEvictNodes) > 0 {
		out = append(out, Finding{
			Code:        "ACTIVE_EVICTIONS",
			Severity:    SeverityInfo,
			Title:       "Historical key evictions recorded",
			Explanation: fmt.Sprintf("Observed %d cumulative evicted key(s) across %d node(s); evicted_keys is a lifetime counter and steady-state evictions are normal under allkeys-* cache policies.", st.infoEvicted, len(st.infoEvictNodes)),
			Fix:         "Monitor cache hit rate and eviction velocity over time; expand memory only if hit rate drops or hot items are evicted prematurely.",
			Nodes:       uniqueSorted(st.infoEvictNodes),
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
			if suppressUnboundedMaxMemory(n.Info) {
				continue
			}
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
		if n.Err != "" || suppressAllocatorAndSwapRules(n.Info) {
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

type persistenceIssues struct {
	errNodes        []string
	aofRewriteNodes []string
	stuckSaveNodes  []string
	maxStuckSec     int64
	slowForkNodes   []string
	maxForkUsec     int64
	cowNodes        []string
}

func checkPersistence(topo *client.Topology, cfg map[string]string) []Finding {
	var issues persistenceIssues
	saveVal, hasSaveCfg := cfg["save"]
	saveEnabledByCfg := hasSaveCfg && strings.TrimSpace(saveVal) != ""

	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		collectNodePersistenceIssues(&issues, n, hasSaveCfg, saveEnabledByCfg)
	}
	return buildPersistenceFindings(issues)
}

func collectNodePersistenceIssues(issues *persistenceIssues, n client.NodeSnapshot, hasSaveCfg, saveEnabledByCfg bool) {
	rdbFailed := n.Info.RDBLastBgsaveStatus != "" && n.Info.RDBLastBgsaveStatus != "ok"
	aofFailed := n.Info.AOFEnabled && n.Info.AOFLastWriteStatus != "" && n.Info.AOFLastWriteStatus != "ok"
	if rdbFailed || aofFailed {
		issues.errNodes = append(issues.errNodes, n.Addr)
	}
	if n.Info.AOFLastBgrewriteStatus != "" && n.Info.AOFLastBgrewriteStatus != "ok" {
		issues.aofRewriteNodes = append(issues.aofRewriteNodes, n.Addr)
	}

	bgsaveStuck := n.Info.RDBBgsaveInProgress && n.Info.RDBCurrentBgsaveTimeSec > stuckBgsaveSec
	rewriteStuck := n.Info.AOFRewriteInProgress && n.Info.AOFCurrentRewriteTimeSec > stuckAOFRewriteSec
	if bgsaveStuck || rewriteStuck {
		issues.stuckSaveNodes = append(issues.stuckSaveNodes, n.Addr)
		if bgsaveStuck && n.Info.RDBCurrentBgsaveTimeSec > issues.maxStuckSec {
			issues.maxStuckSec = n.Info.RDBCurrentBgsaveTimeSec
		}
		if rewriteStuck && n.Info.AOFCurrentRewriteTimeSec > issues.maxStuckSec {
			issues.maxStuckSec = n.Info.AOFCurrentRewriteTimeSec
		}
	}

	if n.Info.LatestForkUsec > slowForkUsec {
		issues.slowForkNodes = append(issues.slowForkNodes, n.Addr)
		if n.Info.LatestForkUsec > issues.maxForkUsec {
			issues.maxForkUsec = n.Info.LatestForkUsec
		}
	}

	persistenceActive := n.Info.AOFEnabled || saveEnabledByCfg || (!hasSaveCfg && n.Info.RDBBgsaveInProgress)
	if persistenceActive && !suppressForkCoWRule(n.Info) && n.Info.TotalSystemMemory > 0 && float64(n.Info.UsedMemory) > 0.55*float64(n.Info.TotalSystemMemory) {
		issues.cowNodes = append(issues.cowNodes, n.Addr)
	}
}

func isAlternativeEngine(info client.ServerInfo) bool {
	eng := strings.ToLower(strings.TrimSpace(info.Engine))
	ver := strings.ToLower(strings.TrimSpace(info.Version))
	switch eng {
	case "dragonfly", "kvrocks", "garnet", "keydb", "upstash":
		return true
	}
	if info.Raw != nil {
		if info.Raw["dragonfly_version"] != "" || info.Raw["kvrocks_version"] != "" {
			return true
		}
	}
	return strings.Contains(ver, "dragonfly") || strings.Contains(ver, "kvrocks")
}

func isManagedProxyOrServerless(info client.ServerInfo) bool {
	eng := strings.ToLower(strings.TrimSpace(info.Engine))
	ver := strings.ToLower(strings.TrimSpace(info.Version))
	mode := strings.ToLower(strings.TrimSpace(info.Mode))
	for _, s := range []string{eng, ver, mode} {
		if strings.Contains(s, "serverless") ||
			strings.Contains(s, "enterprise") ||
			strings.Contains(s, "upstash") ||
			strings.Contains(s, "proxy") {
			return true
		}
	}
	if info.Raw == nil {
		return false
	}
	if info.Raw["elasticache_serverless"] != "" || info.Raw["redis_enterprise"] != "" {
		return true
	}
	for _, key := range []string{"os", "server_name", "executable"} {
		v := strings.ToLower(info.Raw[key])
		if strings.Contains(v, "serverless") ||
			strings.Contains(v, "enterprise") ||
			strings.Contains(v, "redislabs") ||
			strings.Contains(v, "upstash") {
			return true
		}
	}
	return false
}

func suppressAllocatorAndSwapRules(info client.ServerInfo) bool {
	if isAlternativeEngine(info) || isManagedProxyOrServerless(info) {
		return true
	}
	if len(info.Raw) > 0 && strings.TrimSpace(info.Raw["mem_allocator"]) == "" && info.TotalSystemMemory == 0 {
		return true
	}
	return false
}

func suppressForkCoWRule(info client.ServerInfo) bool {
	return isAlternativeEngine(info) || isManagedProxyOrServerless(info)
}

func suppressUnboundedMaxMemory(info client.ServerInfo) bool {
	if isManagedProxyOrServerless(info) && info.TotalSystemMemory == 0 {
		return true
	}
	if isAlternativeEngine(info) && info.TotalSystemMemory == 0 {
		return true
	}
	return false
}

func buildPersistenceFindings(issues persistenceIssues) []Finding {
	var out []Finding
	if len(issues.errNodes) > 0 {
		out = append(out, Finding{
			Code:        "PERSISTENCE_ERROR",
			Severity:    SeverityCritical,
			Title:       "Background RDB snapshot or AOF write failed",
			Explanation: "Persistence errors risk data loss and, with stop-writes-on-bgsave-error enabled, block all subsequent writes.",
			Fix:         "Check server logs, free disk space, verify directory permissions, and ensure vm.overcommit_memory=1 so fork() succeeds.",
			Nodes:       uniqueSorted(issues.errNodes),
		})
	}
	if len(issues.aofRewriteNodes) > 0 {
		out = append(out, Finding{
			Code:        "AOF_BGREWRITE_FAILED",
			Severity:    SeverityCritical,
			Title:       "Last background AOF rewrite failed",
			Explanation: "aof_last_bgrewrite_status is not 'ok'; failed AOF rewrites allow the append-only file to grow unbounded until disk space is exhausted.",
			Fix:         "Check server logs for fork or disk I/O errors, verify free disk space and vm.overcommit_memory=1, and re-run BGREWRITEAOF once resolved.",
			Nodes:       uniqueSorted(issues.aofRewriteNodes),
		})
	}
	if len(issues.stuckSaveNodes) > 0 {
		out = append(out, Finding{
			Code:        "STUCK_BACKGROUND_SAVE",
			Severity:    SeverityWarning,
			Title:       "Background RDB save or AOF rewrite is running abnormally long",
			Explanation: fmt.Sprintf("An active background persistence fork has been running for %ds, holding copy-on-write memory pages and degrading disk I/O.", issues.maxStuckSec),
			Fix:         "Check disk I/O saturation and child process state in server logs; reduce write amplification or move persistence snapshots to dedicated replicas.",
			Nodes:       uniqueSorted(issues.stuckSaveNodes),
		})
	}
	if len(issues.slowForkNodes) > 0 {
		out = append(out, Finding{
			Code:        "SLOW_FORK_LATENCY",
			Severity:    SeverityWarning,
			Title:       "Latest background fork exceeded 250ms",
			Explanation: fmt.Sprintf("latest_fork_usec reported %.1fms; slow fork() stalls the single-threaded event loop and is often exacerbated by copy-on-write overhead or Transparent Huge Pages (THP).", float64(issues.maxForkUsec)/1000.0),
			Fix:         "Disable Linux Transparent Huge Pages (transparent_hugepage=never), keep per-instance memory smaller by sharding, or offload snapshots to replicas.",
			Nodes:       uniqueSorted(issues.slowForkNodes),
		})
	}
	if len(issues.cowNodes) > 0 {
		out = append(out, Finding{
			Code:        "FORK_COW_OOM_RISK",
			Severity:    SeverityWarning,
			Title:       "Used memory exceeds 55% of host RAM with persistence enabled",
			Explanation: "During BGSAVE or AOF rewrite, copy-on-write (CoW) page duplication can nearly double memory consumption and trigger the OOM killer.",
			Fix:         "Keep used_memory <= 50% of host RAM when persistence is active, scale out/up memory, or offload snapshots to dedicated replicas.",
			Nodes:       uniqueSorted(issues.cowNodes),
		})
	}
	return out
}

func checkReplication(topo *client.Topology) []Finding {
	primaryByID, primaryByShard := indexReachablePrimaries(topo)
	healthyReplicasPerShard := make(map[int]int)
	var downReplicas []client.NodeSnapshot
	var lagNodes, activeBacklogNodes, histBacklogNodes []string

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
		if strings.EqualFold(n.Info.MasterLinkStatus, "up") {
			primary, hasPrimary := lookupReplicaPrimary(n, primaryByID, primaryByShard)
			if hasActiveReplBacklogLag(n, primary, hasPrimary) {
				activeBacklogNodes = append(activeBacklogNodes, n.Addr)
			} else if hasHistoricalPartialSyncErr(n, primary, hasPrimary) {
				histBacklogNodes = append(histBacklogNodes, n.Addr)
			}
		}
	}

	return buildReplicationFindings(downReplicas, healthyReplicasPerShard, lagNodes, activeBacklogNodes, histBacklogNodes)
}

func indexReachablePrimaries(topo *client.Topology) (map[string]client.NodeSnapshot, map[int]client.NodeSnapshot) {
	byID := make(map[string]client.NodeSnapshot)
	byShard := make(map[int]client.NodeSnapshot)
	for _, n := range topo.Nodes {
		if n.Role != "primary" || n.Err != "" {
			continue
		}
		if n.ID != "" {
			byID[n.ID] = n
		}
		if _, exists := byShard[n.ShardIndex]; !exists {
			byShard[n.ShardIndex] = n
		}
	}
	return byID, byShard
}

func lookupReplicaPrimary(
	replica client.NodeSnapshot,
	byID map[string]client.NodeSnapshot,
	byShard map[int]client.NodeSnapshot,
) (client.NodeSnapshot, bool) {
	if replica.MasterID != "" {
		if p, ok := byID[replica.MasterID]; ok {
			return p, true
		}
	}
	p, ok := byShard[replica.ShardIndex]
	return p, ok
}

func hasActiveReplBacklogLag(replica, primary client.NodeSnapshot, hasPrimary bool) bool {
	if !hasPrimary || primary.Info.ReplBacklogSize <= 0 {
		return false
	}
	if primary.Info.MasterReplOffset <= 0 || replica.Info.SlaveReplOffset <= 0 {
		return false
	}
	return primary.Info.MasterReplOffset-replica.Info.SlaveReplOffset > primary.Info.ReplBacklogSize/2
}

func hasHistoricalPartialSyncErr(replica, primary client.NodeSnapshot, hasPrimary bool) bool {
	return replica.Info.SyncPartialErr > 0 || (hasPrimary && primary.Info.SyncPartialErr > 0)
}

func buildReplicationFindings(
	downReplicas []client.NodeSnapshot,
	healthyReplicasPerShard map[int]int,
	lagNodes, activeBacklogNodes, histBacklogNodes []string,
) []Finding {
	out := buildDownReplicaFindings(downReplicas, healthyReplicasPerShard)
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
	if len(activeBacklogNodes) > 0 {
		out = append(out, Finding{
			Code:        "REPLICATION_BACKLOG_RISK",
			Severity:    SeverityWarning,
			Title:       "Replication backlog is at risk of triggering full resyncs",
			Explanation: "One or more online replicas have offset lag exceeding 50% of repl-backlog-size, risking costly full RDB resyncs on brief disconnects.",
			Fix:         "Increase 'repl-backlog-size' on primaries so transient network blips and write bursts can recover with fast partial resynchronization.",
			Nodes:       uniqueSorted(activeBacklogNodes),
		})
	}
	if len(histBacklogNodes) > 0 {
		out = append(out, Finding{
			Code:        "REPLICATION_BACKLOG_RISK",
			Severity:    SeverityInfo,
			Title:       "Historical partial replication resync miss recorded",
			Explanation: "One or more online replicas recorded cumulative partial sync failures (sync_partial_err > 0) since boot, though current replication offset lag is within safe backlog headroom.",
			Fix:         "Verify 'repl-backlog-size' on primaries has adequate headroom for transient disconnects and write bursts.",
			Nodes:       uniqueSorted(histBacklogNodes),
		})
	}
	return out
}

func buildDownReplicaFindings(downReplicas []client.NodeSnapshot, healthyReplicasPerShard map[int]int) []Finding {
	if len(downReplicas) == 0 {
		return nil
	}
	var critNodes, warnNodes []string
	for _, r := range downReplicas {
		if healthyReplicasPerShard[r.ShardIndex] == 0 {
			critNodes = append(critNodes, r.Addr)
		} else {
			warnNodes = append(warnNodes, r.Addr)
		}
	}
	var out []Finding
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
	return out
}

func checkClientConnections(topo *client.Topology, clients []client.ClientConn) []Finding {
	var out []Finding
	if hog := checkClientOutputBuffers(clients); hog != nil {
		out = append(out, *hog)
	}

	var critNodes, warnNodes, histRejectedNodes []string
	var critRejected, histRejected int64
	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		var util float64
		if n.Info.MaxClients > 0 {
			util = float64(n.Info.ConnectedClients) / float64(n.Info.MaxClients)
		}
		switch {
		case n.Info.MaxClients > 0 && util >= connCritRatio:
			critNodes = append(critNodes, n.Addr)
			critRejected += n.Info.RejectedConnections
		case n.Info.MaxClients > 0 && util >= connWarnRatio:
			warnNodes = append(warnNodes, n.Addr)
		case n.Info.RejectedConnections > 0:
			histRejectedNodes = append(histRejectedNodes, n.Addr)
			histRejected += n.Info.RejectedConnections
		}
	}

	if len(critNodes) > 0 {
		expl := "Current connected_clients is at or above 90% of maxclients; new application clients risk immediate refusal."
		if critRejected > 0 {
			expl = fmt.Sprintf("Current connected_clients is at or above 90%% of maxclients with %d rejected connection(s) recorded.", critRejected)
		}
		out = append(out, Finding{
			Code:        "CLIENT_CONNECTION_SATURATION",
			Severity:    SeverityCritical,
			Title:       "Connected clients reached >=90% of maxclients",
			Explanation: expl,
			Fix:         "Audit idle or leaked connections via 'keystat clients', configure connection pooling and 'timeout', or raise 'maxclients' and OS file descriptor limits.",
			Nodes:       uniqueSorted(critNodes),
		})
	}
	if len(warnNodes) > 0 {
		out = append(out, Finding{
			Code:        "CLIENT_CONNECTION_SATURATION",
			Severity:    SeverityWarning,
			Title:       "Connected clients reached >=75% of maxclients",
			Explanation: "Connection count is approaching maxclients; further traffic spikes may cause rejected connections.",
			Fix:         "Verify client connection pooling, set an idle client timeout, or increase maxclients and ulimit -n.",
			Nodes:       uniqueSorted(warnNodes),
		})
	}
	if len(histRejectedNodes) > 0 {
		out = append(out, Finding{
			Code:        "CLIENT_CONNECTION_SATURATION",
			Severity:    SeverityInfo,
			Title:       "Historical rejected client connections recorded",
			Explanation: fmt.Sprintf("Recorded %d cumulative rejected connection(s), though current utilization is below 75%% of maxclients.", histRejected),
			Fix:         "Review peak connection bursts and connection pooling settings to confirm maxclients has sufficient headroom.",
			Nodes:       uniqueSorted(histRejectedNodes),
		})
	}
	return out
}

func checkClientOutputBuffers(clients []client.ClientConn) *Finding {
	var hogNodes []string
	var maxOMem int64
	for _, cc := range clients {
		if strings.ContainsAny(cc.Flags, "SM") {
			continue
		}
		if cc.OMemBytes >= clientOMemLimit {
			hogNodes = append(hogNodes, cc.Node)
			if cc.OMemBytes > maxOMem {
				maxOMem = cc.OMemBytes
			}
		}
	}
	if len(hogNodes) == 0 {
		return nil
	}
	return &Finding{
		Code:        "CLIENT_OUTPUT_BUFFER_HOG",
		Severity:    SeverityWarning,
		Title:       "Client connection holds >=32 MiB in output buffer",
		Explanation: fmt.Sprintf("Largest client output buffer is %.1f MiB; slow Pub/Sub subscribers or giant responses can rapidly exhaust server memory.", float64(maxOMem)/mib),
		Fix:         "Inspect offending clients with 'keystat clients', enforce client-output-buffer-limit for pubsub/normal clients, and paginate large reads.",
		Nodes:       uniqueSorted(hogNodes),
	}
}

func checkSlowlogAndLatency(slowlog []client.SlowlogEntry, latency []client.LatencyEvent) []Finding {
	var out []Finding
	if f := checkDangerousSlowlog(slowlog); f != nil {
		out = append(out, *f)
	}
	if f := checkLatencySpikes(latency, time.Now()); f != nil {
		out = append(out, *f)
	}
	return out
}

func checkDangerousSlowlog(slowlog []client.SlowlogEntry) *Finding {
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
	if len(badCmds) == 0 {
		return nil
	}
	uniqueCmds := uniqueSorted(badCmds)
	return &Finding{
		Code:        "DANGEROUS_SLOWLOG_COMMAND",
		Severity:    SeverityWarning,
		Title:       "Blocking or O(N) command observed in slowlog",
		Explanation: fmt.Sprintf("Detected risky slowlog commands (%s) that can stall the single-threaded event loop.", strings.Join(uniqueCmds, ", ")),
		Fix:         buildSlowlogFix(uniqueCmds),
		Nodes:       uniqueSorted(slowNodes),
	}
}

func buildSlowlogFix(cmds []string) string {
	var hasKeys, hasFlush, hasSave, hasDebug, hasCollection, hasLua bool
	for _, cmd := range cmds {
		switch cmd {
		case "KEYS":
			hasKeys = true
		case "FLUSHALL", "FLUSHDB":
			hasFlush = true
		case "SAVE":
			hasSave = true
		case "DEBUG":
			hasDebug = true
		case "SMEMBERS", "HGETALL", "LRANGE":
			hasCollection = true
		case "EVAL", "EVALSHA":
			hasLua = true
		}
	}

	var advice []string
	if hasKeys {
		advice = append(advice, "replace KEYS with incremental SCAN")
	}
	if hasFlush {
		advice = append(advice, "avoid destructive synchronous FLUSHALL/FLUSHDB (use FLUSHDB ASYNC or UNLINK, and restrict via ACLs)")
	}
	if hasSave {
		advice = append(advice, "avoid blocking SAVE in favor of non-blocking BGSAVE")
	}
	if hasDebug {
		advice = append(advice, "disable DEBUG commands in production via ACLs")
	}
	if hasCollection {
		advice = append(advice, "paginate SMEMBERS/HGETALL/LRANGE with SSCAN/HSCAN or bounded slices")
	}
	if hasLua {
		advice = append(advice, "optimize slow Lua scripts (EVAL/EVALSHA) so they do not stall the event loop")
	}
	if len(advice) == 0 {
		return "Restrict dangerous commands via ACLs and avoid long-running single-threaded operations."
	}
	first := advice[0]
	advice[0] = strings.ToUpper(first[:1]) + first[1:]
	return strings.Join(advice, "; ") + "."
}

func checkLatencySpikes(latency []client.LatencyEvent, now time.Time) *Finding {
	var (
		recentNodes   []string
		recentWorstMs int64
		staleNodes    []string
		staleWorstMs  int64
		staleAge      time.Duration
	)
	for _, ev := range latency {
		if ev.LatestMs < latencySpikeMs {
			continue
		}
		if !ev.Timestamp.IsZero() && now.Sub(ev.Timestamp) > latencyRecentWindow {
			if ev.Node != "" {
				staleNodes = append(staleNodes, ev.Node)
			}
			if ev.LatestMs > staleWorstMs {
				staleWorstMs = ev.LatestMs
				staleAge = now.Sub(ev.Timestamp)
			}
			continue
		}
		if ev.Node != "" {
			recentNodes = append(recentNodes, ev.Node)
		}
		if ev.LatestMs > recentWorstMs {
			recentWorstMs = ev.LatestMs
		}
	}

	if len(recentNodes) > 0 || recentWorstMs >= latencySpikeMs {
		return &Finding{
			Code:        "LATENCY_SPIKE",
			Severity:    SeverityWarning,
			Title:       "Recent server latency spike >=100ms recorded",
			Explanation: fmt.Sprintf("LATENCY LATEST reports a recent event spike of %dms, indicating event-loop stalls (fork, AOF fsync, slow commands, or big-key deletion).", recentWorstMs),
			Fix:         "Run 'LATENCY DOCTOR' and inspect 'keystat slowlog', enable lazyfree-* options for async deletion, and check disk I/O / fork latency.",
			Nodes:       uniqueSorted(recentNodes),
		}
	}
	if len(staleNodes) > 0 || staleWorstMs >= latencySpikeMs {
		return &Finding{
			Code:        "LATENCY_SPIKE",
			Severity:    SeverityInfo,
			Title:       "Historical server latency spike >=100ms recorded",
			Explanation: fmt.Sprintf("LATENCY LATEST reports a historical event spike of %dms (%s ago); no spikes occurred within the last hour.", staleWorstMs, formatAge(staleAge)),
			Fix:         "Review 'LATENCY DOCTOR' or reset stale history with 'LATENCY RESET' if the underlying stall has already been resolved.",
			Nodes:       uniqueSorted(staleNodes),
		}
	}
	return nil
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	default:
		return fmt.Sprintf("%dm", max(1, int(d/time.Minute)))
	}
}

func isDangerousSlowlog(cmd string, durationUs int64) bool {
	switch cmd {
	case "KEYS", "FLUSHALL", "FLUSHDB", "DEBUG", "SAVE":
		return true
	case "SMEMBERS", "HGETALL", "LRANGE", "EVAL", "EVALSHA":
		return durationUs >= slowDangerousUs
	default:
		return false
	}
}

func checkMissingTTLDominantPrefix(in diagnosticInput, summary Summary) []Finding {
	if in.prefixRep == nil || len(in.prefixRep.Prefixes) == 0 {
		return nil
	}
	policy := effectiveMaxMemoryPolicy(in.topo, in.cfg)
	if strings.HasPrefix(policy, "allkeys-") {
		return nil
	}

	var matching []model.PrefixStat
	for _, p := range in.prefixRep.Prefixes {
		if p.NoTTLPct < noTTLMinPct {
			continue
		}
		keyMatch := p.EstKeys >= noTTLMinEstKeys && p.MemorySharePct >= noTTLMinKeySharePct
		byteMatch := p.EstBytes >= noTTLMinEstBytes && p.MemorySharePct >= noTTLMinByteSharePct
		if keyMatch || byteMatch {
			matching = append(matching, p)
		}
	}
	if len(matching) == 0 {
		return nil
	}

	slices.SortFunc(matching, func(a, b model.PrefixStat) int {
		return cmp.Or(
			cmp.Compare(b.EstBytes, a.EstBytes),
			cmp.Compare(b.EstKeys, a.EstKeys),
			cmp.Compare(a.Pattern, b.Pattern),
		)
	})
	prefixes := uniquePatternsOrdered(matching)
	sev, title, explanation, fix := classifyMissingTTL(policy, summary, len(prefixes))

	return []Finding{{
		Code:        "MISSING_TTL_DOMINANT_PREFIX",
		Severity:    sev,
		Title:       title,
		Explanation: explanation,
		Fix:         fix,
		Prefixes:    prefixes,
	}}
}

func classifyMissingTTL(policy string, summary Summary, count int) (Severity, string, string, string) {
	if policy == "noeviction" {
		fix := "Add explicit EX/PX TTLs if these prefixes hold cache data, or switch maxmemory-policy to volatile-lru or allkeys-lfu if eviction is acceptable."
		switch {
		case summary.MaxMemory > 0 && summary.MaxMemPct >= noTTLNoEvictCritPct:
			return SeverityCritical,
				"Dominant non-expiring prefix under noeviction near maxmemory",
				fmt.Sprintf("maxmemory-policy is 'noeviction' (memory utilization %.1f%%) while %d dominant prefix(es) have >=95%% of keys without TTLs; incoming writes risk imminent -OOM failures.", summary.MaxMemPct, count),
				fix
		case summary.MaxMemory > 0 && summary.MaxMemPct >= noTTLNoEvictWarnPct:
			return SeverityWarning,
				"Dominant non-expiring prefix under noeviction policy",
				fmt.Sprintf("maxmemory-policy is 'noeviction' (memory utilization %.1f%%) while %d dominant prefix(es) have >=95%% of keys without TTLs, risking eventual -OOM errors.", summary.MaxMemPct, count),
				fix
		default:
			return SeverityInfo,
				"Dominant keyspace prefix lacks TTL expiration under noeviction",
				fmt.Sprintf("%d dominant prefix(es) have >=95%% of keys without TTLs under 'noeviction'. If these prefixes are cache entries rather than intentional durable state or queues, missing TTLs will eventually fill memory.", count),
				fix
		}
	}

	policyDesc := "volatile-* eviction policies"
	if policy != "" {
		policyDesc = fmt.Sprintf("maxmemory-policy '%s'", policy)
	}
	return SeverityWarning,
		"Dominant keyspace prefix lacks TTL expiration",
		fmt.Sprintf("%d dominant prefix(es) have >=95%% of keys without TTLs; %s cannot evict keys without expirations, risking unbounded memory growth.", count, policyDesc),
		"Set explicit EX/PX expirations on transient prefixes via application writes, or switch to an allkeys-* policy if general cache eviction is desired."
}

func effectiveMaxMemoryPolicy(topo *client.Topology, cfg map[string]string) string {
	if pol := strings.ToLower(strings.TrimSpace(cfg["maxmemory-policy"])); pol != "" {
		return pol
	}
	if topo == nil {
		return ""
	}
	var fallback string
	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		pol := strings.ToLower(strings.TrimSpace(n.Info.MaxMemoryPolicy))
		if pol == "" {
			continue
		}
		if n.Role == "primary" {
			return pol
		}
		if fallback == "" {
			fallback = pol
		}
	}
	return fallback
}

func nodeMaxMemoryPolicy(n client.NodeSnapshot, cfgPolicy string) string {
	if pol := strings.ToLower(strings.TrimSpace(n.Info.MaxMemoryPolicy)); pol != "" {
		return pol
	}
	return cfgPolicy
}

func uniquePatternsOrdered(stats []model.PrefixStat) []string {
	seen := make(map[string]struct{}, len(stats))
	out := make([]string, 0, len(stats))
	for _, p := range stats {
		if _, dup := seen[p.Pattern]; dup {
			continue
		}
		seen[p.Pattern] = struct{}{}
		out = append(out, p.Pattern)
	}
	return out
}

func checkSelectedDBEmpty(target *config.ResolvedTarget, topo *client.Topology) []Finding {
	if topo == nil || topo.Mode == "cluster" {
		return nil
	}
	selectedDB := 0
	if target != nil {
		selectedDB = target.DB
	}
	for _, n := range topo.Nodes {
		if n.Err != "" || n.Role != "primary" {
			continue
		}
		if n.Info.Keyspace[selectedDB].Keys > 0 {
			return nil
		}
		other := client.FormatOtherDBSummary(n.Info.Keyspace, selectedDB)
		if other != "" {
			return []Finding{{
				Code:        "SELECTED_DB_EMPTY",
				Severity:    SeverityInfo,
				Title:       fmt.Sprintf("Selected database db%d is empty while other databases contain keys", selectedDB),
				Explanation: fmt.Sprintf("Selected db%d has 0 keys in INFO keyspace, while other logical databases hold keys (%s).", selectedDB, other),
				Fix:         "Pass -n <db> (or include /<db> in the target URL) to inspect the active database.",
				Nodes:       []string{n.Addr},
			}}
		}
	}
	return nil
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
		var hasOn, hasNoPass, deniesAll, grantsAll bool
		for _, tok := range fields[2:] {
			switch tok {
			case "on":
				hasOn = true
			case "nopass":
				hasNoPass = true
			case "-@all":
				deniesAll = true
			case "+@all", "+*":
				grantsAll = true
			}
		}
		if hasOn && hasNoPass && (!deniesAll || grantsAll) {
			return true
		}
	}
	return false
}

func reachablePrimaries(topo *client.Topology) []client.NodeSnapshot {
	if topo == nil {
		return nil
	}
	var out []client.NodeSnapshot
	for _, n := range topo.Nodes {
		if n.Role == "primary" && n.Err == "" {
			out = append(out, n)
		}
	}
	return out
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

func sortedMapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func uniqueSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	cp := slices.Clone(items)
	slices.Sort(cp)
	return slices.Compact(cp)
}
