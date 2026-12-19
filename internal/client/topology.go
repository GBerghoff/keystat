package client

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

const totalHashSlots = 16384

// DiscoverTopology inspects the connected standalone, sentinel, or cluster deployment.
func (c *Client) DiscoverTopology(ctx context.Context) (*Topology, error) {
	primaryAddr, err := c.resolvePrimaryAddr(ctx)
	if err != nil {
		return nil, err
	}

	primarySnap := c.probeNode(ctx, primaryAddr, false)
	if primarySnap.rawErr != nil {
		return nil, primarySnap.rawErr
	}
	if primarySnap.Err != "" {
		return nil, exitcode.New(exitcode.Connection, primarySnap.Err, nil)
	}

	isCluster := primarySnap.Info.ClusterEnabled || c.target.Cluster || primarySnap.Info.Mode == "cluster"
	if isCluster {
		return c.discoverClusterTopology(ctx, primaryAddr, primarySnap)
	}
	return c.discoverStandaloneTopology(ctx, primaryAddr, primarySnap), nil
}

func (c *Client) discoverStandaloneTopology(ctx context.Context, primaryAddr string, primarySnap NodeSnapshot) *Topology {
	mode := "standalone"
	if c.target.SentinelMaster != "" {
		mode = "sentinel"
	} else if primarySnap.Info.Mode != "" {
		mode = primarySnap.Info.Mode
	}

	primarySnap.Role = normalizeRole(primarySnap.Info.Role)
	primarySnap.ShardIndex = 0
	if primarySnap.LinkState == "" {
		primarySnap.LinkState = "connected"
	}

	replicas := parseAttachedReplicas(primarySnap.Info.Raw)
	if len(replicas) > maxTopologyNodes-1 {
		replicas = replicas[:maxTopologyNodes-1]
	}
	nodes := make([]NodeSnapshot, 0, 1+len(replicas))
	nodes = append(nodes, primarySnap)
	for _, rep := range replicas {
		var snap NodeSnapshot
		if rep.addr != primaryAddr {
			if err := c.validatePeerAddr(rep.addr); err != nil {
				snap = NodeSnapshot{Addr: rep.addr, Err: err.Error(), rawErr: err}
			} else {
				snap = c.probeNode(ctx, rep.addr, true)
			}
		} else {
			snap = c.probeNode(ctx, rep.addr, true)
		}
		snap.Role = "replica"
		snap.ShardIndex = 0
		if snap.LinkState == "" {
			snap.LinkState = rep.state
		}
		nodes = append(nodes, snap)
	}

	sortNodes(nodes)
	return &Topology{
		Mode:        mode,
		KnownNodes:  len(nodes),
		ClusterSize: 1,
		Nodes:       nodes,
	}
}

func (c *Client) discoverClusterTopology(ctx context.Context, primaryAddr string, primarySnap NodeSnapshot) (*Topology, error) {
	topo := &Topology{Mode: "cluster"}

	if ciVal, err := c.DoOnAddr(ctx, primaryAddr, false, "CLUSTER", "INFO"); err == nil {
		applyClusterInfo(topo, ciVal.AsString())
	}

	var nodes []NodeSnapshot
	if shardsVal, err := c.DoOnAddr(ctx, primaryAddr, false, "CLUSTER", "SHARDS"); err == nil {
		nodes = parseClusterShards(shardsVal, c.target.TLS)
	}
	if len(nodes) == 0 {
		if slotsVal, err := c.DoOnAddr(ctx, primaryAddr, false, "CLUSTER", "SLOTS"); err == nil {
			nodes = parseClusterSlots(slotsVal)
		}
	}

	if cnVal, err := c.DoOnAddr(ctx, primaryAddr, false, "CLUSTER", "NODES"); err == nil {
		cnNodes, migrating, importing := parseClusterNodes(cnVal.AsString())
		topo.MigratingSlots = migrating
		topo.ImportingSlots = importing
		if len(nodes) == 0 {
			nodes = cnNodes
		} else {
			mergeClusterNodesMeta(nodes, cnNodes)
		}
	}

	if len(nodes) == 0 {
		primarySnap.Role = "primary"
		primarySnap.ShardIndex = 0
		primarySnap.LinkState = "connected"
		nodes = []NodeSnapshot{primarySnap}
	}

	topo.UnassignedSlots = computeUnassignedSlots(nodes)
	if topo.ClusterSize == 0 {
		topo.ClusterSize = countPrimaries(nodes)
	}
	if topo.KnownNodes == 0 {
		topo.KnownNodes = len(nodes)
	}

	if len(nodes) > maxTopologyNodes {
		nodes = nodes[:maxTopologyNodes]
	}

	for i := range nodes {
		if nodes[i].Addr == primaryAddr {
			nodes[i].PingRTTMillis = primarySnap.PingRTTMillis
			nodes[i].Info = primarySnap.Info
			nodes[i].TotalKeys = primarySnap.TotalKeys
			continue
		}
		if err := c.validatePeerAddr(nodes[i].Addr); err != nil {
			nodes[i].Err = err.Error()
			nodes[i].rawErr = err
			continue
		}
		probed := c.probeNode(ctx, nodes[i].Addr, nodes[i].Role == "replica")
		nodes[i].PingRTTMillis = probed.PingRTTMillis
		nodes[i].Info = probed.Info
		nodes[i].TotalKeys = probed.TotalKeys
		nodes[i].Err = probed.Err
		nodes[i].rawErr = probed.rawErr
	}

	sortNodes(nodes)
	topo.Nodes = nodes
	return topo, nil
}

func (c *Client) probeNode(ctx context.Context, addr string, readOnlyReplica bool) NodeSnapshot {
	snap := NodeSnapshot{Addr: addr}

	start := time.Now()
	if _, err := c.DoOnAddr(ctx, addr, readOnlyReplica, "PING"); err != nil {
		snap.Err = err.Error()
		snap.rawErr = err
		return snap
	}
	snap.PingRTTMillis = float64(time.Since(start).Microseconds()) / 1000.0

	infoVal, err := c.DoOnAddr(ctx, addr, readOnlyReplica, "INFO")
	if err != nil {
		snap.Err = err.Error()
		snap.rawErr = err
		return snap
	}
	snap.Info = ParseInfo(infoVal.AsString())
	snap.TotalKeys = snap.Info.TotalKeys()
	return snap
}

func applyClusterInfo(topo *Topology, raw string) {
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "cluster_state":
			topo.ClusterState = strings.TrimSpace(v)
		case "cluster_slots_assigned":
			topo.SlotsAssigned = parseInt(v)
		case "cluster_slots_ok":
			topo.SlotsOk = parseInt(v)
		case "cluster_slots_pfail":
			topo.SlotsPFail = parseInt(v)
		case "cluster_slots_fail":
			topo.SlotsFail = parseInt(v)
		case "cluster_known_nodes":
			topo.KnownNodes = parseInt(v)
		case "cluster_size":
			topo.ClusterSize = parseInt(v)
		}
	}
}

func parseClusterShards(val resp.Value, useTLS bool) []NodeSnapshot {
	shards, ok := val.AsSlice()
	if !ok || len(shards) == 0 {
		return nil
	}
	out := make([]NodeSnapshot, 0, len(shards)*2)
	for shardIdx, shardVal := range shards {
		sm, ok := shardVal.AsStringMap()
		if !ok {
			continue
		}
		slots := parseFlatSlotRanges(sm["slots"])
		slotCount := countSlots(slots)
		rawNodes, ok := sm["nodes"].AsSlice()
		if !ok {
			continue
		}
		var primaryID string
		shardStart := len(out)
		for _, nv := range rawNodes {
			nm, ok := nv.AsStringMap()
			if !ok {
				continue
			}
			snap := buildShardNode(nm, shardIdx, useTLS)
			if snap.Addr == "" {
				continue
			}
			if snap.Role == "primary" {
				primaryID = snap.ID
				snap.Slots = slots
				snap.SlotCount = slotCount
			}
			out = append(out, snap)
		}
		for i := shardStart; i < len(out); i++ {
			if out[i].Role == "replica" && out[i].MasterID == "" {
				out[i].MasterID = primaryID
			}
		}
	}
	return out
}

func buildShardNode(nm map[string]resp.Value, shardIdx int, useTLS bool) NodeSnapshot {
	host := firstNonEmpty(
		nm["endpoint"].AsString(),
		nm["ip"].AsString(),
		nm["hostname"].AsString(),
	)
	port := nm["port"].AsString()
	if useTLS {
		if tp, ok := nm["tls-port"].AsInt64(); ok && tp > 0 {
			port = strconv.FormatInt(tp, 10)
		}
	}
	addr := ""
	if host != "" && port != "" {
		addr = net.JoinHostPort(host, port)
	}
	linkState := "connected"
	if health := strings.ToLower(nm["health"].AsString()); health != "" && health != "online" {
		linkState = health
	}
	return NodeSnapshot{
		ID:         nm["id"].AsString(),
		Addr:       addr,
		Role:       normalizeRole(nm["role"].AsString()),
		ShardIndex: shardIdx,
		LinkState:  linkState,
	}
}

func parseFlatSlotRanges(v resp.Value) []SlotRange {
	elems, ok := v.AsSlice()
	if !ok || len(elems) < 2 {
		return nil
	}
	ranges := make([]SlotRange, 0, len(elems)/2)
	for i := 0; i+1 < len(elems); i += 2 {
		s, okS := elems[i].AsInt64()
		e, okE := elems[i+1].AsInt64()
		if okS && okE && s >= 0 && e >= s && e < totalHashSlots {
			ranges = append(ranges, SlotRange{Start: int(s), End: int(e)})
		}
	}
	return ranges
}

func parseClusterSlots(val resp.Value) []NodeSnapshot {
	entries, ok := val.AsSlice()
	if !ok || len(entries) == 0 {
		return nil
	}

	type shardAgg struct {
		primary  NodeSnapshot
		replicas map[string]NodeSnapshot
	}
	byPrimary := make(map[string]*shardAgg)
	var primaryOrder []string

	for _, entryVal := range entries {
		elems, ok := entryVal.AsSlice()
		if !ok || len(elems) < 3 {
			continue
		}
		start, okS := elems[0].AsInt64()
		end, okE := elems[1].AsInt64()
		if !okS || !okE || start < 0 || end < start || end >= totalHashSlots {
			continue
		}
		pAddr, pID := parseSlotEndpoint(elems[2])
		if pAddr == "" {
			continue
		}
		agg := byPrimary[pAddr]
		if agg == nil {
			agg = &shardAgg{
				primary: NodeSnapshot{
					ID:        pID,
					Addr:      pAddr,
					Role:      "primary",
					LinkState: "connected",
				},
				replicas: make(map[string]NodeSnapshot),
			}
			byPrimary[pAddr] = agg
			primaryOrder = append(primaryOrder, pAddr)
		}
		sr := SlotRange{Start: int(start), End: int(end)}
		agg.primary.Slots = append(agg.primary.Slots, sr)
		agg.primary.SlotCount += sr.End - sr.Start + 1

		for _, repVal := range elems[3:] {
			rAddr, rID := parseSlotEndpoint(repVal)
			if rAddr == "" {
				continue
			}
			if _, exists := agg.replicas[rAddr]; !exists {
				agg.replicas[rAddr] = NodeSnapshot{
					ID:        rID,
					Addr:      rAddr,
					Role:      "replica",
					MasterID:  pID,
					LinkState: "connected",
				}
			}
		}
	}

	out := make([]NodeSnapshot, 0, len(primaryOrder)*2)
	for idx, pAddr := range primaryOrder {
		agg := byPrimary[pAddr]
		agg.primary.ShardIndex = idx
		out = append(out, agg.primary)
		for _, rep := range agg.replicas {
			rep.ShardIndex = idx
			out = append(out, rep)
		}
	}
	return out
}

func parseSlotEndpoint(v resp.Value) (addr, id string) {
	elems, ok := v.AsSlice()
	if !ok || len(elems) < 2 {
		return "", ""
	}
	host := elems[0].AsString()
	port := elems[1].AsString()
	if host == "" || port == "" {
		return "", ""
	}
	if len(elems) >= 3 {
		id = elems[2].AsString()
	}
	return net.JoinHostPort(host, port), id
}

func parseClusterNodes(raw string) (nodes []NodeSnapshot, migrating, importing int) {
	var parsed []NodeSnapshot
	shardByPrimaryID := make(map[string]int)

	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		id := fields[0]
		addr := cleanClusterNodeAddr(fields[1])
		flags := fields[2]
		masterID := fields[3]
		linkState := fields[7]

		role := "replica"
		if strings.Contains(flags, "master") {
			role = "primary"
			masterID = ""
		}

		slots, mig, imp := parseNodeSlotTokens(fields[8:])
		migrating += mig
		importing += imp

		snap := NodeSnapshot{
			ID:        id,
			Addr:      addr,
			Role:      role,
			MasterID:  masterID,
			Slots:     slots,
			SlotCount: countSlots(slots),
			LinkState: linkState,
		}
		if role == "primary" {
			shardByPrimaryID[id] = len(shardByPrimaryID)
			snap.ShardIndex = shardByPrimaryID[id]
		}
		parsed = append(parsed, snap)
	}

	for i := range parsed {
		if parsed[i].Role == "replica" {
			if idx, ok := shardByPrimaryID[parsed[i].MasterID]; ok {
				parsed[i].ShardIndex = idx
			}
		}
	}
	return parsed, migrating, importing
}

func cleanClusterNodeAddr(raw string) string {
	if idx := strings.IndexByte(raw, '@'); idx >= 0 {
		raw = raw[:idx]
	}
	if idx := strings.IndexByte(raw, ','); idx >= 0 {
		raw = raw[:idx]
	}
	return raw
}

func parseNodeSlotTokens(tokens []string) (ranges []SlotRange, migrating, importing int) {
	for _, tok := range tokens {
		if strings.HasPrefix(tok, "[") && strings.HasSuffix(tok, "]") {
			switch {
			case strings.Contains(tok, "->-"):
				migrating++
			case strings.Contains(tok, "-<-"):
				importing++
			}
			continue
		}
		if sStr, eStr, ok := strings.Cut(tok, "-"); ok {
			s, errS := strconv.Atoi(sStr)
			e, errE := strconv.Atoi(eStr)
			if errS == nil && errE == nil && s >= 0 && e >= s {
				ranges = append(ranges, SlotRange{Start: s, End: e})
			}
		} else if n, err := strconv.Atoi(tok); err == nil && n >= 0 {
			ranges = append(ranges, SlotRange{Start: n, End: n})
		}
	}
	return ranges, migrating, importing
}

func mergeClusterNodesMeta(dst, cnNodes []NodeSnapshot) {
	byID := make(map[string]NodeSnapshot, len(cnNodes))
	byAddr := make(map[string]NodeSnapshot, len(cnNodes))
	for _, n := range cnNodes {
		if n.ID != "" {
			byID[n.ID] = n
		}
		if n.Addr != "" {
			byAddr[n.Addr] = n
		}
	}
	for i := range dst {
		meta, ok := byID[dst[i].ID]
		if !ok {
			meta, ok = byAddr[dst[i].Addr]
		}
		if !ok {
			continue
		}
		if dst[i].ID == "" {
			dst[i].ID = meta.ID
		}
		if dst[i].MasterID == "" && meta.MasterID != "" && meta.MasterID != "-" {
			dst[i].MasterID = meta.MasterID
		}
		if meta.LinkState != "" {
			dst[i].LinkState = meta.LinkState
		}
	}
}

type replicaEndpoint struct {
	addr  string
	state string
}

func parseAttachedReplicas(raw map[string]string) []replicaEndpoint {
	var out []replicaEndpoint
	for k, v := range raw {
		if !strings.HasPrefix(k, "slave") || len(k) <= 5 {
			continue
		}
		if _, err := strconv.Atoi(k[5:]); err != nil {
			continue
		}
		var ip, port, state string
		for part := range strings.SplitSeq(v, ",") {
			pk, pv, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(pk) {
			case "ip":
				ip = strings.TrimSpace(pv)
			case "port":
				port = strings.TrimSpace(pv)
			case "state":
				state = strings.TrimSpace(pv)
			}
		}
		if ip != "" && port != "" {
			out = append(out, replicaEndpoint{
				addr:  net.JoinHostPort(ip, port),
				state: state,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].addr < out[j].addr })
	return out
}

func computeUnassignedSlots(nodes []NodeSnapshot) int {
	var covered [totalHashSlots]bool
	count := 0
	for _, n := range nodes {
		if n.Role != "primary" {
			continue
		}
		for _, r := range n.Slots {
			s := max(r.Start, 0)
			e := min(r.End, totalHashSlots-1)
			for slot := s; slot <= e; slot++ {
				if !covered[slot] {
					covered[slot] = true
					count++
				}
			}
		}
	}
	return totalHashSlots - count
}

func countSlots(ranges []SlotRange) int {
	total := 0
	for _, r := range ranges {
		if r.End >= r.Start {
			total += r.End - r.Start + 1
		}
	}
	return total
}

func countPrimaries(nodes []NodeSnapshot) int {
	n := 0
	for _, node := range nodes {
		if node.Role == "primary" {
			n++
		}
	}
	return n
}

func normalizeRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "master", "primary":
		return "primary"
	case "slave", "replica":
		return "replica"
	default:
		return "primary"
	}
}

func sortNodes(nodes []NodeSnapshot) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].ShardIndex != nodes[j].ShardIndex {
			return nodes[i].ShardIndex < nodes[j].ShardIndex
		}
		if nodes[i].Role != nodes[j].Role {
			return nodes[i].Role == "primary"
		}
		return nodes[i].Addr < nodes[j].Addr
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// ScanTargets selects one endpoint per shard for keyspace scanning. When preferReplica is true,
// healthy synced replicas are preferred per shard with automatic fallback to the primary.
func (c *Client) ScanTargets(ctx context.Context, preferReplica bool) ([]ScanTarget, bool, error) {
	topo, err := c.DiscoverTopology(ctx)
	if err != nil {
		return nil, false, err
	}

	db := c.target.DB
	if topo.Mode == "cluster" {
		db = 0
	}

	shards := groupNodesByShard(topo.Nodes)
	targets := make([]ScanTarget, 0, len(shards))
	usedReplica := false

	for _, shard := range shards {
		primary, ok := findPrimary(shard)
		if !ok {
			continue
		}
		chosen := primary
		isRep := false
		if preferReplica {
			if rep, found := pickHealthyReplica(shard); found {
				chosen = rep
				isRep = true
				usedReplica = true
			}
		}
		estKeys := chosen.Info.Keyspace[db].Keys
		if estKeys == 0 {
			estKeys = primary.Info.Keyspace[db].Keys
		}
		targets = append(targets, ScanTarget{
			ShardIndex:  primary.ShardIndex,
			Addr:        chosen.Addr,
			IsReplica:   isRep,
			PrimaryAddr: primary.Addr,
			DB:          db,
			EstDBKeys:   estKeys,
			BaselineRTT: time.Duration(chosen.PingRTTMillis * float64(time.Millisecond)),
		})
	}
	return targets, usedReplica, nil
}

func groupNodesByShard(nodes []NodeSnapshot) [][]NodeSnapshot {
	byShard := make(map[int][]NodeSnapshot)
	var keys []int
	for _, n := range nodes {
		if _, ok := byShard[n.ShardIndex]; !ok {
			keys = append(keys, n.ShardIndex)
		}
		byShard[n.ShardIndex] = append(byShard[n.ShardIndex], n)
	}
	sort.Ints(keys)
	out := make([][]NodeSnapshot, 0, len(keys))
	for _, k := range keys {
		out = append(out, byShard[k])
	}
	return out
}

func findPrimary(shard []NodeSnapshot) (NodeSnapshot, bool) {
	for _, n := range shard {
		if n.Role == "primary" {
			return n, true
		}
	}
	if len(shard) > 0 {
		return shard[0], true
	}
	return NodeSnapshot{}, false
}

func pickHealthyReplica(shard []NodeSnapshot) (NodeSnapshot, bool) {
	var best NodeSnapshot
	found := false
	for _, n := range shard {
		if !isHealthyReplica(n) {
			continue
		}
		if !found || n.PingRTTMillis < best.PingRTTMillis || (n.PingRTTMillis == best.PingRTTMillis && n.Addr < best.Addr) {
			best = n
			found = true
		}
	}
	return best, found
}

func isHealthyReplica(n NodeSnapshot) bool {
	if n.Role != "replica" || n.Err != "" {
		return false
	}
	if n.Info.MasterSyncInProgress {
		return false
	}
	if n.Info.MasterLinkStatus != "" && n.Info.MasterLinkStatus != "up" {
		return false
	}
	if n.LinkState != "" && n.LinkState != "connected" && n.LinkState != "online" {
		return false
	}
	return true
}

func (c *Client) primaryAddrs(ctx context.Context) ([]string, error) {
	topo, err := c.DiscoverTopology(ctx)
	if err != nil {
		return nil, err
	}
	var addrs []string
	for _, n := range topo.Nodes {
		if n.Role == "primary" && n.Err == "" {
			addrs = append(addrs, n.Addr)
		}
	}
	if len(addrs) == 0 {
		pAddr, err := c.resolvePrimaryAddr(ctx)
		if err != nil {
			return nil, err
		}
		addrs = append(addrs, pAddr)
	}
	return addrs, nil
}

// Slowlog collects and redacts SLOWLOG GET entries across all primary nodes.
func (c *Client) Slowlog(ctx context.Context, limit int) ([]SlowlogEntry, error) {
	if limit <= 0 {
		limit = 128
	}
	addrs, err := c.primaryAddrs(ctx)
	if err != nil {
		return nil, err
	}

	var entries []SlowlogEntry
	for _, addr := range addrs {
		val, err := c.DoOnAddr(ctx, addr, false, "SLOWLOG", "GET", strconv.Itoa(limit))
		if err != nil {
			return nil, err
		}
		rows, ok := val.AsSlice()
		if !ok {
			continue
		}
		for _, row := range rows {
			if e, ok := parseSlowlogEntry(addr, row); ok {
				entries = append(entries, e)
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].Timestamp.Equal(entries[j].Timestamp) {
			return entries[i].Timestamp.After(entries[j].Timestamp)
		}
		return entries[i].ID > entries[j].ID
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries, nil
}

func parseSlowlogEntry(node string, row resp.Value) (SlowlogEntry, bool) {
	elems, ok := row.AsSlice()
	if !ok || len(elems) < 4 {
		return SlowlogEntry{}, false
	}
	id, _ := elems[0].AsInt64()
	ts, _ := elems[1].AsInt64()
	dur, _ := elems[2].AsInt64()
	rawArgs, _ := elems[3].AsStringSlice()

	entry := SlowlogEntry{
		Node:       node,
		ID:         id,
		Timestamp:  time.Unix(ts, 0).UTC(),
		DurationUs: dur,
		Args:       redact.RedactCommandArgs(rawArgs),
	}
	if len(elems) >= 5 {
		entry.ClientAddr = redact.SanitizeInline(elems[4].AsString())
	}
	if len(elems) >= 6 {
		entry.ClientName = redact.SanitizeInline(elems[5].AsString())
	}
	return entry, true
}

// LatencyEvents collects LATENCY LATEST spike summaries across all primary nodes.
func (c *Client) LatencyEvents(ctx context.Context) ([]LatencyEvent, error) {
	addrs, err := c.primaryAddrs(ctx)
	if err != nil {
		return nil, err
	}

	var events []LatencyEvent
	for _, addr := range addrs {
		val, err := c.DoOnAddr(ctx, addr, false, "LATENCY", "LATEST")
		if err != nil {
			return nil, err
		}
		rows, ok := val.AsSlice()
		if !ok {
			continue
		}
		for _, row := range rows {
			elems, ok := row.AsSlice()
			if !ok || len(elems) < 4 {
				continue
			}
			ts, _ := elems[1].AsInt64()
			latest, _ := elems[2].AsInt64()
			maxMs, _ := elems[3].AsInt64()
			events = append(events, LatencyEvent{
				Node:      addr,
				Event:     redact.SanitizeInline(elems[0].AsString()),
				Timestamp: time.Unix(ts, 0).UTC(),
				LatestMs:  latest,
				MaxMs:     maxMs,
			})
		}
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].MaxMs != events[j].MaxMs {
			return events[i].MaxMs > events[j].MaxMs
		}
		return events[i].Event < events[j].Event
	})
	return events, nil
}

// Clients lists active client connections across all primary nodes sorted by output buffer memory descending.
func (c *Client) Clients(ctx context.Context, limit int) ([]ClientConn, error) {
	addrs, err := c.primaryAddrs(ctx)
	if err != nil {
		return nil, err
	}

	var conns []ClientConn
	for _, addr := range addrs {
		val, err := c.DoOnAddr(ctx, addr, false, "CLIENT", "LIST")
		if err != nil {
			return nil, err
		}
		for line := range strings.SplitSeq(val.AsString(), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			conns = append(conns, parseClientListLine(addr, line))
		}
	}
	sort.Slice(conns, func(i, j int) bool {
		if conns[i].OMemBytes != conns[j].OMemBytes {
			return conns[i].OMemBytes > conns[j].OMemBytes
		}
		if conns[i].AgeSec != conns[j].AgeSec {
			return conns[i].AgeSec > conns[j].AgeSec
		}
		return conns[i].Addr < conns[j].Addr
	})
	if limit > 0 && len(conns) > limit {
		conns = conns[:limit]
	}
	return conns, nil
}

func parseClientListLine(node, line string) ClientConn {
	conn := ClientConn{Node: node}
	for field := range strings.FieldsSeq(line) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "id":
			conn.ID = v
		case "addr":
			conn.Addr = redact.SanitizeInline(v)
		case "name":
			conn.Name = redact.SanitizeInline(v)
		case "user":
			conn.User = redact.SanitizeInline(v)
		case "db":
			conn.DB = parseInt(v)
		case "age":
			conn.AgeSec = parseInt64(v)
		case "idle":
			conn.IdleSec = parseInt64(v)
		case "flags":
			conn.Flags = redact.SanitizeInline(v)
		case "cmd":
			conn.Cmd = redact.SanitizeInline(v)
		case "qbuf":
			conn.QBufBytes = parseInt64(v)
		case "omem":
			conn.OMemBytes = parseInt64(v)
		case "sub":
			conn.Sub = parseInt64(v)
		case "psub":
			conn.PSub = parseInt64(v)
		case "ssub":
			conn.SSub = parseInt64(v)
		}
	}
	return conn
}

// ConfigGet runs CONFIG GET with secret values scrubbed. When CONFIG is disabled or
// denied by ACL (common on managed services such as ElastiCache), it returns a warning
// instead of failing.
func (c *Client) ConfigGet(ctx context.Context, pattern string) (map[string]string, string, error) {
	if strings.TrimSpace(pattern) == "" {
		pattern = "*"
	}
	val, err := c.Do(ctx, "CONFIG", "GET", pattern)
	if err != nil {
		if isCommandRestricted(err) {
			return map[string]string{}, fmt.Sprintf("CONFIG GET unavailable: %s", err.Error()), nil
		}
		return nil, "", err
	}
	rawMap, ok := val.AsStringMap()
	if !ok {
		return map[string]string{}, "", nil
	}
	out := make(map[string]string, len(rawMap))
	for k, v := range rawMap {
		out[k] = redact.RedactConfigValue(k, v.AsString())
	}
	return out, "", nil
}

// ACLList runs ACL LIST with credential tokens redacted. When ACL LIST is disabled or
// denied with NOPERM, it returns a warning instead of failing.
func (c *Client) ACLList(ctx context.Context) ([]string, string, error) {
	val, err := c.Do(ctx, "ACL", "LIST")
	if err != nil {
		if isCommandRestricted(err) {
			return nil, fmt.Sprintf("ACL LIST unavailable: %s", err.Error()), nil
		}
		return nil, "", err
	}
	rules, ok := val.AsStringSlice()
	if !ok {
		return nil, "", nil
	}
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = redact.RedactACLRule(r)
	}
	return out, "", nil
}

// Modules lists loaded server modules across all primary nodes.
func (c *Client) Modules(ctx context.Context) ([]ModuleInfo, error) {
	addrs, err := c.primaryAddrs(ctx)
	if err != nil {
		return nil, err
	}

	var mods []ModuleInfo
	for _, addr := range addrs {
		val, err := c.DoOnAddr(ctx, addr, false, "MODULE", "LIST")
		if err != nil {
			if isCommandRestricted(err) {
				continue
			}
			return nil, err
		}
		rows, ok := val.AsSlice()
		if !ok {
			continue
		}
		for _, row := range rows {
			m, ok := row.AsStringMap()
			if !ok {
				continue
			}
			ver, _ := m["ver"].AsInt64()
			mods = append(mods, ModuleInfo{
				Node:    addr,
				Name:    redact.SanitizeInline(m["name"].AsString()),
				Version: ver,
				Path:    redact.SanitizeInline(m["path"].AsString()),
			})
		}
	}
	sort.Slice(mods, func(i, j int) bool {
		if mods[i].Node != mods[j].Node {
			return mods[i].Node < mods[j].Node
		}
		return mods[i].Name < mods[j].Name
	})
	return mods, nil
}

func isCommandRestricted(err error) bool {
	if err == nil {
		return false
	}
	code := exitcode.CodeOf(err)
	if code == exitcode.Auth {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "unknown command") ||
		strings.Contains(lower, "disabled") ||
		strings.Contains(lower, "noperm") ||
		strings.Contains(lower, "not allowed") ||
		strings.Contains(lower, "not supported")
}
