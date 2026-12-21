package client

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/resp"
)

const (
	totalHashSlots      = 16384
	maxConcurrentProbes = 16
)

// DiscoverTopology inspects the connected standalone, sentinel, or cluster deployment.
func (c *Client) DiscoverTopology(ctx context.Context) (*Topology, error) {
	primaryAddr, err := c.resolvePrimaryAddr(ctx)
	if err != nil {
		return nil, err
	}

	primarySnap := c.probeNode(ctx, primaryAddr, false)
	if primarySnap.rawErr != nil {
		if ctx.Err() == nil && (exitcode.CodeOf(primarySnap.rawErr) == exitcode.Connection || strings.Contains(strings.ToUpper(primarySnap.Err), "READONLY")) {
			c.invalidateSentinelPrimary()
		}
		return nil, primarySnap.rawErr
	}
	if primarySnap.Err != "" {
		if ctx.Err() == nil {
			c.invalidateSentinelPrimary()
		}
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
	nodes := make([]NodeSnapshot, 1+len(replicas))
	nodes[0] = primarySnap

	peerTimeout := peerProbeTimeout(c.target.Timeout, seedRTTFromSnapshot(primarySnap))
	sem := make(chan struct{}, maxConcurrentProbes)
	var wg sync.WaitGroup
	for i, rep := range replicas {
		idx := i + 1
		r := rep
		wg.Go(func() {
			var snap NodeSnapshot
			if r.addr != primaryAddr {
				if err := c.validatePeerAddr(r.addr); err != nil {
					snap = NodeSnapshot{Addr: r.addr, Err: err.Error(), rawErr: err}
					snap.Role = "replica"
					snap.ShardIndex = 0
					if snap.LinkState == "" {
						snap.LinkState = r.state
					}
					nodes[idx] = snap
					return
				}
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				err := mapNetError("context", ctx.Err())
				nodes[idx] = NodeSnapshot{
					Addr:       r.addr,
					Role:       "replica",
					ShardIndex: 0,
					LinkState:  r.state,
					Err:        err.Error(),
					rawErr:     err,
				}
				return
			}
			peerCtx, cancel := context.WithTimeout(ctx, peerTimeout)
			snap = c.probeNode(peerCtx, r.addr, true)
			cancel()
			snap.Role = "replica"
			snap.ShardIndex = 0
			if snap.LinkState == "" {
				snap.LinkState = r.state
			}
			nodes[idx] = snap
		})
	}
	wg.Wait()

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

	nodes, allSlotQueriesRestricted := c.fetchClusterNodes(ctx, primaryAddr, topo)
	if len(nodes) == 0 {
		primarySnap.Role = "primary"
		primarySnap.ShardIndex = 0
		primarySnap.LinkState = "connected"
		nodes = []NodeSnapshot{primarySnap}
	}

	if allSlotQueriesRestricted && topo.SlotsAssigned > 0 {
		topo.UnassignedSlots = max(totalHashSlots-topo.SlotsAssigned, 0)
	} else {
		topo.UnassignedSlots = computeUnassignedSlots(nodes)
	}
	if topo.ClusterSize == 0 {
		topo.ClusterSize = countPrimaries(nodes)
	}
	if topo.KnownNodes == 0 {
		topo.KnownNodes = len(nodes)
	}

	if len(nodes) > maxTopologyNodes {
		nodes = nodes[:maxTopologyNodes]
	}

	c.probeClusterNodesConcurrent(ctx, primaryAddr, primarySnap, nodes)

	sortNodes(nodes)
	topo.Nodes = nodes
	c.updateSlotTable(nodes)
	return topo, nil
}

func (c *Client) fetchClusterNodes(ctx context.Context, primaryAddr string, topo *Topology) ([]NodeSnapshot, bool) {
	var (
		nodes     []NodeSnapshot
		shardsErr error
		slotsErr  error
		nodesErr  error
	)
	if shardsVal, err := c.DoOnAddr(ctx, primaryAddr, false, "CLUSTER", "SHARDS"); err == nil {
		nodes = parseClusterShards(shardsVal, c.target.TLS)
	} else {
		shardsErr = err
	}
	if len(nodes) == 0 {
		if slotsVal, err := c.DoOnAddr(ctx, primaryAddr, false, "CLUSTER", "SLOTS"); err == nil {
			nodes = parseClusterSlots(slotsVal, c.target.TLS)
		} else {
			slotsErr = err
		}
	}
	if cnVal, err := c.DoOnAddr(ctx, primaryAddr, false, "CLUSTER", "NODES"); err == nil {
		cnNodes, migrating, importing := parseClusterNodes(cnVal.AsString(), c.target.TLS)
		topo.MigratingSlots = migrating
		topo.ImportingSlots = importing
		if len(nodes) == 0 {
			nodes = cnNodes
		} else {
			mergeClusterNodesMeta(nodes, cnNodes)
		}
	} else {
		nodesErr = err
	}

	allRestricted := len(nodes) == 0 &&
		isCommandRestricted(shardsErr) &&
		isCommandRestricted(slotsErr) &&
		isCommandRestricted(nodesErr)
	return nodes, allRestricted
}

func (c *Client) probeClusterNodesConcurrent(ctx context.Context, primaryAddr string, primarySnap NodeSnapshot, nodes []NodeSnapshot) {
	peerTimeout := peerProbeTimeout(c.target.Timeout, seedRTTFromSnapshot(primarySnap))
	sem := make(chan struct{}, maxConcurrentProbes)
	var wg sync.WaitGroup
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
		idx := i
		addr := nodes[idx].Addr
		isRep := nodes[idx].Role == "replica"
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				err := mapNetError("context", ctx.Err())
				nodes[idx].Err = err.Error()
				nodes[idx].rawErr = err
				return
			}
			peerCtx, cancel := context.WithTimeout(ctx, peerTimeout)
			probed := c.probeNode(peerCtx, addr, isRep)
			cancel()
			nodes[idx].PingRTTMillis = probed.PingRTTMillis
			nodes[idx].Info = probed.Info
			nodes[idx].TotalKeys = probed.TotalKeys
			nodes[idx].Err = probed.Err
			nodes[idx].rawErr = probed.rawErr
		})
	}
	wg.Wait()
}

func seedRTTFromSnapshot(snap NodeSnapshot) time.Duration {
	if snap.PingRTTMillis <= 0 {
		return 0
	}
	return max(time.Microsecond, time.Duration(snap.PingRTTMillis*float64(time.Millisecond)))
}

func peerProbeTimeout(baseTimeout, seedRTT time.Duration) time.Duration {
	if baseTimeout <= 0 {
		baseTimeout = defaultTimeout
	}
	var budget time.Duration
	switch {
	case seedRTT <= 0:
		budget = 500 * time.Millisecond
	case seedRTT > 100*time.Millisecond:
		budget = max(1200*time.Millisecond, 6*seedRTT)
	default:
		budget = max(350*time.Millisecond, 6*seedRTT)
	}
	return min(baseTimeout, budget)
}

func (c *Client) probeNode(ctx context.Context, addr string, readOnlyReplica bool) NodeSnapshot {
	snap := NodeSnapshot{Addr: addr}

	// Run INFO first so the TCP/TLS/AUTH/SELECT/READONLY handshake warms the pooled
	// connection before measuring wire PING round-trip latency.
	infoStart := time.Now()
	infoVal, err := c.DoOnAddr(ctx, addr, readOnlyReplica, "INFO")
	if err != nil {
		snap.Err = err.Error()
		snap.rawErr = err
		return snap
	}
	infoRTTMillis := float64(time.Since(infoStart).Microseconds()) / 1000.0
	snap.Info = ParseInfo(infoVal.AsString())
	snap.TotalKeys = snap.Info.TotalKeys()

	start := time.Now()
	if _, err := c.DoOnAddr(ctx, addr, readOnlyReplica, "PING"); err != nil {
		if isCommandRestricted(err) {
			snap.PingRTTMillis = infoRTTMillis
			return snap
		}
		snap.Err = err.Error()
		snap.rawErr = err
		return snap
	}
	snap.PingRTTMillis = float64(time.Since(start).Microseconds()) / 1000.0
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

func parseClusterSlots(val resp.Value, useTLS bool) []NodeSnapshot {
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
		pAddr, pID := parseSlotEndpoint(elems[2], useTLS)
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
			rAddr, rID := parseSlotEndpoint(repVal, useTLS)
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

func parseSlotEndpoint(v resp.Value, useTLS bool) (addr, id string) {
	elems, ok := v.AsSlice()
	if !ok || len(elems) < 2 {
		return "", ""
	}
	ip := strings.TrimSpace(elems[0].AsString())
	port := strings.TrimSpace(elems[1].AsString())
	if port == "" {
		return "", ""
	}
	if len(elems) >= 3 {
		id = strings.TrimSpace(elems[2].AsString())
	}
	hostname := extractSlotMetadataHostname(elems)
	host := ip
	if hostname != "" && (ip == "" || useTLS) {
		host = hostname
	}
	if host == "" {
		return "", ""
	}
	return net.JoinHostPort(host, port), id
}

func extractSlotMetadataHostname(elems []resp.Value) string {
	if len(elems) < 4 {
		return ""
	}
	meta, ok := elems[3].AsStringMap()
	if !ok {
		return ""
	}
	for k, mv := range meta {
		if strings.EqualFold(strings.TrimSpace(k), "hostname") {
			return strings.TrimSpace(mv.AsString())
		}
	}
	return ""
}

func parseClusterNodes(raw string, useTLS bool) (nodes []NodeSnapshot, migrating, importing int) {
	var parsed []NodeSnapshot
	shardByPrimaryID := make(map[string]int)

	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		id := fields[0]
		addr := cleanClusterNodeAddr(fields[1], useTLS)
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

func cleanClusterNodeAddr(raw string, useTLS bool) string {
	hostPort := raw
	var hostname string
	if before, after, hasAt := strings.Cut(raw, "@"); hasAt {
		hostPort = before
		if _, rest, hasComma := strings.Cut(after, ","); hasComma {
			h, _, _ := strings.Cut(rest, ",")
			h = strings.TrimSpace(h)
			if h != "" && !strings.Contains(h, "=") {
				hostname = h
			}
		}
	} else if before, rest, hasComma := strings.Cut(raw, ","); hasComma {
		hostPort = before
		h, _, _ := strings.Cut(rest, ",")
		h = strings.TrimSpace(h)
		if h != "" && !strings.Contains(h, "=") {
			hostname = h
		}
	}
	if host, port, err := net.SplitHostPort(hostPort); err == nil && port != "" && hostname != "" && (host == "" || useTLS) {
		return net.JoinHostPort(hostname, port)
	}
	return hostPort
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
	slices.SortFunc(out, func(a, b replicaEndpoint) int { return cmp.Compare(a.addr, b.addr) })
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
	slices.SortFunc(nodes, func(a, b NodeSnapshot) int {
		if c := cmp.Compare(a.ShardIndex, b.ShardIndex); c != 0 {
			return c
		}
		if a.Role != b.Role {
			if a.Role == "primary" {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Addr, b.Addr)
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
	return c.scanTargetsWithTopology(ctx, nil, preferReplica)
}

func (c *Client) scanTargetsWithTopology(ctx context.Context, topo *Topology, preferReplica bool) ([]ScanTarget, bool, error) {
	if topo == nil {
		var err error
		topo, err = c.DiscoverTopology(ctx)
		if err != nil {
			return nil, false, err
		}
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
		engine := primary.Info.Engine
		version := primary.Info.Version
		if engine == "" {
			engine = chosen.Info.Engine
			version = chosen.Info.Version
		}
		otherSummary := FormatOtherDBSummary(primary.Info.Keyspace, db)
		if otherSummary == "" {
			otherSummary = FormatOtherDBSummary(chosen.Info.Keyspace, db)
		}
		targets = append(targets, ScanTarget{
			ShardIndex:     primary.ShardIndex,
			Addr:           chosen.Addr,
			IsReplica:      isRep,
			PrimaryAddr:    primary.Addr,
			DB:             db,
			EstDBKeys:      estKeys,
			BaselineRTT:    time.Duration(chosen.PingRTTMillis * float64(time.Millisecond)),
			Engine:         engine,
			Version:        version,
			OtherDBSummary: otherSummary,
		})
	}
	return targets, usedReplica, nil
}

// FormatOtherDBSummary summarizes non-empty logical databases other than selectedDB
// in ascending DB index order (e.g. "db2: 28, db5: 10").
func FormatOtherDBSummary(keyspace map[int]DBKeyspace, selectedDB int) string {
	if len(keyspace) == 0 {
		return ""
	}
	dbs := make([]int, 0, len(keyspace))
	for idx, ks := range keyspace {
		if idx != selectedDB && ks.Keys > 0 {
			dbs = append(dbs, idx)
		}
	}
	if len(dbs) == 0 {
		return ""
	}
	slices.Sort(dbs)
	parts := make([]string, 0, len(dbs))
	for _, idx := range dbs {
		parts = append(parts, fmt.Sprintf("db%d: %d", idx, keyspace[idx].Keys))
	}
	return strings.Join(parts, ", ")
}

func groupNodesByShard(nodes []NodeSnapshot) [][]NodeSnapshot {
	byShard := make(map[int][]NodeSnapshot)
	for _, n := range nodes {
		byShard[n.ShardIndex] = append(byShard[n.ShardIndex], n)
	}
	keys := slices.Sorted(maps.Keys(byShard))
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
