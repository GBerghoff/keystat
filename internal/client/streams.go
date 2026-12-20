package client

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

const (
	defaultStreamLimit     = 50
	streamScanCount        = "200"
	maxStreamScanIters     = 500
	minTotalStreamDiscover = 200
)

// Streams scans for stream keys matching pattern across all shards (preferring replicas)
// and collects length, XINFO STREAM, XINFO GROUPS, and XPENDING backlog summaries.
func (c *Client) Streams(ctx context.Context, pattern string, limit int) ([]StreamInfo, error) {
	out, _, err := c.streamsWithTopology(ctx, nil, pattern, limit)
	return out, err
}

func (c *Client) streamsWithTopology(ctx context.Context, topo *Topology, pattern string, limit int) ([]StreamInfo, []string, error) {
	if strings.TrimSpace(pattern) == "" {
		pattern = "*"
	}
	if limit <= 0 {
		limit = defaultStreamLimit
	}

	targets, _, err := c.scanTargetsWithTopology(ctx, topo, true)
	if err != nil {
		return nil, nil, err
	}
	if len(targets) == 0 {
		return nil, nil, nil
	}

	maxTotalDiscover := max(limit*4, minTotalStreamDiscover)
	perShardLimit := min(limit, max(1, maxTotalDiscover/len(targets)))

	var (
		out      []StreamInfo
		warnings []string
	)
	for _, t := range targets {
		keys, hitCap, err := c.scanStreamKeys(ctx, t.Addr, t.IsReplica, pattern, perShardLimit)
		if err != nil {
			return nil, nil, err
		}
		if hitCap {
			warnings = append(warnings, fmt.Sprintf(
				"stream scan on %s reached %d SCAN pages before completing keyspace traversal; pass a narrower pattern if streams were missed",
				t.Addr, maxStreamScanIters,
			))
		}
		for _, key := range keys {
			out = append(out, c.inspectStreamOnNode(ctx, t.Addr, t.IsReplica, key))
		}
	}

	slices.SortFunc(out, func(a, b StreamInfo) int {
		return cmp.Or(
			cmp.Compare(b.TotalPending, a.TotalPending),
			cmp.Compare(b.Length, a.Length),
			cmp.Compare(a.Key, b.Key),
		)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, warnings, nil
}

func (c *Client) scanStreamKeys(ctx context.Context, addr string, isReplica bool, pattern string, limit int) ([]string, bool, error) {
	cursor := "0"
	seen := make(map[string]struct{}, limit)
	keys := make([]string, 0, min(limit, 64))

	for iter := range maxStreamScanIters {
		val, err := c.DoOnAddr(ctx, addr, isReplica, "SCAN", cursor, "MATCH", pattern, "COUNT", streamScanCount, "TYPE", "stream")
		if err != nil {
			return nil, false, err
		}
		parts, ok := val.AsSlice()
		if !ok || len(parts) < 2 {
			return keys, false, nil
		}
		cursor = parts[0].AsString()
		batch, _ := parts[1].AsStringSlice()
		for _, k := range batch {
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			keys = append(keys, k)
			if len(keys) >= limit {
				return keys, false, nil
			}
		}
		if cursor == "" || cursor == "0" {
			return keys, false, nil
		}
		if iter == maxStreamScanIters-1 {
			return keys, true, nil
		}
	}
	return keys, false, nil
}

func (c *Client) inspectStreamOnNode(ctx context.Context, addr string, isReplica bool, key string) StreamInfo {
	info := StreamInfo{
		Node: addr,
		Key:  redact.SanitizeInline(key),
	}

	if xsVal, err := c.DoOnAddr(ctx, addr, isReplica, "XINFO", "STREAM", key); err == nil {
		applyXInfoStream(&info, xsVal)
	} else if isCommandRestricted(err) {
		if xlenVal, xlenErr := c.DoOnAddr(ctx, addr, isReplica, "XLEN", key); xlenErr == nil {
			if n, ok := xlenVal.AsInt64(); ok {
				info.Length = n
			}
		}
	}

	if xgVal, err := c.DoOnAddr(ctx, addr, isReplica, "XINFO", "GROUPS", key); err == nil {
		groups := parseXInfoGroups(xgVal)
		anyLagUnknown := false
		allLagUnknown := len(groups) > 0
		for i := range groups {
			c.enrichGroupPending(ctx, addr, isReplica, key, &groups[i])
			info.TotalPending += groups[i].Pending
			if groups[i].LagUnknown {
				anyLagUnknown = true
			} else {
				allLagUnknown = false
				if groups[i].Lag > info.MaxLag {
					info.MaxLag = groups[i].Lag
				}
			}
		}
		if allLagUnknown || (anyLagUnknown && info.MaxLag == 0) {
			info.MaxLagUnknown = true
		}
		info.Groups = groups
		if info.GroupsCount == 0 {
			info.GroupsCount = int64(len(groups))
		}
	}
	return info
}

func (c *Client) enrichGroupPending(ctx context.Context, addr string, isReplica bool, key string, g *StreamGroupInfo) {
	if g.Name == "" {
		return
	}
	consumersByName := make(map[string]StreamConsumerInfo)
	if pVal, err := c.DoOnAddr(ctx, addr, isReplica, "XPENDING", key, g.Name); err == nil {
		if elems, ok := pVal.AsSlice(); ok && len(elems) >= 3 {
			if n, ok := elems[0].AsInt64(); ok {
				g.Pending = n
			}
			if !elems[1].IsNull() {
				g.PendingMinID = redact.SanitizeInline(elems[1].AsString())
			}
			if !elems[2].IsNull() {
				g.PendingMaxID = redact.SanitizeInline(elems[2].AsString())
			}
			if len(elems) >= 4 && !elems[3].IsNull() {
				parseXPendingConsumers(elems[3], consumersByName)
			}
		}
	}
	if g.Pending > 0 {
		if cVal, err := c.DoOnAddr(ctx, addr, isReplica, "XINFO", "CONSUMERS", key, g.Name); err == nil {
			mergeXInfoConsumers(cVal, consumersByName)
		}
	}
	g.PendingConsumers = sortedPendingConsumers(consumersByName)
}

func parseXPendingConsumers(val resp.Value, dst map[string]StreamConsumerInfo) {
	rows, ok := val.AsSlice()
	if !ok {
		return
	}
	for _, row := range rows {
		pair, ok := row.AsSlice()
		if !ok || len(pair) < 2 {
			continue
		}
		name := redact.SanitizeInline(pair[0].AsString())
		if name == "" {
			continue
		}
		pending, ok := pair[1].AsInt64()
		if !ok || pending <= 0 {
			continue
		}
		cur := dst[name]
		cur.Name = name
		cur.Pending = pending
		dst[name] = cur
	}
}

func mergeXInfoConsumers(val resp.Value, dst map[string]StreamConsumerInfo) {
	rows, ok := val.AsSlice()
	if !ok {
		return
	}
	for _, row := range rows {
		m, ok := row.AsStringMap()
		if !ok {
			continue
		}
		name := redact.SanitizeInline(m["name"].AsString())
		if name == "" {
			continue
		}
		pending, _ := m["pending"].AsInt64()
		idleMs, _ := m["idle"].AsInt64()
		cur, exists := dst[name]
		if pending <= 0 && (!exists || cur.Pending <= 0) {
			continue
		}
		cur.Name = name
		if pending > 0 {
			cur.Pending = pending
		}
		if idleMs > 0 {
			cur.IdleMs = idleMs
		}
		dst[name] = cur
	}
}

func sortedPendingConsumers(consumersByName map[string]StreamConsumerInfo) []StreamConsumerInfo {
	if len(consumersByName) == 0 {
		return nil
	}
	list := make([]StreamConsumerInfo, 0, len(consumersByName))
	for _, ci := range consumersByName {
		if ci.Pending > 0 {
			list = append(list, ci)
		}
	}
	if len(list) == 0 {
		return nil
	}
	slices.SortFunc(list, func(a, b StreamConsumerInfo) int {
		return cmp.Or(
			cmp.Compare(b.Pending, a.Pending),
			cmp.Compare(b.IdleMs, a.IdleMs),
			cmp.Compare(a.Name, b.Name),
		)
	})
	return list
}

func applyXInfoStream(info *StreamInfo, val resp.Value) {
	m, ok := val.AsStringMap()
	if !ok {
		return
	}
	if n, ok := m["length"].AsInt64(); ok {
		info.Length = n
	}
	if n, ok := m["groups"].AsInt64(); ok {
		info.GroupsCount = n
	}
	if n, ok := m["radix-tree-keys"].AsInt64(); ok {
		info.RadixTreeKeys = n
	}
	if n, ok := m["radix-tree-nodes"].AsInt64(); ok {
		info.RadixTreeNodes = n
	}
	if s := m["last-generated-id"].AsString(); s != "" {
		info.LastGeneratedID = redact.SanitizeInline(s)
	}
	if elems, ok := m["first-entry"].AsSlice(); ok && len(elems) > 0 {
		info.FirstEntryID = redact.SanitizeInline(elems[0].AsString())
	}
	if elems, ok := m["last-entry"].AsSlice(); ok && len(elems) > 0 {
		info.LastEntryID = redact.SanitizeInline(elems[0].AsString())
	}
}

func parseXInfoGroups(val resp.Value) []StreamGroupInfo {
	rows, ok := val.AsSlice()
	if !ok || len(rows) == 0 {
		return nil
	}
	groups := make([]StreamGroupInfo, 0, len(rows))
	for _, row := range rows {
		m, ok := row.AsStringMap()
		if !ok {
			continue
		}
		consumers, _ := m["consumers"].AsInt64()
		pending, _ := m["pending"].AsInt64()
		var lag int64
		lagUnknown := false
		if lagVal, hasLag := m["lag"]; !hasLag || lagVal.IsNull() {
			lagUnknown = true
		} else if n, ok := lagVal.AsInt64(); ok {
			lag = n
		} else {
			lagUnknown = true
		}
		entriesRead, _ := m["entries-read"].AsInt64()
		groups = append(groups, StreamGroupInfo{
			Name:            redact.SanitizeInline(m["name"].AsString()),
			Consumers:       consumers,
			Pending:         pending,
			Lag:             lag,
			LagUnknown:      lagUnknown,
			LastDeliveredID: redact.SanitizeInline(m["last-delivered-id"].AsString()),
			EntriesRead:     entriesRead,
		})
	}
	return groups
}
