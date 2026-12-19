package client

import (
	"context"
	"sort"
	"strings"

	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

const (
	defaultStreamLimit = 50
	streamScanCount    = "200"
	maxStreamScanIters = 500
)

// Streams scans for stream keys matching pattern across all primary nodes and collects
// length, XINFO STREAM, XINFO GROUPS, and XPENDING backlog summaries.
func (c *Client) Streams(ctx context.Context, pattern string, limit int) ([]StreamInfo, error) {
	if strings.TrimSpace(pattern) == "" {
		pattern = "*"
	}
	if limit <= 0 {
		limit = defaultStreamLimit
	}

	addrs, err := c.primaryAddrs(ctx)
	if err != nil {
		return nil, err
	}

	var out []StreamInfo
	for _, addr := range addrs {
		remaining := limit - len(out)
		if remaining <= 0 {
			break
		}
		keys, err := c.scanStreamKeys(ctx, addr, pattern, remaining)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			info, err := c.inspectStreamOnNode(ctx, addr, key)
			if err != nil {
				return nil, err
			}
			out = append(out, info)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalPending != out[j].TotalPending {
			return out[i].TotalPending > out[j].TotalPending
		}
		if out[i].Length != out[j].Length {
			return out[i].Length > out[j].Length
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (c *Client) scanStreamKeys(ctx context.Context, addr, pattern string, limit int) ([]string, error) {
	cursor := "0"
	seen := make(map[string]struct{}, limit)
	keys := make([]string, 0, min(limit, 64))

	for range maxStreamScanIters {
		val, err := c.DoOnAddr(ctx, addr, false, "SCAN", cursor, "MATCH", pattern, "COUNT", streamScanCount, "TYPE", "stream")
		if err != nil {
			return nil, err
		}
		parts, ok := val.AsSlice()
		if !ok || len(parts) < 2 {
			break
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
				return keys, nil
			}
		}
		if cursor == "" || cursor == "0" {
			break
		}
	}
	return keys, nil
}

func (c *Client) inspectStreamOnNode(ctx context.Context, addr, key string) (StreamInfo, error) {
	info := StreamInfo{
		Node: addr,
		Key:  redact.SanitizeInline(key),
	}

	if xlenVal, err := c.DoOnAddr(ctx, addr, false, "XLEN", key); err == nil {
		if n, ok := xlenVal.AsInt64(); ok {
			info.Length = n
		}
	}

	if xsVal, err := c.DoOnAddr(ctx, addr, false, "XINFO", "STREAM", key); err == nil {
		applyXInfoStream(&info, xsVal)
	}

	if xgVal, err := c.DoOnAddr(ctx, addr, false, "XINFO", "GROUPS", key); err == nil {
		groups := parseXInfoGroups(xgVal)
		for i := range groups {
			c.enrichGroupPending(ctx, addr, key, &groups[i])
			info.TotalPending += groups[i].Pending
			if groups[i].Lag > info.MaxLag {
				info.MaxLag = groups[i].Lag
			}
		}
		info.Groups = groups
		if info.GroupsCount == 0 {
			info.GroupsCount = int64(len(groups))
		}
	}
	return info, nil
}

func (c *Client) enrichGroupPending(ctx context.Context, addr, key string, g *StreamGroupInfo) {
	if g.Name == "" {
		return
	}
	pVal, err := c.DoOnAddr(ctx, addr, false, "XPENDING", key, g.Name)
	if err != nil {
		return
	}
	elems, ok := pVal.AsSlice()
	if !ok || len(elems) < 3 {
		return
	}
	if n, ok := elems[0].AsInt64(); ok {
		g.Pending = n
	}
	if !elems[1].IsNull() {
		g.PendingMinID = redact.SanitizeInline(elems[1].AsString())
	}
	if !elems[2].IsNull() {
		g.PendingMaxID = redact.SanitizeInline(elems[2].AsString())
	}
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
		lag, _ := m["lag"].AsInt64()
		entriesRead, _ := m["entries-read"].AsInt64()
		groups = append(groups, StreamGroupInfo{
			Name:            redact.SanitizeInline(m["name"].AsString()),
			Consumers:       consumers,
			Pending:         pending,
			Lag:             lag,
			LastDeliveredID: redact.SanitizeInline(m["last-delivered-id"].AsString()),
			EntriesRead:     entriesRead,
		})
	}
	return groups
}
