package client

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

func (c *Client) primaryAddrsFromTopology(ctx context.Context, topo *Topology) ([]string, error) {
	if topo == nil {
		var err error
		topo, err = c.DiscoverTopology(ctx)
		if err != nil {
			return nil, err
		}
	}
	addrs := topo.PrimaryAddrs()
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
	return c.slowlogWithTopology(ctx, nil, limit)
}

func (c *Client) slowlogWithTopology(ctx context.Context, topo *Topology, limit int) ([]SlowlogEntry, error) {
	if limit <= 0 {
		limit = 128
	}
	addrs, err := c.primaryAddrsFromTopology(ctx, topo)
	if err != nil {
		return nil, err
	}

	var (
		entries               []SlowlogEntry
		succeeded             int
		firstErr              error
		firstNonRestrictedErr error
	)
	for _, addr := range addrs {
		val, err := c.DoOnAddr(ctx, addr, false, "SLOWLOG", "GET", strconv.Itoa(limit))
		if err != nil {
			firstErr, firstNonRestrictedErr = trackCollectorErr(firstErr, firstNonRestrictedErr, err)
			continue
		}
		succeeded++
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
	if err := finalizeCollectorErr(succeeded, firstErr, firstNonRestrictedErr); err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b SlowlogEntry) int {
		if c := b.Timestamp.Compare(a.Timestamp); c != 0 {
			return c
		}
		return cmp.Compare(b.ID, a.ID)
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
	return c.latencyEventsWithTopology(ctx, nil)
}

func (c *Client) latencyEventsWithTopology(ctx context.Context, topo *Topology) ([]LatencyEvent, error) {
	addrs, err := c.primaryAddrsFromTopology(ctx, topo)
	if err != nil {
		return nil, err
	}

	var (
		events                []LatencyEvent
		succeeded             int
		firstErr              error
		firstNonRestrictedErr error
	)
	for _, addr := range addrs {
		val, err := c.DoOnAddr(ctx, addr, false, "LATENCY", "LATEST")
		if err != nil {
			firstErr, firstNonRestrictedErr = trackCollectorErr(firstErr, firstNonRestrictedErr, err)
			continue
		}
		succeeded++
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
	if err := finalizeCollectorErr(succeeded, firstErr, firstNonRestrictedErr); err != nil {
		return nil, err
	}
	slices.SortFunc(events, func(a, b LatencyEvent) int {
		return cmp.Or(
			cmp.Compare(b.MaxMs, a.MaxMs),
			cmp.Compare(a.Event, b.Event),
		)
	})
	return events, nil
}

// Clients lists active client connections across all primary nodes sorted by output buffer memory descending.
func (c *Client) Clients(ctx context.Context, limit int) ([]ClientConn, error) {
	return c.clientsWithTopology(ctx, nil, limit)
}

func (c *Client) clientsWithTopology(ctx context.Context, topo *Topology, limit int) ([]ClientConn, error) {
	addrs, err := c.primaryAddrsFromTopology(ctx, topo)
	if err != nil {
		return nil, err
	}

	var (
		conns                 []ClientConn
		succeeded             int
		firstErr              error
		firstNonRestrictedErr error
	)
	for _, addr := range addrs {
		val, err := c.DoOnAddr(ctx, addr, false, "CLIENT", "LIST")
		if err != nil {
			firstErr, firstNonRestrictedErr = trackCollectorErr(firstErr, firstNonRestrictedErr, err)
			continue
		}
		succeeded++
		for line := range strings.SplitSeq(val.AsString(), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			conns = append(conns, parseClientListLine(addr, line))
		}
	}
	if err := finalizeCollectorErr(succeeded, firstErr, firstNonRestrictedErr); err != nil {
		return nil, err
	}
	slices.SortFunc(conns, func(a, b ClientConn) int {
		return cmp.Or(
			cmp.Compare(b.OMemBytes, a.OMemBytes),
			cmp.Compare(b.AgeSec, a.AgeSec),
			cmp.Compare(a.Addr, b.Addr),
		)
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
	mods, _, err := c.modulesWithTopology(ctx, nil)
	return mods, err
}

func (c *Client) modulesWithTopology(ctx context.Context, topo *Topology) ([]ModuleInfo, string, error) {
	addrs, err := c.primaryAddrsFromTopology(ctx, topo)
	if err != nil {
		return nil, "", err
	}

	var (
		mods     []ModuleInfo
		warnings []string
	)
	for _, addr := range addrs {
		val, err := c.DoOnAddr(ctx, addr, false, "MODULE", "LIST")
		if err != nil {
			if isCommandRestricted(err) {
				warnings = append(warnings, fmt.Sprintf("MODULE LIST unavailable on %s: %s", addr, err.Error()))
				continue
			}
			return nil, "", err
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
	slices.SortFunc(mods, func(a, b ModuleInfo) int {
		return cmp.Or(
			cmp.Compare(a.Node, b.Node),
			cmp.Compare(a.Name, b.Name),
		)
	})
	return mods, strings.Join(warnings, "; "), nil
}

func trackCollectorErr(firstErr, firstNonRestrictedErr, err error) (error, error) {
	if firstErr == nil {
		firstErr = err
	}
	if firstNonRestrictedErr == nil && !isCommandRestricted(err) {
		firstNonRestrictedErr = err
	}
	return firstErr, firstNonRestrictedErr
}

func finalizeCollectorErr(succeeded int, firstErr, firstNonRestrictedErr error) error {
	if succeeded > 0 {
		return nil
	}
	if firstNonRestrictedErr != nil {
		return firstNonRestrictedErr
	}
	return firstErr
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
		strings.Contains(lower, "not supported") ||
		strings.Contains(lower, "unsupported") ||
		strings.Contains(lower, "does not support") ||
		strings.Contains(lower, "forbidden") ||
		strings.Contains(lower, "admin")
}
