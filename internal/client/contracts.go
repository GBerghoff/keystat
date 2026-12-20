package client

import (
	"context"
	"strings"

	"github.com/GBerghoff/keystat/internal/redact"
)

// AllowWrite reports whether write and blocking commands are currently permitted on c.
func (c *Client) AllowWrite() bool {
	if c == nil {
		return false
	}
	return c.allowWrite.Load()
}

// DisplayTarget returns a non-empty redacted display identifier for c.
func (c *Client) DisplayTarget() string {
	if c == nil || c.target == nil {
		return ""
	}
	if s := strings.TrimSpace(c.target.DisplayURL); s != "" {
		return s
	}
	return redact.SanitizeInline(strings.TrimSpace(c.target.Addr))
}

// SlowlogWithTopology collects SLOWLOG GET entries across primaries in topo (discovering topology only if topo is nil).
func (c *Client) SlowlogWithTopology(ctx context.Context, topo *Topology, limit int) ([]SlowlogEntry, error) {
	return c.slowlogWithTopology(ctx, topo, limit)
}

// LatencyEventsWithTopology collects LATENCY LATEST entries across primaries in topo.
func (c *Client) LatencyEventsWithTopology(ctx context.Context, topo *Topology) ([]LatencyEvent, error) {
	return c.latencyEventsWithTopology(ctx, topo)
}

// ClientsWithTopology collects CLIENT LIST connections across primaries in topo.
func (c *Client) ClientsWithTopology(ctx context.Context, topo *Topology, limit int) ([]ClientConn, error) {
	return c.clientsWithTopology(ctx, topo, limit)
}

// ModulesWithTopology collects MODULE LIST entries across primaries in topo, returning a non-empty
// warning string (rather than silently returning an empty list) when MODULE LIST is restricted.
func (c *Client) ModulesWithTopology(ctx context.Context, topo *Topology) ([]ModuleInfo, string, error) {
	return c.modulesWithTopology(ctx, topo)
}

// ScanTargetsWithTopology resolves per-shard scan endpoints from topo without re-probing topology.
func (c *Client) ScanTargetsWithTopology(ctx context.Context, topo *Topology, preferReplica bool) ([]ScanTarget, bool, error) {
	return c.scanTargetsWithTopology(ctx, topo, preferReplica)
}

// StreamsWithTopology discovers stream keys across shards in topo, returning warnings if scan iteration caps are hit.
func (c *Client) StreamsWithTopology(ctx context.Context, topo *Topology, pattern string, limit int) ([]StreamInfo, []string, error) {
	return c.streamsWithTopology(ctx, topo, pattern, limit)
}
