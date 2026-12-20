package client

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
)

const (
	defaultStatSamples  = 5
	minStatSamples      = 2
	maxStatSamples      = 120
	defaultStatInterval = 200 * time.Millisecond
	minStatInterval     = 10 * time.Millisecond
	maxStatInterval     = 10 * time.Second
)

// StatOptions configures bounded real-time throughput, cache hit-rate delta,
// and per-node PING RTT latency sampling.
type StatOptions struct {
	Samples  int
	Interval time.Duration
}

// NodeRTTStat summarizes PING round-trip latency percentiles across one measurement window.
type NodeRTTStat struct {
	Addr     string  `json:"addr"`
	Role     string  `json:"role"`
	Samples  int     `json:"samples"`
	Errors   int     `json:"errors,omitempty"`
	MinMs    float64 `json:"min_ms"`
	P50Ms    float64 `json:"p50_ms"`
	P95Ms    float64 `json:"p95_ms,omitempty"`
	P95Known bool    `json:"p95_known,omitempty"`
	P99Ms    float64 `json:"p99_ms,omitempty"`
	P99Known bool    `json:"p99_known,omitempty"`
	MaxMs    float64 `json:"max_ms"`
	JitterMs float64 `json:"jitter_ms"`
}

// StatSample records instantaneous delta rates for one interval tick within a StatReport.
type StatSample struct {
	Sample        int     `json:"sample"`
	ElapsedMs     int64   `json:"elapsed_ms"`
	OpsPerSec     float64 `json:"ops_per_sec"`
	HitsPerSec    float64 `json:"hits_per_sec"`
	MissesPerSec  float64 `json:"misses_per_sec"`
	HitRatePct    float64 `json:"hit_rate_pct"`
	HitKnown      bool    `json:"hit_known"`
	EvictedPerSec float64 `json:"evicted_per_sec"`
	ExpiredPerSec float64 `json:"expired_per_sec"`
	InputKbps     float64 `json:"input_kbps"`
	OutputKbps    float64 `json:"output_kbps"`
	MaxPingMs     float64 `json:"max_ping_ms"`
}

// StatReport summarizes real-time window delta rates and per-node PING RTT percentiles.
type StatReport struct {
	Target             string        `json:"target"`
	Engine             string        `json:"engine,omitempty"`
	Version            string        `json:"version,omitempty"`
	Mode               string        `json:"mode,omitempty"`
	Samples            int           `json:"samples"`
	WindowMs           int64         `json:"window_ms"`
	OpsPerSec          float64       `json:"ops_per_sec"`
	ReplicaOpsPerSec   float64       `json:"replica_ops_per_sec,omitempty"`
	HitsPerSec         float64       `json:"hits_per_sec"`
	MissesPerSec       float64       `json:"misses_per_sec"`
	WindowHitRatePct   float64       `json:"window_hit_rate_pct"`
	WindowHitKnown     bool          `json:"window_hit_known"`
	LifetimeHitRatePct float64       `json:"lifetime_hit_rate_pct"`
	EvictedPerSec      float64       `json:"evicted_per_sec"`
	ExpiredPerSec      float64       `json:"expired_per_sec"`
	InputKbps          float64       `json:"input_kbps"`
	OutputKbps         float64       `json:"output_kbps"`
	NewConnsPerSec     float64       `json:"new_conns_per_sec"`
	UsedMemory         int64         `json:"used_memory"`
	MaxMemory          int64         `json:"max_memory"`
	ConnectedClients   int64         `json:"connected_clients"`
	BlockedClients     int64         `json:"blocked_clients"`
	Nodes              []NodeRTTStat `json:"nodes"`
	Series             []StatSample  `json:"series,omitempty"`
	Warnings           []string      `json:"warnings,omitempty"`
}

type statCounters struct {
	commands        int64
	replicaCommands int64
	hits            int64
	misses          int64
	evicted         int64
	expired         int64
	netIn           int64
	netOut          int64
	conns           int64
}

type statNodeTarget struct {
	addr            string
	role            string
	isReplica       bool
	includeCapacity bool
}

type statTickNodeResult struct {
	pingOK   bool
	pingMs   float64
	infoOK   bool
	infoErr  string
	info     ServerInfo
	counters statCounters
}

type statNodeTracker struct {
	target     statNodeTarget
	rtts       []float64
	pingErrors int
	hasPrev    bool
	prev       statCounters
	hasLatest  bool
	latestInfo ServerInfo
}

// CollectLiveStats samples INFO counters and concurrent per-node PING RTT across a bounded window.
func (c *Client) CollectLiveStats(ctx context.Context, opts StatOptions) (*StatReport, error) {
	if c == nil {
		return nil, exitcode.New(exitcode.BadRequest, "nil client", nil)
	}

	samples, interval := normalizeStatOptions(opts)

	topo, err := c.DiscoverTopology(ctx)
	if err != nil {
		return nil, err
	}

	targets, warnings, engine, version := buildStatTargets(topo)
	if len(targets) == 0 {
		return nil, exitcode.New(exitcode.Connection, "no reachable nodes for live stats", nil)
	}

	trackers := make([]statNodeTracker, len(targets))
	for i, t := range targets {
		trackers[i] = statNodeTracker{
			target: t,
			rtts:   make([]float64, 0, samples),
		}
	}

	var (
		tickTimes     = make([]time.Time, 0, samples)
		series        = make([]StatSample, 0, samples-1)
		windowTotals  statCounters
		infoWarnNodes = make(map[string]bool)
	)

	for i := 0; i < samples; i++ {
		if i > 0 {
			if err := sleepWithContext(ctx, interval); err != nil {
				return nil, mapNetError("context", err)
			}
		}

		results := c.sampleStatTick(ctx, targets)
		now := time.Now()
		tickTimes = append(tickTimes, now)

		tickDelta, maxPingMs := applyStatTickResults(trackers, results, infoWarnNodes, &warnings)
		if i == 0 {
			continue
		}

		windowTotals.add(tickDelta)
		dtSec := now.Sub(tickTimes[i-1]).Seconds()
		elapsedMs := now.Sub(tickTimes[0]).Milliseconds()
		series = append(series, buildStatSample(i, elapsedMs, dtSec, tickDelta, maxPingMs))
	}

	return buildStatReport(c.DisplayTarget(), topo.Mode, engine, version, trackers, tickTimes, windowTotals, series, warnings), nil
}

func normalizeStatOptions(opts StatOptions) (int, time.Duration) {
	samples := opts.Samples
	if samples <= 0 {
		samples = defaultStatSamples
	}
	if samples < minStatSamples {
		samples = minStatSamples
	}
	if samples > maxStatSamples {
		samples = maxStatSamples
	}

	interval := opts.Interval
	if interval <= 0 {
		interval = defaultStatInterval
	}
	if interval < minStatInterval {
		interval = minStatInterval
	}
	if interval > maxStatInterval {
		interval = maxStatInterval
	}
	return samples, interval
}

func buildStatTargets(topo *Topology) (targets []statNodeTarget, warnings []string, engine, version string) {
	if topo == nil {
		return nil, nil, "", ""
	}
	hasReachablePrimary := false
	for _, n := range topo.Nodes {
		if n.Err != "" {
			warnings = append(warnings, fmt.Sprintf("node %s (%s) unreachable: %s", n.Addr, n.Role, redact.SanitizeInline(n.Err)))
			continue
		}
		if isPrimaryRole(n.Role) {
			hasReachablePrimary = true
		}
	}

	targets = make([]statNodeTarget, 0, len(topo.Nodes))
	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		role := normalizeRole(n.Role)
		includeCapacity := !hasReachablePrimary || isPrimaryRole(n.Role)
		if engine == "" && n.Info.Engine != "" && includeCapacity {
			engine = n.Info.Engine
			version = n.Info.Version
		}
		targets = append(targets, statNodeTarget{
			addr:            n.Addr,
			role:            role,
			isReplica:       role == "replica",
			includeCapacity: includeCapacity,
		})
	}
	if engine == "" {
		for _, n := range topo.Nodes {
			if n.Err == "" && n.Info.Engine != "" {
				engine = n.Info.Engine
				version = n.Info.Version
				break
			}
		}
	}
	return targets, warnings, engine, version
}

func isPrimaryRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "primary", "master":
		return true
	default:
		return false
	}
}

func (c *Client) sampleStatTick(ctx context.Context, targets []statNodeTarget) []statTickNodeResult {
	results := make([]statTickNodeResult, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		idx := i
		t := target
		wg.Go(func() {
			results[idx] = c.sampleSingleStatNode(ctx, t)
		})
	}
	wg.Wait()
	return results
}

func (c *Client) sampleSingleStatNode(ctx context.Context, target statNodeTarget) statTickNodeResult {
	var res statTickNodeResult

	pingStart := time.Now()
	if _, err := c.DoOnAddr(ctx, target.addr, target.isReplica, "PING"); err == nil {
		res.pingOK = true
		res.pingMs = float64(time.Since(pingStart).Microseconds()) / 1000.0
	}

	val, err := c.DoOnAddr(ctx, target.addr, target.isReplica, "INFO")
	if err != nil {
		res.infoErr = err.Error()
	} else {
		info := ParseInfo(val.AsString())
		res.infoOK = true
		res.info = info
		res.counters = extractStatCounters(info)
	}
	return res
}

func extractStatCounters(info ServerInfo) statCounters {
	return statCounters{
		commands: info.TotalCommandsProcessed,
		hits:     info.KeyspaceHits,
		misses:   info.KeyspaceMisses,
		evicted:  info.EvictedKeys,
		expired:  info.ExpiredKeys,
		netIn:    info.TotalNetInputBytes,
		netOut:   info.TotalNetOutputBytes,
		conns:    info.TotalConnectionsReceived,
	}
}

func applyStatTickResults(
	trackers []statNodeTracker,
	results []statTickNodeResult,
	infoWarnNodes map[string]bool,
	warnings *[]string,
) (statCounters, float64) {
	var (
		tickDelta statCounters
		maxPingMs float64
	)
	for i := range trackers {
		tr := &trackers[i]
		res := results[i]
		if res.pingOK {
			tr.rtts = append(tr.rtts, res.pingMs)
			if res.pingMs > maxPingMs {
				maxPingMs = res.pingMs
			}
		} else {
			tr.pingErrors++
		}

		if !res.infoOK {
			if !infoWarnNodes[tr.target.addr] {
				infoWarnNodes[tr.target.addr] = true
				*warnings = append(*warnings, fmt.Sprintf("INFO failed on %s: %s", tr.target.addr, redact.SanitizeInline(res.infoErr)))
			}
			continue
		}

		if tr.hasPrev {
			d := diffStatCounters(tr.prev, res.counters)
			if !tr.target.includeCapacity {
				d.replicaCommands = d.commands
				d.commands = 0
				d.netIn = 0
				d.netOut = 0
				d.conns = 0
				d.evicted = 0
				d.expired = 0
			}
			tickDelta.add(d)
		}
		tr.prev = res.counters
		tr.hasPrev = true
		tr.latestInfo = res.info
		tr.hasLatest = true
	}
	return tickDelta, maxPingMs
}

func diffStatCounters(prev, curr statCounters) statCounters {
	return statCounters{
		commands: clampNonNegativeDelta(prev.commands, curr.commands),
		hits:     clampNonNegativeDelta(prev.hits, curr.hits),
		misses:   clampNonNegativeDelta(prev.misses, curr.misses),
		evicted:  clampNonNegativeDelta(prev.evicted, curr.evicted),
		expired:  clampNonNegativeDelta(prev.expired, curr.expired),
		netIn:    clampNonNegativeDelta(prev.netIn, curr.netIn),
		netOut:   clampNonNegativeDelta(prev.netOut, curr.netOut),
		conns:    clampNonNegativeDelta(prev.conns, curr.conns),
	}
}

func (sc *statCounters) add(other statCounters) {
	sc.commands += other.commands
	sc.replicaCommands += other.replicaCommands
	sc.hits += other.hits
	sc.misses += other.misses
	sc.evicted += other.evicted
	sc.expired += other.expired
	sc.netIn += other.netIn
	sc.netOut += other.netOut
	sc.conns += other.conns
}

func clampNonNegativeDelta(prev, curr int64) int64 {
	if curr <= prev {
		return 0
	}
	return curr - prev
}

func buildStatSample(sampleIdx int, elapsedMs int64, dtSec float64, delta statCounters, maxPingMs float64) StatSample {
	s := StatSample{
		Sample:    sampleIdx,
		ElapsedMs: elapsedMs,
		MaxPingMs: round3(maxPingMs),
	}
	if dtSec > 0 {
		s.OpsPerSec = model.Round2(float64(delta.commands) / dtSec)
		s.HitsPerSec = model.Round2(float64(delta.hits) / dtSec)
		s.MissesPerSec = model.Round2(float64(delta.misses) / dtSec)
		s.EvictedPerSec = model.Round2(float64(delta.evicted) / dtSec)
		s.ExpiredPerSec = model.Round2(float64(delta.expired) / dtSec)
		s.InputKbps = model.Round2((float64(delta.netIn) / 1024.0) / dtSec)
		s.OutputKbps = model.Round2((float64(delta.netOut) / 1024.0) / dtSec)
	}
	if totalLookups := delta.hits + delta.misses; totalLookups > 0 {
		s.HitKnown = true
		s.HitRatePct = model.Round2(float64(delta.hits) * 100.0 / float64(totalLookups))
	}
	return s
}

func buildStatReport(
	target, mode, engine, version string,
	trackers []statNodeTracker,
	tickTimes []time.Time,
	windowTotals statCounters,
	series []StatSample,
	warnings []string,
) *StatReport {
	var windowDur time.Duration
	if len(tickTimes) >= 2 {
		windowDur = tickTimes[len(tickTimes)-1].Sub(tickTimes[0])
	}
	windowSec := windowDur.Seconds()

	rep := &StatReport{
		Target:   target,
		Engine:   engine,
		Version:  version,
		Mode:     mode,
		Samples:  len(tickTimes),
		WindowMs: windowDur.Milliseconds(),
		Nodes:    buildNodeRTTStats(trackers),
		Series:   series,
		Warnings: warnings,
	}

	if windowSec > 0 {
		rep.OpsPerSec = model.Round2(float64(windowTotals.commands) / windowSec)
		rep.ReplicaOpsPerSec = model.Round2(float64(windowTotals.replicaCommands) / windowSec)
		rep.HitsPerSec = model.Round2(float64(windowTotals.hits) / windowSec)
		rep.MissesPerSec = model.Round2(float64(windowTotals.misses) / windowSec)
		rep.EvictedPerSec = model.Round2(float64(windowTotals.evicted) / windowSec)
		rep.ExpiredPerSec = model.Round2(float64(windowTotals.expired) / windowSec)
		rep.NewConnsPerSec = model.Round2(float64(windowTotals.conns) / windowSec)
		rep.InputKbps = model.Round2((float64(windowTotals.netIn) / 1024.0) / windowSec)
		rep.OutputKbps = model.Round2((float64(windowTotals.netOut) / 1024.0) / windowSec)
	}

	if winLookups := windowTotals.hits + windowTotals.misses; winLookups > 0 {
		rep.WindowHitKnown = true
		rep.WindowHitRatePct = model.Round2(float64(windowTotals.hits) * 100.0 / float64(winLookups))
	}

	var totalHits, totalMisses int64
	for _, tr := range trackers {
		if !tr.hasLatest {
			continue
		}
		if rep.Engine == "" && tr.latestInfo.Engine != "" {
			rep.Engine = tr.latestInfo.Engine
			rep.Version = tr.latestInfo.Version
		}
		if tr.target.includeCapacity {
			rep.UsedMemory += tr.latestInfo.UsedMemory
			rep.MaxMemory += tr.latestInfo.MaxMemory
		}
		rep.ConnectedClients += tr.latestInfo.ConnectedClients
		rep.BlockedClients += tr.latestInfo.BlockedClients
		totalHits += tr.latestInfo.KeyspaceHits
		totalMisses += tr.latestInfo.KeyspaceMisses
	}
	if totalHits+totalMisses > 0 {
		rep.LifetimeHitRatePct = model.Round2(float64(totalHits) * 100.0 / float64(totalHits+totalMisses))
	}

	return rep
}

func buildNodeRTTStats(trackers []statNodeTracker) []NodeRTTStat {
	nodes := make([]NodeRTTStat, 0, len(trackers))
	for _, tr := range trackers {
		stat := NodeRTTStat{
			Addr:    tr.target.addr,
			Role:    tr.target.role,
			Samples: len(tr.rtts),
			Errors:  tr.pingErrors,
		}
		if len(tr.rtts) > 0 {
			stat.JitterMs = computeRTTJitterMs(tr.rtts)
			sorted := slices.Clone(tr.rtts)
			slices.Sort(sorted)
			stat.MinMs = round3(sorted[0])
			stat.P50Ms = round3(model.PercentileFloat64(sorted, 0.50))
			stat.P95Known = len(sorted) >= 20
			if stat.P95Known {
				stat.P95Ms = round3(model.PercentileFloat64(sorted, 0.95))
			}
			stat.P99Known = len(sorted) >= 100
			if stat.P99Known {
				stat.P99Ms = round3(model.PercentileFloat64(sorted, 0.99))
			}
			stat.MaxMs = round3(sorted[len(sorted)-1])
		}
		nodes = append(nodes, stat)
	}
	slices.SortFunc(nodes, func(a, b NodeRTTStat) int {
		if a.Role != b.Role {
			if a.Role == "primary" {
				return -1
			}
			if b.Role == "primary" {
				return 1
			}
		}
		return cmp.Compare(a.Addr, b.Addr)
	})
	return nodes
}

func computeRTTJitterMs(rtts []float64) float64 {
	if len(rtts) < 2 {
		return 0
	}
	var sum float64
	for i := 1; i < len(rtts); i++ {
		sum += math.Abs(rtts[i] - rtts[i-1])
	}
	return model.Round2(sum / float64(len(rtts)-1))
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}
