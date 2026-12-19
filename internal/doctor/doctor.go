// Package doctor runs live health diagnostics and produces actionable findings
// for Valkey and Redis standalone, sentinel, and cluster deployments.
package doctor

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"sync"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/scan"
)

const (
	defaultSampleKeys = 400
	defaultSlowlogN   = 32
	defaultClientsN   = 64
)

// Severity indicates the operational urgency of a diagnostic finding.
type Severity string

const (
	// SeverityInfo reports non-urgent observations.
	SeverityInfo Severity = "info"
	// SeverityWarning reports degraded conditions or misconfigurations needing attention.
	SeverityWarning Severity = "warning"
	// SeverityCritical reports active outages or imminent failure conditions.
	SeverityCritical Severity = "critical"
)

// Finding describes a single actionable diagnostic issue discovered by Run.
type Finding struct {
	Code        string   `json:"code"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Explanation string   `json:"explanation"`
	Fix         string   `json:"fix"`
	Nodes       []string `json:"nodes,omitempty"`
	Prefixes    []string `json:"prefixes,omitempty"`
}

// Summary aggregates cluster-wide health and resource utilization metrics.
type Summary struct {
	Engine              string  `json:"engine,omitempty"`
	Version             string  `json:"version,omitempty"`
	Mode                string  `json:"mode,omitempty"`
	Status              string  `json:"status"`
	Nodes               int     `json:"nodes"`
	Primaries           int     `json:"primaries"`
	Replicas            int     `json:"replicas"`
	TotalKeys           int64   `json:"total_keys"`
	UsedMemory          int64   `json:"used_memory"`
	MaxMemory           int64   `json:"max_memory"`
	MaxMemPct           float64 `json:"max_mem_pct"`
	MaxFragRatio        float64 `json:"max_frag_ratio"`
	OpsPerSec           int64   `json:"ops_per_sec"`
	HitRatePct          float64 `json:"hit_rate_pct"`
	EvictedKeys         int64   `json:"evicted_keys"`
	ConnectedClients    int64   `json:"connected_clients"`
	BlockedClients      int64   `json:"blocked_clients"`
	RejectedConnections int64   `json:"rejected_connections"`
}

// Report is the complete diagnostic output returned by Run.
type Report struct {
	Target   string    `json:"target"`
	Summary  Summary   `json:"summary"`
	Findings []Finding `json:"findings"`
	Warnings []string  `json:"warnings,omitempty"`
	ExitCode int       `json:"exit_code"`
}

// Options configures diagnostic data collection.
type Options struct {
	SampleKeys int
	SkipSample bool
}

type diagnosticInput struct {
	target    *config.ResolvedTarget
	topo      *client.Topology
	slowlog   []client.SlowlogEntry
	latency   []client.LatencyEvent
	clients   []client.ClientConn
	cfg       map[string]string
	acls      []string
	prefixRep *model.PrefixReport
}

// Run collects topology, runtime stats, slowlog, latency, client buffers, config,
// ACLs, and an optional keyspace sample concurrently, then evaluates diagnostic rules.
func Run(ctx context.Context, c *client.Client, opts Options) (*Report, error) {
	if c == nil {
		return nil, exitcode.New(exitcode.BadRequest, "nil client", nil)
	}

	sampleKeys := opts.SampleKeys
	if sampleKeys <= 0 {
		sampleKeys = defaultSampleKeys
	}

	input, warnings, err := collectDiagnostics(ctx, c, sampleKeys, opts.SkipSample)
	if err != nil {
		return nil, err
	}

	return buildReport(input, warnings), nil
}

func collectDiagnostics(ctx context.Context, c *client.Client, sampleKeys int, skipSample bool) (diagnosticInput, []string, error) {
	var (
		wg       sync.WaitGroup
		warnMu   sync.Mutex
		warnings []string

		topo    *client.Topology
		topoErr error
		slowlog []client.SlowlogEntry
		latency []client.LatencyEvent
		clients []client.ClientConn
		cfgMap  map[string]string
		acls    []string
		prefRep *model.PrefixReport
	)

	addWarn := func(msg string) {
		if msg == "" {
			return
		}
		warnMu.Lock()
		warnings = append(warnings, msg)
		warnMu.Unlock()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		topo, topoErr = c.DiscoverTopology(ctx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		entries, err := c.Slowlog(ctx, defaultSlowlogN)
		if err != nil {
			addWarn(fmt.Sprintf("SLOWLOG unavailable: %s", err.Error()))
			return
		}
		slowlog = entries
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		events, err := c.LatencyEvents(ctx)
		if err != nil {
			addWarn(fmt.Sprintf("LATENCY LATEST unavailable: %s", err.Error()))
			return
		}
		latency = events
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		conns, err := c.Clients(ctx, defaultClientsN)
		if err != nil {
			addWarn(fmt.Sprintf("CLIENT LIST unavailable: %s", err.Error()))
			return
		}
		clients = conns
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		m, warn, err := c.ConfigGet(ctx, "*")
		if warn != "" {
			addWarn(warn)
		}
		if err != nil {
			addWarn(fmt.Sprintf("CONFIG GET unavailable: %s", err.Error()))
			return
		}
		cfgMap = m
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		list, warn, err := c.ACLList(ctx)
		if warn != "" {
			addWarn(warn)
		}
		if err != nil {
			addWarn(fmt.Sprintf("ACL LIST unavailable: %s", err.Error()))
			return
		}
		acls = list
	}()

	if !skipSample {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := scan.Run(ctx, c, scan.Options{
				SampleSize:    sampleKeys,
				PreferReplica: true,
			})
			if err != nil {
				addWarn(fmt.Sprintf("keyspace sample unavailable: %s", err.Error()))
				return
			}
			prefRep = rep
		}()
	}

	wg.Wait()
	if topoErr != nil {
		return diagnosticInput{}, nil, topoErr
	}

	slices.Sort(warnings)
	return diagnosticInput{
		target:    c.Target(),
		topo:      topo,
		slowlog:   slowlog,
		latency:   latency,
		clients:   clients,
		cfg:       cfgMap,
		acls:      acls,
		prefixRep: prefRep,
	}, warnings, nil
}

func buildReport(in diagnosticInput, warnings []string) *Report {
	summary := buildSummary(in.topo)
	findings := evaluateRules(in)
	sortFindings(findings)

	status := "ok"
	code := exitcode.OK
	for _, f := range findings {
		if f.Severity == SeverityCritical {
			status = "fail"
			code = exitcode.Critical
			break
		}
		if f.Severity == SeverityWarning {
			status = "warn"
			code = exitcode.Warning
		}
	}
	summary.Status = status

	targetDisplay := ""
	if in.target != nil {
		targetDisplay = in.target.DisplayURL
		if targetDisplay == "" {
			targetDisplay = redact.SanitizeInline(in.target.Addr)
		}
	}

	return &Report{
		Target:   targetDisplay,
		Summary:  summary,
		Findings: findings,
		Warnings: warnings,
		ExitCode: code,
	}
}

func buildSummary(topo *client.Topology) Summary {
	if topo == nil {
		return Summary{}
	}
	s := Summary{
		Mode:  topo.Mode,
		Nodes: len(topo.Nodes),
	}

	var (
		hasPrimaryMetrics bool
		hits              int64
		misses            int64
		fallbackKeys      int64
		fallbackUsedMem   int64
		fallbackMaxMem    int64
		fallbackHits      int64
		fallbackMisses    int64
	)

	for _, n := range topo.Nodes {
		if n.Role == "replica" {
			s.Replicas++
		} else {
			s.Primaries++
		}
		if n.Err != "" {
			continue
		}
		if s.Engine == "" && n.Info.Engine != "" {
			s.Engine = n.Info.Engine
			s.Version = n.Info.Version
		}
		if n.Info.MemFragmentationRatio > s.MaxFragRatio {
			s.MaxFragRatio = n.Info.MemFragmentationRatio
		}
		s.OpsPerSec += n.Info.InstantaneousOpsPerSec
		s.EvictedKeys += n.Info.EvictedKeys
		s.ConnectedClients += n.Info.ConnectedClients
		s.BlockedClients += n.Info.BlockedClients
		s.RejectedConnections += n.Info.RejectedConnections

		if n.Role == "primary" {
			hasPrimaryMetrics = true
			s.TotalKeys += n.TotalKeys
			s.UsedMemory += n.Info.UsedMemory
			s.MaxMemory += n.Info.MaxMemory
			hits += n.Info.KeyspaceHits
			misses += n.Info.KeyspaceMisses
		} else {
			fallbackKeys += n.TotalKeys
			fallbackUsedMem += n.Info.UsedMemory
			fallbackMaxMem += n.Info.MaxMemory
			fallbackHits += n.Info.KeyspaceHits
			fallbackMisses += n.Info.KeyspaceMisses
		}
	}

	if !hasPrimaryMetrics {
		s.TotalKeys = fallbackKeys
		s.UsedMemory = fallbackUsedMem
		s.MaxMemory = fallbackMaxMem
		hits = fallbackHits
		misses = fallbackMisses
	}

	if s.MaxMemory > 0 {
		s.MaxMemPct = round2(float64(s.UsedMemory) * 100 / float64(s.MaxMemory))
	}
	if hits+misses > 0 {
		s.HitRatePct = round2(float64(hits) * 100 / float64(hits+misses))
	}
	s.MaxFragRatio = round2(s.MaxFragRatio)
	return s
}

func sortFindings(findings []Finding) {
	slices.SortFunc(findings, func(a, b Finding) int {
		if c := cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)); c != 0 {
			return c
		}
		return cmp.Compare(a.Code, b.Code)
	})
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityWarning:
		return 1
	default:
		return 2
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
