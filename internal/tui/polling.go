package tui

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
	"github.com/GBerghoff/keystat/internal/scan"
)

const (
	refreshInterval       = 5 * time.Second
	defaultScanSampleSize = 2000
	deepScanSampleSize    = 10000
	defaultScanTopN       = 500
	dominantNoTTLMinBytes = 1 << 20 // 1 MiB
	dominantNoTTLMinPct   = 95.0
)

type tickMsg struct{}

type clusterSnapshotMsg struct {
	seq        int
	profileGen int
	fetchedAt  time.Time
	pollMs     int64
	doctorRep  *doctor.Report
	topo       *client.Topology
	slowlog    []client.SlowlogEntry
	latency    []client.LatencyEvent
	clients    []client.ClientConn
	streams    []client.StreamInfo
	slowlogErr error
	latencyErr error
	clientsErr error
	streamsErr error
	err        error
}

type prefixScanMsg struct {
	scanSeq    int
	profileGen int
	report     *model.PrefixReport
	err        error
}

type streamInspectMsg struct {
	profileGen int
	key        string
	inspection *client.KeyInspection
	err        error
}

type workbenchResultMsg struct {
	profileGen int
	mode       WorkbenchMode
	command    string
	wasWrite   bool
	durationMs int64
	respVal    *resp.Value
	inspectVal *client.KeyInspection
	err        error
}

func scheduleTickCmd() tea.Cmd {
	return tea.Tick(refreshInterval, func(time.Time) tea.Msg {
		return tickMsg{}
	})
}

func cmdTimeout(c *client.Client, minDur time.Duration) time.Duration {
	if c == nil || c.Target() == nil {
		return minDur
	}
	return max(minDur, c.Target().Timeout)
}

func (m Model) fetchClusterCmd(seq int) tea.Cmd {
	c := m.client
	gen := m.profileGen
	return func() tea.Msg {
		start := time.Now()
		if c == nil {
			return clusterSnapshotMsg{
				seq:        seq,
				profileGen: gen,
				fetchedAt:  time.Now(),
				err:        fmt.Errorf("no client configured"),
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout(c, 8*time.Second))
		defer cancel()

		var (
			wg         sync.WaitGroup
			docRep     *doctor.Report
			docErr     error
			topo       *client.Topology
			topoErr    error
			slowlog    []client.SlowlogEntry
			slowlogErr error
			latency    []client.LatencyEvent
			latencyErr error
			clients    []client.ClientConn
			clientsErr error
			streams    []client.StreamInfo
			streamsErr error
		)

		wg.Add(6)
		go func() {
			defer wg.Done()
			docRep, docErr = doctor.Run(ctx, c, doctor.Options{SkipSample: true})
		}()
		go func() {
			defer wg.Done()
			topo, topoErr = c.DiscoverTopology(ctx)
		}()
		go func() {
			defer wg.Done()
			slowlog, slowlogErr = c.Slowlog(ctx, 128)
		}()
		go func() {
			defer wg.Done()
			latency, latencyErr = c.LatencyEvents(ctx)
		}()
		go func() {
			defer wg.Done()
			clients, clientsErr = c.Clients(ctx, 256)
		}()
		go func() {
			defer wg.Done()
			streams, streamsErr = c.Streams(ctx, "*", 50)
		}()
		wg.Wait()

		topErr := topoErr
		if topErr == nil && docErr != nil && topo == nil {
			topErr = docErr
		}
		if docRep == nil && topo != nil && docErr == nil {
			docRep = &doctor.Report{Summary: doctor.Summary{Status: "ok", Mode: topo.Mode, Nodes: len(topo.Nodes)}}
		}

		return clusterSnapshotMsg{
			seq:        seq,
			profileGen: gen,
			fetchedAt:  time.Now(),
			pollMs:     time.Since(start).Milliseconds(),
			doctorRep:  docRep,
			topo:       topo,
			slowlog:    slowlog,
			latency:    latency,
			clients:    clients,
			streams:    streams,
			slowlogErr: slowlogErr,
			latencyErr: latencyErr,
			clientsErr: clientsErr,
			streamsErr: streamsErr,
			err:        topErr,
		}
	}
}

func (m Model) runPrefixScanCmd(scanSeq, sampleSize int, sortBy string) tea.Cmd {
	c := m.client
	gen := m.profileGen
	if sampleSize <= 0 {
		sampleSize = defaultScanSampleSize
	}
	return func() tea.Msg {
		if c == nil {
			return prefixScanMsg{scanSeq: scanSeq, profileGen: gen, err: fmt.Errorf("no client configured")}
		}
		ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout(c, 30*time.Second))
		defer cancel()

		rep, err := scan.Run(ctx, c, scan.Options{
			SampleSize:    sampleSize,
			PreferReplica: true,
			TopN:          defaultScanTopN,
			SortBy:        sortBy,
		})
		return prefixScanMsg{
			scanSeq:    scanSeq,
			profileGen: gen,
			report:     rep,
			err:        err,
		}
	}
}

func (m Model) fetchStreamInspectCmd(key string) tea.Cmd {
	c := m.client
	gen := m.profileGen
	return func() tea.Msg {
		if c == nil {
			return streamInspectMsg{profileGen: gen, key: key, err: fmt.Errorf("no client configured")}
		}
		ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout(c, 8*time.Second))
		defer cancel()

		ins, err := c.InspectKey(ctx, key, 10)
		return streamInspectMsg{
			profileGen: gen,
			key:        key,
			inspection: ins,
			err:        err,
		}
	}
}

func (m Model) execWorkbenchCmd(args []string, displayCmd string, wasWrite bool) tea.Cmd {
	c := m.client
	gen := m.profileGen
	argsCopy := slices.Clone(args)
	return func() tea.Msg {
		start := time.Now()
		if c == nil {
			return workbenchResultMsg{
				profileGen: gen,
				mode:       WorkbenchCMD,
				command:    displayCmd,
				wasWrite:   wasWrite,
				err:        fmt.Errorf("no client configured"),
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout(c, 15*time.Second))
		defer cancel()

		val, err := c.Do(ctx, argsCopy...)
		dur := time.Since(start).Milliseconds()
		if err != nil {
			return workbenchResultMsg{
				profileGen: gen,
				mode:       WorkbenchCMD,
				command:    displayCmd,
				wasWrite:   wasWrite,
				durationMs: dur,
				err:        err,
			}
		}
		val = client.RedactReply(argsCopy, val)
		return workbenchResultMsg{
			profileGen: gen,
			mode:       WorkbenchCMD,
			command:    displayCmd,
			wasWrite:   wasWrite,
			durationMs: dur,
			respVal:    &val,
		}
	}
}

func (m Model) execWorkbenchInspectCmd(key string) tea.Cmd {
	c := m.client
	gen := m.profileGen
	displayKey := redact.SanitizeInline(redact.RedactString(key))
	return func() tea.Msg {
		start := time.Now()
		if c == nil {
			return workbenchResultMsg{
				profileGen: gen,
				mode:       WorkbenchInspect,
				command:    displayKey,
				err:        fmt.Errorf("no client configured"),
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout(c, 15*time.Second))
		defer cancel()

		ins, err := c.InspectKey(ctx, key, 25)
		dur := time.Since(start).Milliseconds()
		if err != nil {
			return workbenchResultMsg{
				profileGen: gen,
				mode:       WorkbenchInspect,
				command:    displayKey,
				durationMs: dur,
				err:        err,
			}
		}
		return workbenchResultMsg{
			profileGen: gen,
			mode:       WorkbenchInspect,
			command:    displayKey,
			durationMs: dur,
			inspectVal: ins,
		}
	}
}

// mergeMissingTTLFinding keeps MISSING_TTL_DOMINANT_PREFIX visible in Triage when a cached
// prefix scan has identified a dominant prefix (>= 1 MiB and >= 95% no-TTL keys).
func mergeMissingTTLFinding(findings []doctor.Finding, rep *model.PrefixReport) []doctor.Finding {
	out := slices.Clone(findings)
	if rep == nil || len(rep.Prefixes) == 0 {
		return out
	}
	for _, f := range out {
		if f.Code == "MISSING_TTL_DOMINANT_PREFIX" {
			return out
		}
	}

	var matched []string
	for _, p := range rep.Prefixes {
		if p.EstBytes >= dominantNoTTLMinBytes && p.NoTTLPct >= dominantNoTTLMinPct {
			matched = append(matched, redact.SanitizeInline(p.Pattern))
		}
	}
	if len(matched) == 0 {
		return out
	}
	slices.Sort(matched)
	matched = slices.Compact(matched)

	out = append(out, doctor.Finding{
		Code:        "MISSING_TTL_DOMINANT_PREFIX",
		Severity:    doctor.SeverityWarning,
		Title:       "Dominant keyspace prefix lacks TTL expiration",
		Explanation: fmt.Sprintf("%d prefix(es) hold >= 1 MiB estimated memory with >= 95%% of keys having no TTL, risking unbounded memory growth.", len(matched)),
		Fix:         "Inspect these prefixes in 2:Prefixes and set explicit EX/PX expirations on write paths.",
		Prefixes:    matched,
	})
	slices.SortFunc(out, func(a, b doctor.Finding) int {
		if c := cmp.Compare(severityOrder(a.Severity), severityOrder(b.Severity)); c != 0 {
			return c
		}
		return cmp.Compare(a.Code, b.Code)
	})
	return out
}

func severityOrder(s doctor.Severity) int {
	switch s {
	case doctor.SeverityCritical:
		return 0
	case doctor.SeverityWarning:
		return 1
	default:
		return 2
	}
}
