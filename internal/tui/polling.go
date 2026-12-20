package tui

import (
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
	refreshInterval        = 5 * time.Second
	clientsRefreshInterval = 30 * time.Second
	metaRefreshInterval    = 60 * time.Second
	defaultScanSampleSize  = 2000
	deepScanSampleSize     = 10000
	defaultScanTopN        = 500
	hotKeysSampleSize      = 2000
	hotKeysTopN            = 30
)

type tickMsg struct{}

type clusterSnapshotMsg struct {
	seq            int
	profileGen     int
	fetchedAt      time.Time
	pollMs         int64
	doctorRep      *doctor.Report
	topo           *client.Topology
	slowlog        []client.SlowlogEntry
	latency        []client.LatencyEvent
	clients        []client.ClientConn
	streams        []client.StreamInfo
	cfg            map[string]string
	acls           []string
	warnings       []string
	metaFetched    bool
	clientsFetched bool
	streamsFetched bool
	slowlogErr     error
	latencyErr     error
	clientsErr     error
	streamsErr     error
	err            error
}

type clientsFetchMsg struct {
	profileGen int
	fetchedAt  time.Time
	clients    []client.ClientConn
	err        error
}

type streamsFetchMsg struct {
	profileGen int
	streams    []client.StreamInfo
	err        error
}

type prefixScanMsg struct {
	scanSeq    int
	profileGen int
	report     *model.PrefixReport
	err        error
}

type hotKeysScanMsg struct {
	hotKeysSeq int
	profileGen int
	report     *client.HotKeysReport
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

func (m Model) basePollCtx() context.Context {
	if m.pollCtx != nil {
		return m.pollCtx
	}
	return context.Background()
}

func (m Model) shouldFetchMeta() bool {
	if m.cachedMetaAt.IsZero() || time.Since(m.cachedMetaAt) >= metaRefreshInterval {
		return true
	}
	return len(m.cachedConfig) == 0 && len(m.cachedACLs) == 0
}

func (m Model) shouldFetchClients(force bool) bool {
	if force || m.activeView == ViewClients {
		return true
	}
	return m.clientsFetchedAt.IsZero() || time.Since(m.clientsFetchedAt) >= clientsRefreshInterval
}

func (m Model) fetchClusterCmd(seq int) tea.Cmd {
	return m.fetchCluster(seq, false)
}

type clusterPollRequest struct {
	seq           int
	profileGen    int
	activeView    ViewID
	needMeta      bool
	needClients   bool
	cachedClients []client.ClientConn
	cachedCfg     map[string]string
	cachedACLs    []string
	prefixRep     *model.PrefixReport
}

func (m Model) fetchCluster(seq int, forceClients bool) tea.Cmd {
	c := m.client
	parentCtx := m.basePollCtx()
	req := clusterPollRequest{
		seq:           seq,
		profileGen:    m.profileGen,
		activeView:    m.activeView,
		needMeta:      m.shouldFetchMeta(),
		needClients:   m.shouldFetchClients(forceClients),
		cachedClients: m.clients,
		cachedCfg:     m.cachedConfig,
		cachedACLs:    m.cachedACLs,
		prefixRep:     m.prefixRep,
	}

	return func() tea.Msg {
		return executeClusterPoll(parentCtx, c, req)
	}
}

func executeClusterPoll(parentCtx context.Context, c *client.Client, req clusterPollRequest) clusterSnapshotMsg {
	start := time.Now()
	if c == nil {
		return clusterSnapshotMsg{
			seq:        req.seq,
			profileGen: req.profileGen,
			fetchedAt:  time.Now(),
			err:        fmt.Errorf("no client configured"),
		}
	}

	ctx, cancel := context.WithTimeout(parentCtx, cmdTimeout(c, 8*time.Second))
	defer cancel()

	topo, topoErr := c.DiscoverTopology(ctx)
	if topoErr != nil {
		return clusterSnapshotMsg{
			seq:        req.seq,
			profileGen: req.profileGen,
			fetchedAt:  time.Now(),
			pollMs:     time.Since(start).Milliseconds(),
			err:        topoErr,
		}
	}

	msg := collectClusterTelemetry(ctx, c, topo, req)
	msg.seq = req.seq
	msg.profileGen = req.profileGen
	msg.fetchedAt = time.Now()
	msg.pollMs = time.Since(start).Milliseconds()
	msg.topo = topo
	msg.doctorRep = doctor.EvaluateSnapshot(doctor.SnapshotInput{
		Target:       c.Target(),
		Topology:     topo,
		Slowlog:      msg.slowlog,
		Latency:      msg.latency,
		Clients:      msg.clients,
		Config:       msg.cfg,
		ACLs:         msg.acls,
		PrefixReport: req.prefixRep,
		Warnings:     msg.warnings,
	})
	return msg
}

func collectClusterTelemetry(ctx context.Context, c *client.Client, topo *client.Topology, req clusterPollRequest) clusterSnapshotMsg {
	var (
		wg     sync.WaitGroup
		warnMu sync.Mutex
		msg    = clusterSnapshotMsg{
			clients:        req.cachedClients,
			cfg:            req.cachedCfg,
			acls:           req.cachedACLs,
			metaFetched:    req.needMeta,
			clientsFetched: req.needClients,
			streamsFetched: req.activeView == ViewStreams,
		}
	)

	addWarn := func(text string) {
		if text == "" {
			return
		}
		warnMu.Lock()
		msg.warnings = append(msg.warnings, text)
		warnMu.Unlock()
	}

	wg.Go(func() {
		entries, err := c.SlowlogWithTopology(ctx, topo, 128)
		if err != nil {
			msg.slowlogErr = err
			addWarn(fmt.Sprintf("SLOWLOG unavailable: %s", err.Error()))
			return
		}
		msg.slowlog = entries
	})
	wg.Go(func() {
		events, err := c.LatencyEventsWithTopology(ctx, topo)
		if err != nil {
			msg.latencyErr = err
			addWarn(fmt.Sprintf("LATENCY LATEST unavailable: %s", err.Error()))
			return
		}
		msg.latency = events
	})
	if req.needClients {
		wg.Go(func() {
			conns, err := c.ClientsWithTopology(ctx, topo, 256)
			if err != nil {
				msg.clientsErr = err
				addWarn(fmt.Sprintf("CLIENT LIST unavailable: %s", err.Error()))
				return
			}
			msg.clients = conns
		})
	}
	if req.needMeta {
		launchMetaTelemetry(&wg, ctx, c, addWarn, &msg.cfg, &msg.acls)
	}
	if msg.streamsFetched {
		wg.Go(func() {
			stList, stWarns, err := c.StreamsWithTopology(ctx, topo, "*", 50)
			for _, w := range stWarns {
				addWarn(w)
			}
			if err != nil {
				msg.streamsErr = err
				return
			}
			msg.streams = stList
		})
	}

	wg.Wait()
	slices.Sort(msg.warnings)
	return msg
}

func launchMetaTelemetry(wg *sync.WaitGroup, ctx context.Context, c *client.Client, addWarn func(string), cfgOut *map[string]string, aclsOut *[]string) {
	wg.Go(func() {
		cfgMap, warn, err := c.ConfigGet(ctx, "*")
		addWarn(warn)
		if err != nil {
			addWarn(fmt.Sprintf("CONFIG GET unavailable: %s", err.Error()))
			return
		}
		*cfgOut = cfgMap
	})
	wg.Go(func() {
		list, warn, err := c.ACLList(ctx)
		addWarn(warn)
		if err != nil {
			addWarn(fmt.Sprintf("ACL LIST unavailable: %s", err.Error()))
			return
		}
		*aclsOut = list
	})
}

func (m Model) fetchClientsCmd() tea.Cmd {
	c := m.client
	gen := m.profileGen
	parentCtx := m.basePollCtx()
	topo := m.topo
	return func() tea.Msg {
		if c == nil {
			return clientsFetchMsg{profileGen: gen, err: fmt.Errorf("no client configured")}
		}
		ctx, cancel := context.WithTimeout(parentCtx, cmdTimeout(c, 8*time.Second))
		defer cancel()

		conns, err := c.ClientsWithTopology(ctx, topo, 256)
		return clientsFetchMsg{
			profileGen: gen,
			fetchedAt:  time.Now(),
			clients:    conns,
			err:        err,
		}
	}
}

func (m Model) fetchStreamsCmd() tea.Cmd {
	c := m.client
	gen := m.profileGen
	parentCtx := m.basePollCtx()
	topo := m.topo
	return func() tea.Msg {
		if c == nil {
			return streamsFetchMsg{profileGen: gen, err: fmt.Errorf("no client configured")}
		}
		ctx, cancel := context.WithTimeout(parentCtx, cmdTimeout(c, 8*time.Second))
		defer cancel()

		streams, _, err := c.StreamsWithTopology(ctx, topo, "*", 50)
		return streamsFetchMsg{
			profileGen: gen,
			streams:    streams,
			err:        err,
		}
	}
}

func (m Model) runPrefixScanCmd(scanSeq, sampleSize int, sortBy string) tea.Cmd {
	c := m.client
	gen := m.profileGen
	parentCtx := m.basePollCtx()
	if sampleSize <= 0 {
		sampleSize = defaultScanSampleSize
	}
	return func() tea.Msg {
		if c == nil {
			return prefixScanMsg{scanSeq: scanSeq, profileGen: gen, err: fmt.Errorf("no client configured")}
		}
		ctx, cancel := context.WithTimeout(parentCtx, cmdTimeout(c, 30*time.Second))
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

func (m Model) runHotKeysCmd(hotKeysSeq int) tea.Cmd {
	c := m.client
	gen := m.profileGen
	parentCtx := m.basePollCtx()
	return func() tea.Msg {
		if c == nil {
			return hotKeysScanMsg{hotKeysSeq: hotKeysSeq, profileGen: gen, err: fmt.Errorf("no client configured")}
		}
		ctx, cancel := context.WithTimeout(parentCtx, cmdTimeout(c, 30*time.Second))
		defer cancel()

		rep, err := c.ProfileHotKeys(ctx, client.HotKeysOptions{
			SampleSize:    hotKeysSampleSize,
			TopN:          hotKeysTopN,
			PreferReplica: false,
		})
		return hotKeysScanMsg{
			hotKeysSeq: hotKeysSeq,
			profileGen: gen,
			report:     rep,
			err:        err,
		}
	}
}

func (m Model) fetchStreamInspectCmd(key string) tea.Cmd {
	c := m.client
	gen := m.profileGen
	parentCtx := m.basePollCtx()
	return func() tea.Msg {
		if c == nil {
			return streamInspectMsg{profileGen: gen, key: key, err: fmt.Errorf("no client configured")}
		}
		ctx, cancel := context.WithTimeout(parentCtx, cmdTimeout(c, 8*time.Second))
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
	parentCtx := m.basePollCtx()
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
		ctx, cancel := context.WithTimeout(parentCtx, cmdTimeout(c, 15*time.Second))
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
	parentCtx := m.basePollCtx()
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
		ctx, cancel := context.WithTimeout(parentCtx, cmdTimeout(c, 15*time.Second))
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
