package tui

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
	"github.com/GBerghoff/keystat/internal/resp"
	"github.com/GBerghoff/keystat/internal/ui"
)

type pollDeltaBaseline struct {
	at       time.Time
	commands int64
	hits     int64
	misses   int64
	evicted  int64
	valid    bool
}

type liveDeltaStats struct {
	valid      bool
	opsPerSec  int64
	hitKnown   bool
	hitRatePct float64
	evictedSec float64
}

// Options configures optional TUI profile context, history persistence, and clipboard behavior.
type Options struct {
	ConfigPath         string
	ProfileName        string
	HistoryPath        string
	DisableOSClipboard bool
}

// Model implements the Bubble Tea v2 tea.Model for the 7-workspace keystat TUI.
type Model struct {
	client             *client.Client
	styles             ui.Styles
	readOnly           bool
	configPath         string
	profileName        string
	historyPath        string
	disableOSClipboard bool

	width  int
	height int

	activeView ViewID
	overlay    OverlayID
	navStack   []navCrumb

	doctorRep        *doctor.Report
	topo             *client.Topology
	prefixRep        *model.PrefixReport
	hotKeysMode      bool
	hotKeysRep       *client.HotKeysReport
	hotKeysLoading   bool
	hotKeysSeq       int
	streams          []client.StreamInfo
	streamsLoaded    bool
	streamsLoading   bool
	slowlog          []client.SlowlogEntry
	latencyEvents    []client.LatencyEvent
	clients          []client.ClientConn
	clientsFetchedAt time.Time
	clientsLoading   bool
	cachedConfig     map[string]string
	cachedACLs       []string
	cachedMetaAt     time.Time
	lastWarnings     []string

	pollCtx    context.Context
	pollCancel context.CancelFunc
	prevPoll   pollDeltaBaseline
	liveStats  liveDeltaStats

	loading           bool
	scanning          bool
	prefixScannedOnce bool
	scanSampleSize    int
	pollingPaused     bool
	fetchSeq          int
	scanSeq           int
	profileGen        int
	lastRefresh       time.Time
	pollMs            int64
	statusMsg         string
	statusExpiresAt   time.Time
	errMsg            string
	lastYanked        string

	tableStates map[ViewID]TableState
	filters     map[ViewID]string
	helpScroll  int

	cmdEditor    LineEditor
	paletteSel   int
	popupSel     int
	filterEditor LineEditor
	filterRevert string

	// Split Inspector state
	wrapLines               bool
	inspectorOpen           bool
	inspectorZoom           bool
	inspectorFocused        bool
	inspectorPreZoomFocused bool
	inspectorLoading        bool
	inspectorEntityKey      string
	inspectorTitle          string
	inspectorLines          []string
	inspectorRawJSON        string
	inspectorScroll         int
	streamInspectCache      map[string]*client.KeyInspection

	// 7:Workbench state
	wbMode               WorkbenchMode
	wbEditing            bool
	wbLoading            bool
	wbJSONView           bool
	wbInput              LineEditor
	wbSavedCMD           string
	wbSavedInspect       string
	wbLastHeader         string
	wbLastErr            string
	wbLastRESP           *resp.Value
	wbLastInspect        *client.KeyInspection
	wbOutputLines        []string
	wbRawJSON            string
	wbScroll             int
	wbHistory            []wbHistoryEntry
	wbHistoryIdx         int
	pendingWriteArgs     []string
	pendingWriteRedacted string

	profileList []profileEntry
	profileSel  int

	cache *viewCache
}

// NewModel constructs the root keystat TUI Model connected to c.
func NewModel(c *client.Client, styles ui.Styles, opts Options) Model {
	readOnly := c == nil || !c.AllowWrite()
	profName := strings.TrimSpace(opts.ProfileName)
	if profName == "" && c != nil && c.Target() != nil {
		profName = c.Target().ProfileName
	}
	histPath := resolveHistoryPath(opts.ConfigPath, opts.HistoryPath)
	loadedHist := loadWorkbenchHistory(histPath)
	preProfiles, preSel, _ := loadProfileEntries(opts.ConfigPath, profName)
	pollCtx, pollCancel := context.WithCancel(context.Background())

	return Model{
		client:             c,
		styles:             styles,
		readOnly:           readOnly,
		configPath:         opts.ConfigPath,
		profileName:        profName,
		historyPath:        histPath,
		disableOSClipboard: opts.DisableOSClipboard,
		pollCtx:            pollCtx,
		pollCancel:         pollCancel,
		width:              110,
		height:             32,
		activeView:         ViewTriage,
		scanSampleSize:     defaultScanSampleSize,
		loading:            true,
		fetchSeq:           1,
		tableStates: map[ViewID]TableState{
			ViewTriage:      {SortCol: 0, SortDesc: false},
			ViewPrefixes:    {SortCol: 2, SortDesc: true},
			tableKeyHotKeys: {SortCol: 2, SortDesc: true},
			ViewNodes:       {SortCol: 1, SortDesc: false},
			ViewStreams:     {SortCol: 4, SortDesc: true},
			ViewSlowlog:     {SortCol: 1, SortDesc: true},
			ViewClients:     {SortCol: 9, SortDesc: true},
		},
		filters:            map[ViewID]string{},
		wrapLines:          true,
		streamInspectCache: map[string]*client.KeyInspection{},
		wbMode:             WorkbenchCMD,
		wbInput:            NewLineEditor(""),
		wbHistory:          loadedHist,
		wbHistoryIdx:       -1,
		profileList:        preProfiles,
		profileSel:         preSel,
		cache:              &viewCache{},
	}
}

// Init schedules initial cluster snapshot polling, 5s refresh ticks, and terminal background detection.
func (m Model) Init() tea.Cmd {
	if m.styles.Color {
		return tea.Batch(m.fetchClusterCmd(m.fetchSeq), scheduleTickCmd(), tea.RequestBackgroundColor)
	}
	return tea.Batch(m.fetchClusterCmd(m.fetchSeq), scheduleTickCmd())
}

// Update handles Bubble Tea v2 messages and returns updated model state and commands.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = max(1, msg.Width)
		m.height = max(1, msg.Height)
		m.syncTableSelection(m.activeView)
		m.wbScroll = min(max(0, m.wbScroll), m.wbMaxScroll())
		m.inspectorScroll = min(max(0, m.inspectorScroll), m.inspectorMaxScroll())
		m.helpScroll = min(max(0, m.helpScroll), m.helpMaxScroll())
		return m, nil

	case tea.BackgroundColorMsg:
		m.styles = ui.NewStylesWithBg(m.styles.Color, msg.IsDark())
		m.restyleInspectorForTheme()
		m.restyleWorkbenchForTheme()
		return m, nil

	case tickMsg:
		if m.shouldPauseAutoRefresh() {
			return m, scheduleTickCmd()
		}
		m.fetchSeq++
		m.loading = true
		return m, tea.Batch(m.fetchClusterCmd(m.fetchSeq), scheduleTickCmd())

	case clusterSnapshotMsg:
		return m.handleClusterSnapshot(msg)

	case clientsFetchMsg:
		return m.handleClientsFetch(msg)

	case streamsFetchMsg:
		return m.handleStreamsFetch(msg)

	case prefixScanMsg:
		return m.handlePrefixScan(msg)

	case hotKeysScanMsg:
		return m.handleHotKeysScan(msg)

	case streamInspectMsg:
		return m.handleStreamInspect(msg), nil

	case workbenchResultMsg:
		if msg.profileGen != m.profileGen {
			return m, nil
		}
		m.applyWorkbenchResult(msg)
		if msg.wasWrite && msg.err == nil {
			m.fetchSeq++
			m.loading = true
			return m, m.fetchClusterCmd(m.fetchSeq)
		}
		return m, nil

	case tea.PasteMsg:
		return m.handlePaste(msg.Content), nil

	case tea.KeyPressMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

// View renders the strictly W x H clamped terminal viewport with AltScreen enabled.
func (m Model) View() tea.View {
	w := max(1, m.width)
	h := max(4, m.height)
	bodyHeight := max(1, h-3)

	row1, row2 := m.renderMasthead()
	bodyLines := m.renderBodyLines(bodyHeight)
	footer := m.renderFooter()

	all := make([]string, 0, h)
	all = append(all, render.Truncate(row1, w), render.Truncate(row2, w))
	for _, bl := range bodyLines {
		all = append(all, render.Truncate(bl, w))
	}
	all = append(all, render.Truncate(footer, w))
	if len(all) > h {
		all = all[:h]
	}
	for len(all) < h {
		all = append(all, "")
	}

	v := tea.NewView(strings.Join(all, "\n"))
	v.AltScreen = true
	return v
}

func (m *Model) setTimedStatus(msg string, ttl time.Duration) {
	m.statusMsg = msg
	if ttl > 0 {
		m.statusExpiresAt = time.Now().Add(ttl)
	} else {
		m.statusExpiresAt = time.Time{}
	}
}

func (m Model) activeStatusMsg() string {
	if m.statusMsg == "" {
		return ""
	}
	if !m.statusExpiresAt.IsZero() && time.Now().After(m.statusExpiresAt) {
		return ""
	}
	return m.statusMsg
}

func (m Model) shouldPauseAutoRefresh() bool {
	if m.loading || m.pollingPaused {
		return true
	}
	switch m.overlay {
	case OverlayCommand, OverlayFilter, OverlayConfirmWrite, OverlayProfiles, OverlayYank, OverlaySort:
		return true
	}
	if m.activeView == ViewWorkbench && m.wbEditing {
		return true
	}
	return false
}

func (m *Model) cancelPollCtx() {
	if m.pollCancel != nil {
		m.pollCancel()
	}
}

func (m Model) evaluateDoctorSnapshot() *doctor.Report {
	if m.topo == nil {
		return m.doctorRep
	}
	var target *config.ResolvedTarget
	if m.client != nil {
		target = m.client.Target()
	}
	return doctor.EvaluateSnapshot(doctor.SnapshotInput{
		Target:       target,
		Topology:     m.topo,
		Slowlog:      m.slowlog,
		Latency:      m.latencyEvents,
		Clients:      m.clients,
		Config:       m.cachedConfig,
		ACLs:         m.cachedACLs,
		PrefixReport: m.prefixRep,
		Warnings:     m.lastWarnings,
	})
}

func (m *Model) updateLiveDeltaStats(topo *client.Topology, at time.Time) {
	if topo == nil {
		return
	}
	var (
		hasPri    bool
		priCmds   int64
		priEvict  int64
		fbCmds    int64
		fbEvict   int64
		totalHits int64
		totalMiss int64
		reachable int
	)
	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		reachable++
		totalHits += n.Info.KeyspaceHits
		totalMiss += n.Info.KeyspaceMisses
		if n.Role == "primary" {
			hasPri = true
			priCmds += n.Info.TotalCommandsProcessed
			priEvict += n.Info.EvictedKeys
		} else {
			fbCmds += n.Info.TotalCommandsProcessed
			fbEvict += n.Info.EvictedKeys
		}
	}
	if reachable == 0 {
		return
	}
	curCmds := priCmds
	curEvict := priEvict
	if !hasPri {
		curCmds = fbCmds
		curEvict = fbEvict
	}

	if m.prevPoll.valid {
		dtSec := at.Sub(m.prevPoll.at).Seconds()
		if dtSec >= 0.5 {
			dCmd := max(int64(0), curCmds-m.prevPoll.commands)
			dHits := max(int64(0), totalHits-m.prevPoll.hits)
			dMiss := max(int64(0), totalMiss-m.prevPoll.misses)
			dEvict := max(int64(0), curEvict-m.prevPoll.evicted)

			ls := liveDeltaStats{
				valid:      true,
				opsPerSec:  int64(math.Round(float64(dCmd) / dtSec)),
				evictedSec: float64(dEvict) / dtSec,
			}
			if lookups := dHits + dMiss; lookups > 0 {
				ls.hitKnown = true
				ls.hitRatePct = float64(dHits) * 100.0 / float64(lookups)
			}
			m.liveStats = ls
		}
	}

	m.prevPoll = pollDeltaBaseline{
		at:       at,
		commands: curCmds,
		hits:     totalHits,
		misses:   totalMiss,
		evicted:  curEvict,
		valid:    true,
	}
}

func (m Model) handleClusterSnapshot(msg clusterSnapshotMsg) (tea.Model, tea.Cmd) {
	if msg.profileGen != m.profileGen || msg.seq != m.fetchSeq {
		return m, nil
	}
	m.loading = false
	m.pollMs = msg.pollMs
	if msg.err != nil {
		m.errMsg = redact.SanitizeInline(msg.err.Error())
		return m, nil
	}
	m.errMsg = ""
	m.lastRefresh = msg.fetchedAt
	if m.lastRefresh.IsZero() {
		m.lastRefresh = time.Now()
	}

	if msg.topo != nil {
		m.topo = msg.topo
		m.updateLiveDeltaStats(msg.topo, m.lastRefresh)
	}
	if msg.slowlogErr == nil {
		m.slowlog = msg.slowlog
	}
	if msg.latencyErr == nil {
		m.latencyEvents = msg.latency
	}
	if msg.clientsFetched {
		m.clientsLoading = false
		if msg.clientsErr == nil {
			m.clients = msg.clients
			m.clientsFetchedAt = m.lastRefresh
		}
	}
	if msg.metaFetched {
		m.cachedConfig = msg.cfg
		m.cachedACLs = msg.acls
		m.cachedMetaAt = m.lastRefresh
	}
	m.lastWarnings = msg.warnings
	if msg.streamsFetched {
		m.streamsLoading = false
		if msg.streamsErr == nil {
			m.streams = msg.streams
			m.streamsLoaded = true
		}
	}
	if msg.doctorRep != nil {
		m.doctorRep = msg.doctorRep
		if m.prefixRep != nil && m.topo != nil {
			m.doctorRep = m.evaluateDoctorSnapshot()
		}
	}

	m.syncTableSelection(m.activeView)
	if m.inspectorOpen {
		return m, m.syncInspectorForSelection(false)
	}
	return m, nil
}

func (m Model) handleClientsFetch(msg clientsFetchMsg) (tea.Model, tea.Cmd) {
	if msg.profileGen != m.profileGen {
		return m, nil
	}
	m.clientsLoading = false
	if msg.err != nil {
		m.errMsg = "Clients fetch failed: " + redact.SanitizeInline(msg.err.Error())
		return m, nil
	}
	m.clients = msg.clients
	m.clientsFetchedAt = msg.fetchedAt
	if m.clientsFetchedAt.IsZero() {
		m.clientsFetchedAt = time.Now()
	}
	if m.topo != nil {
		m.doctorRep = m.evaluateDoctorSnapshot()
	}
	m.syncTableSelection(ViewClients)
	if m.inspectorOpen && m.activeView == ViewClients {
		return m, m.syncInspectorForSelection(false)
	}
	return m, nil
}

func (m Model) handleStreamsFetch(msg streamsFetchMsg) (tea.Model, tea.Cmd) {
	if msg.profileGen != m.profileGen {
		return m, nil
	}
	m.streamsLoading = false
	if msg.err != nil {
		m.errMsg = "Streams fetch failed: " + redact.SanitizeInline(msg.err.Error())
		return m, nil
	}
	m.streams = msg.streams
	m.streamsLoaded = true
	m.syncTableSelection(ViewStreams)
	if m.inspectorOpen && m.activeView == ViewStreams {
		return m, m.syncInspectorForSelection(false)
	}
	return m, nil
}

func (m Model) handlePrefixScan(msg prefixScanMsg) (tea.Model, tea.Cmd) {
	if msg.profileGen != m.profileGen || msg.scanSeq != m.scanSeq {
		return m, nil
	}
	m.scanning = false
	if msg.err != nil {
		m.errMsg = "Prefix scan failed: " + redact.SanitizeInline(msg.err.Error())
		return m, nil
	}
	m.errMsg = ""
	m.prefixRep = msg.report
	if m.topo != nil {
		m.doctorRep = m.evaluateDoctorSnapshot()
	}
	m.syncTableSelection(ViewPrefixes)
	if m.activeView == ViewTriage {
		m.syncTableSelection(ViewTriage)
	}
	if m.inspectorOpen && (m.activeView == ViewPrefixes || m.activeView == ViewTriage) {
		return m, m.syncInspectorForSelection(false)
	}
	if msg.report != nil {
		m.setTimedStatus(fmt.Sprintf("Scanned %s keys (%d prefixes)", render.FormatCount(msg.report.SampledKeys), len(msg.report.Prefixes)), 3*time.Second)
	}
	return m, nil
}

func (m Model) handleHotKeysScan(msg hotKeysScanMsg) (tea.Model, tea.Cmd) {
	if msg.profileGen != m.profileGen || msg.hotKeysSeq != m.hotKeysSeq {
		return m, nil
	}
	m.hotKeysLoading = false
	if msg.err != nil {
		m.errMsg = "Hot keys scan failed: " + redact.SanitizeInline(msg.err.Error())
		return m, nil
	}
	m.errMsg = ""
	m.hotKeysRep = msg.report
	if m.hotKeysRep != nil && strings.EqualFold(strings.TrimSpace(m.hotKeysRep.RankingMode), "idletime") {
		ts := m.tableStates[tableKeyHotKeys]
		ts.SortCol = 2
		ts.SortDesc = false
		m.tableStates[tableKeyHotKeys] = ts
	} else {
		ts := m.tableStates[tableKeyHotKeys]
		ts.SortCol = 2
		ts.SortDesc = true
		m.tableStates[tableKeyHotKeys] = ts
	}
	m.syncTableSelection(ViewPrefixes)
	if m.inspectorOpen && m.activeView == ViewPrefixes && m.hotKeysMode {
		return m, m.syncInspectorForSelection(false)
	}
	if msg.report != nil {
		m.setTimedStatus(fmt.Sprintf("Profiled %s keys (%s mode, %d hot keys)", render.FormatCount(msg.report.SampledKeys), msg.report.RankingMode, len(msg.report.Keys)), 4*time.Second)
	}
	return m, nil
}

func (m Model) startHotKeysScan() (Model, tea.Cmd) {
	m.hotKeysSeq++
	m.hotKeysLoading = true
	m.setTimedStatus("Profiling hot keys (2,000 keys on primary)...", 4*time.Second)
	return m, m.runHotKeysCmd(m.hotKeysSeq)
}

func (m Model) handleStreamInspect(msg streamInspectMsg) Model {
	if msg.profileGen != m.profileGen {
		return m
	}
	m.inspectorLoading = false
	if msg.err != nil {
		m.errMsg = "Stream inspect: " + redact.SanitizeInline(msg.err.Error())
		return m
	}
	if msg.inspection != nil {
		if m.streamInspectCache == nil {
			m.streamInspectCache = map[string]*client.KeyInspection{}
		}
		m.streamInspectCache[msg.key] = msg.inspection
	}
	if m.inspectorOpen && m.activeView == ViewStreams {
		_ = m.syncInspectorForSelection(false)
	}
	return m
}

func (m Model) handlePaste(raw string) Model {
	if raw == "" {
		return m
	}
	switch m.overlay {
	case OverlayCommand:
		m.cmdEditor.InsertText(raw)
		m.paletteSel = 0
		return m
	case OverlayFilter:
		m.filterEditor.InsertText(raw)
		m.filters[m.activeView] = strings.TrimSpace(m.filterEditor.Text())
		m.syncTableSelection(m.activeView)
		return m
	}
	if m.activeView == ViewWorkbench {
		m.wbEditing = true
		m.wbInput.InsertText(raw)
	}
	return m
}

func (m Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		m.cancelPollCtx()
		return m, tea.Quit
	}
	if m.overlay != OverlayNone {
		return m.handleOverlayKey(msg)
	}
	if m.activeView == ViewWorkbench && m.wbEditing {
		return m.handleWorkbenchEditingKey(msg)
	}
	return m.handleNormalKey(msg)
}

func (m Model) handleNormalKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	ks := msg.String()
	k := msg.Key()

	switch {
	case ks == "q":
		m.cancelPollCtx()
		return m, tea.Quit
	case ks == "?":
		m.overlay = OverlayHelp
		m.helpScroll = 0
		return m, nil
	case ks == ":":
		m.overlay = OverlayCommand
		m.cmdEditor.Clear()
		m.paletteSel = 0
		return m, nil
	case ks == "P":
		return m.openProfilesOverlay(), nil
	case ks == "p":
		m.pollingPaused = !m.pollingPaused
		if m.pollingPaused {
			m.setTimedStatus("Auto-refresh paused (press p to resume)", 3*time.Second)
		} else {
			m.setTimedStatus("Auto-refresh resumed", 3*time.Second)
		}
		return m, nil
	case ks == "/":
		if m.activeView != ViewWorkbench {
			m.filterRevert = m.filters[m.activeView]
			m.filterEditor.SetText(m.filters[m.activeView])
			m.overlay = OverlayFilter
		}
		return m, nil
	case ks == "X":
		if m.filters[m.activeView] != "" {
			m.filters[m.activeView] = ""
			tk := m.activeTableKey(m.activeView)
			ts := m.tableStates[tk]
			ts.Selected = 0
			ts.Offset = 0
			ts.SelectedKey = ""
			m.tableStates[tk] = ts
			m.syncTableSelection(m.activeView)
			return m, m.syncInspectorForSelection(false)
		}
		return m, nil
	case ks == "y":
		m.overlay = OverlayYank
		m.popupSel = 0
		return m, nil
	case ks == "s":
		opts := m.buildSortOptions()
		if len(opts) > 0 {
			m.overlay = OverlaySort
			m.popupSel = m.activeSortOptionIndex(opts)
		}
		return m, nil
	case ks == "S":
		if m.activeView != ViewWorkbench {
			tk := m.activeTableKey(m.activeView)
			ts := m.tableStates[tk]
			ts.SortDesc = !ts.SortDesc
			m.tableStates[tk] = ts
			m.syncTableSelection(m.activeView)
		}
		return m, nil
	case ks == "r":
		m.fetchSeq++
		m.loading = true
		m.setTimedStatus("Refreshing snapshot...", 4*time.Second)
		cmd := m.fetchCluster(m.fetchSeq, true)
		if m.inspectorOpen {
			return m, tea.Batch(cmd, m.syncInspectorForSelection(true))
		}
		return m, cmd
	case k.Code == tea.KeyEscape || k.Code == tea.KeyBackspace:
		return m.handleEscapeOrBack()
	case ks >= "1" && ks <= "7":
		idx := int(ks[0] - '1')
		return m.switchWorkspace(orderedViews[idx])
	}

	if m.inspectorOpen {
		if k.Code == tea.KeyTab {
			m.inspectorFocused = !m.inspectorFocused
			return m, nil
		}
		if ks == "z" {
			if !m.inspectorZoom {
				m.inspectorPreZoomFocused = m.inspectorFocused
				m.inspectorZoom = true
				m.inspectorFocused = true
			} else {
				m.inspectorZoom = false
				m.inspectorFocused = m.inspectorPreZoomFocused
				m.inspectorPreZoomFocused = false
			}
			m.syncTableSelection(m.activeView)
			m.inspectorScroll = min(max(0, m.inspectorScroll), m.inspectorMaxScroll())
			return m, nil
		}
		if ks == "w" {
			m.wrapLines = !m.wrapLines
			m.inspectorScroll = min(max(0, m.inspectorScroll), m.inspectorMaxScroll())
			return m, nil
		}
		if m.inspectorFocused {
			return m.handleFocusedInspectorKey(msg), nil
		}
	}

	return m.handleViewKey(msg)
}

func (m Model) activeTableKey(v ViewID) ViewID {
	if v == ViewPrefixes && m.hotKeysMode {
		return tableKeyHotKeys
	}
	return v
}

func (m Model) activeSortOptionIndex(opts []sortOption) int {
	curCol := m.tableStates[m.activeTableKey(m.activeView)].SortCol
	for i, o := range opts {
		if o.Col == curCol {
			return i
		}
	}
	return 0
}

func (m Model) handleFocusedInspectorKey(msg tea.KeyPressMsg) Model {
	ks := msg.String()
	k := msg.Key()
	_, contentH := m.inspectorContentDimensions()
	page := max(1, contentH-1)
	maxScroll := m.inspectorMaxScroll()

	switch {
	case ks == "j", k.Code == tea.KeyDown:
		m.inspectorScroll = min(maxScroll, m.inspectorScroll+1)
	case ks == "k", k.Code == tea.KeyUp:
		m.inspectorScroll = max(0, m.inspectorScroll-1)
	case k.Code == tea.KeyPgDown, ks == "ctrl+d", ks == "]":
		m.inspectorScroll = min(maxScroll, m.inspectorScroll+page)
	case k.Code == tea.KeyPgUp, ks == "ctrl+u", ks == "[":
		m.inspectorScroll = max(0, m.inspectorScroll-page)
	case ks == "g":
		m.inspectorScroll = 0
	case ks == "G":
		m.inspectorScroll = maxScroll
	case k.Code == tea.KeySpace:
		m.closeInspector()
	}
	return m
}

func (m Model) handleWorkbenchNavKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	ks := msg.String()
	k := msg.Key()
	page := max(1, m.wbVisibleHeight()-1)
	maxScroll := m.wbMaxScroll()

	switch {
	case ks == "i", ks == "e":
		m.wbEditing = true
		return m, nil
	case k.Code == tea.KeyEnter:
		if m.wbMode == WorkbenchCMD && strings.TrimSpace(m.wbInput.Text()) != "" && m.wbLastHeader == "" && !m.wbLoading {
			return m.submitWorkbenchInput()
		}
		m.wbEditing = true
		return m, nil
	case ks == "ctrl+r":
		return m.submitWorkbenchInput()
	case ks == "m":
		if m.wbMode == WorkbenchCMD {
			m.setWorkbenchMode(WorkbenchInspect)
		} else {
			m.setWorkbenchMode(WorkbenchCMD)
		}
		m.setTimedStatus("Workbench mode: "+m.wbMode.String(), 3*time.Second)
		return m, nil
	case ks == "J":
		m.wbJSONView = !m.wbJSONView
		m.restyleWorkbenchForTheme()
		m.wbScroll = min(max(0, m.wbScroll), m.wbMaxScroll())
		return m, nil
	case ks == "w":
		m.wrapLines = !m.wrapLines
		m.wbScroll = min(max(0, m.wbScroll), m.wbMaxScroll())
		return m, nil
	case ks == "j", k.Code == tea.KeyDown:
		m.wbScroll = min(maxScroll, m.wbScroll+1)
	case ks == "k", k.Code == tea.KeyUp:
		m.wbScroll = max(0, m.wbScroll-1)
	case k.Code == tea.KeyPgDown, ks == "ctrl+d", ks == "]":
		m.wbScroll = min(maxScroll, m.wbScroll+page)
	case k.Code == tea.KeyPgUp, ks == "ctrl+u", ks == "[":
		m.wbScroll = max(0, m.wbScroll-page)
	case ks == "g":
		m.wbScroll = 0
	case ks == "G":
		m.wbScroll = maxScroll
	}
	return m, nil
}

func (m Model) handleViewKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	ks := msg.String()
	k := msg.Key()

	if m.activeView == ViewWorkbench {
		return m.handleWorkbenchNavKey(msg)
	}

	page := max(1, m.visibleTableRows(m.activeView)-1)
	switch {
	case ks == "j", k.Code == tea.KeyDown:
		return m.moveActiveTable(1)
	case ks == "k", k.Code == tea.KeyUp:
		return m.moveActiveTable(-1)
	case k.Code == tea.KeyPgDown, ks == "ctrl+d":
		return m.moveActiveTable(page)
	case k.Code == tea.KeyPgUp, ks == "ctrl+u":
		return m.moveActiveTable(-page)
	case ks == "g":
		return m.jumpActiveTable(0)
	case ks == "G":
		return m.jumpActiveTable(max(0, m.viewRowCount(m.activeView)-1))
	case k.Code == tea.KeySpace:
		if m.inspectorOpen {
			m.closeInspector()
			return m, nil
		}
		m.inspectorOpen = true
		m.inspectorFocused = false
		m.inspectorZoom = false
		m.inspectorScroll = 0
		return m, m.syncInspectorForSelection(false)
	case ks == "w":
		m.wrapLines = !m.wrapLines
		return m, nil
	case k.Code == tea.KeyEnter:
		return m.handleViewEnter()
	case m.activeView == ViewPrefixes && (ks == "H" || ks == "R" || ks == "F"):
		return m.handlePrefixActionKey(ks)
	}

	return m, nil
}

func (m Model) handleViewEnter() (tea.Model, tea.Cmd) {
	switch m.activeView {
	case ViewTriage:
		return m.pivotFromTriage()
	case ViewPrefixes:
		if m.hotKeysMode {
			return m.jumpHotKeyToWorkbench()
		}
		return m.jumpPrefixToWorkbench()
	default:
		if !m.inspectorOpen {
			m.inspectorOpen = true
			m.inspectorScroll = 0
			return m, m.syncInspectorForSelection(false)
		}
		return m, nil
	}
}

func (m Model) handlePrefixActionKey(ks string) (tea.Model, tea.Cmd) {
	switch ks {
	case "H":
		m.hotKeysMode = !m.hotKeysMode
		m.syncTableSelection(ViewPrefixes)
		if m.hotKeysMode {
			m, cmd := m.startHotKeysScan()
			if m.inspectorOpen {
				return m, tea.Batch(cmd, m.syncInspectorForSelection(false))
			}
			return m, cmd
		}
		m.setTimedStatus("Switched to Prefix Memory view", 3*time.Second)
		if m.inspectorOpen {
			return m, m.syncInspectorForSelection(false)
		}
		return m, nil
	case "R":
		if m.hotKeysMode {
			return m.startHotKeysScan()
		}
		m.scanSampleSize = defaultScanSampleSize
		m.scanSeq++
		m.scanning = true
		m.prefixScannedOnce = true
		m.setTimedStatus("Rescanning 2,000 keys (replica-preferred)...", 4*time.Second)
		return m, m.runPrefixScanCmd(m.scanSeq, m.scanSampleSize, m.prefixScanSortBy())
	case "F":
		m.hotKeysMode = false
		m.scanSampleSize = deepScanSampleSize
		m.scanSeq++
		m.scanning = true
		m.prefixScannedOnce = true
		m.setTimedStatus("Running deep 10,000-key replica-preferred scan...", 5*time.Second)
		return m, m.runPrefixScanCmd(m.scanSeq, m.scanSampleSize, m.prefixScanSortBy())
	default:
		return m, nil
	}
}

func (m Model) handleEscapeOrBack() (tea.Model, tea.Cmd) {
	if m.inspectorOpen {
		if m.inspectorZoom || m.inspectorFocused {
			m.inspectorZoom = false
			m.inspectorFocused = false
			m.inspectorPreZoomFocused = false
			m.syncTableSelection(m.activeView)
			return m, nil
		}
		m.closeInspector()
		m.syncTableSelection(m.activeView)
		return m, nil
	}
	if len(m.navStack) > 0 {
		crumb := m.navStack[len(m.navStack)-1]
		m.navStack = m.navStack[:len(m.navStack)-1]
		m.filters[crumb.targetView] = crumb.targetPrevFilter
		m.activeView = crumb.view
		m.filters[crumb.view] = crumb.filter
		ts := m.tableStates[crumb.view]
		ts.SelectedKey = crumb.selectedKey
		m.tableStates[crumb.view] = ts
		m.syncTableSelection(crumb.view)
		return m, nil
	}
	if m.filters[m.activeView] != "" {
		m.filters[m.activeView] = ""
		m.syncTableSelection(m.activeView)
		return m, nil
	}
	return m, nil
}

func (m Model) switchWorkspace(target ViewID) (tea.Model, tea.Cmd) {
	if target == m.activeView {
		return m, nil
	}
	m.activeView = target
	m.errMsg = ""
	m.statusMsg = ""
	m.statusExpiresAt = time.Time{}
	m.inspectorFocused = false
	m.inspectorZoom = false
	m.inspectorPreZoomFocused = false
	if target == ViewWorkbench {
		m.closeInspector()
		return m, nil
	}
	m.syncTableSelection(target)

	var cmds []tea.Cmd
	if m.inspectorOpen {
		if cmd := m.syncInspectorForSelection(false); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	if target == ViewPrefixes && !m.hotKeysMode && !m.prefixScannedOnce && m.prefixRep == nil && !m.scanning && m.client != nil {
		m.prefixScannedOnce = true
		m.scanSampleSize = defaultScanSampleSize
		m.scanSeq++
		m.scanning = true
		cmds = append(cmds, m.runPrefixScanCmd(m.scanSeq, m.scanSampleSize, m.prefixScanSortBy()))
	}
	if target == ViewStreams && !m.streamsLoaded && !m.streamsLoading && m.client != nil {
		m.streamsLoading = true
		cmds = append(cmds, m.fetchStreamsCmd())
	}
	if target == ViewClients && !m.clientsLoading && m.client != nil && m.isClientsCacheStale() {
		m.clientsLoading = true
		cmds = append(cmds, m.fetchClientsCmd())
	}
	return m, tea.Batch(cmds...)
}

func (m Model) isClientsCacheStale() bool {
	if m.clientsFetchedAt.IsZero() {
		return !m.loading
	}
	return time.Since(m.clientsFetchedAt) > refreshInterval
}

func (m Model) pivotFromTriage() (tea.Model, tea.Cmd) {
	f, ok := m.selectedFinding()
	if !ok {
		return m, nil
	}
	target := triagePivotView(f.Code)
	if target == ViewTriage {
		m.inspectorOpen = true
		return m, m.syncInspectorForSelection(false)
	}

	crumb := navCrumb{
		view:             ViewTriage,
		filter:           m.filters[ViewTriage],
		selectedKey:      findingEntityKey(f),
		targetView:       target,
		targetPrevFilter: m.filters[target],
		label:            "Triage:" + f.Code,
	}
	m.navStack = append(m.navStack, crumb)

	m.activeView = target
	m.closeInspector()
	if target == ViewNodes && len(f.Nodes) == 1 {
		m.filters[target] = f.Nodes[0]
	} else if target == ViewPrefixes && len(f.Prefixes) == 1 {
		m.filters[target] = f.Prefixes[0]
	}
	m.syncTableSelection(target)

	if target == ViewPrefixes && !m.prefixScannedOnce && m.prefixRep == nil && !m.scanning && m.client != nil {
		m.prefixScannedOnce = true
		m.scanSampleSize = defaultScanSampleSize
		m.scanSeq++
		m.scanning = true
		return m, m.runPrefixScanCmd(m.scanSeq, m.scanSampleSize, m.prefixScanSortBy())
	}
	if target == ViewClients && !m.clientsLoading && m.client != nil && m.isClientsCacheStale() {
		m.clientsLoading = true
		return m, m.fetchClientsCmd()
	}
	return m, nil
}

func triagePivotView(code string) ViewID {
	upper := strings.ToUpper(strings.TrimSpace(code))
	switch {
	case strings.HasPrefix(upper, "MISSING_TTL"),
		strings.HasPrefix(upper, "NOEVICTION_UNBOUNDED"),
		strings.HasPrefix(upper, "TTL_"):
		return ViewPrefixes
	case strings.Contains(upper, "SLOWLOG"), strings.HasPrefix(upper, "LATENCY_"):
		return ViewSlowlog
	case strings.HasPrefix(upper, "CLIENT_"):
		return ViewClients
	case upper == "SHARD_SKEW",
		strings.HasPrefix(upper, "NODE_"),
		strings.HasPrefix(upper, "CLUSTER_"),
		strings.HasPrefix(upper, "REPLICA_"),
		strings.HasPrefix(upper, "REPLICATION_"),
		strings.HasPrefix(upper, "STUCK_SLOT_"),
		strings.HasPrefix(upper, "NOEVICTION_"),
		strings.HasPrefix(upper, "HIGH_MEMORY_"),
		strings.HasPrefix(upper, "ACTIVE_EVICTIONS"),
		strings.HasPrefix(upper, "UNBOUNDED_"),
		strings.HasPrefix(upper, "MEMORY_"),
		strings.HasPrefix(upper, "HIGH_MEM_"),
		strings.HasPrefix(upper, "PERSISTENCE_"),
		strings.HasPrefix(upper, "FORK_COW_"):
		return ViewNodes
	default:
		return ViewTriage
	}
}

func (m Model) jumpPrefixToWorkbench() (tea.Model, tea.Cmd) {
	p, ok := m.selectedPrefix()
	if !ok {
		return m, nil
	}
	crumb := navCrumb{
		view:             ViewPrefixes,
		filter:           m.filters[ViewPrefixes],
		selectedKey:      p.Pattern,
		targetView:       ViewWorkbench,
		targetPrevFilter: m.filters[ViewWorkbench],
		label:            "Prefixes",
	}
	if concreteKey := pickConcreteKeyForPrefix(p, m.prefixRep); concreteKey != "" {
		return m.inspectKeyInWorkbench(concreteKey, crumb)
	}

	matchPat := prefixMatchPattern(p)
	m.navStack = append(m.navStack, crumb)
	m.activeView = ViewWorkbench
	m.closeInspector()
	m.setWorkbenchMode(WorkbenchCMD)
	m.wbEditing = false
	m.wbLastRESP = nil
	m.wbLastInspect = nil
	m.wbLastErr = ""
	m.wbLastHeader = ""
	m.wbOutputLines = nil
	m.wbRawJSON = ""
	m.wbScroll = 0
	m.wbInput.SetText(fmt.Sprintf("SCAN 0 MATCH %s COUNT 20", matchPat))
	m.setTimedStatus("Loaded SCAN command in Workbench (press Enter or Ctrl+R to run)", 4*time.Second)
	return m, nil
}

func (m Model) jumpHotKeyToWorkbench() (tea.Model, tea.Cmd) {
	hk, ok := m.selectedHotKey()
	if !ok || strings.TrimSpace(hk.Key) == "" {
		return m, nil
	}
	crumb := navCrumb{
		view:             ViewPrefixes,
		filter:           m.filters[ViewPrefixes],
		selectedKey:      hotKeyEntityKey(hk),
		targetView:       ViewWorkbench,
		targetPrevFilter: m.filters[ViewWorkbench],
		label:            "HotKeys",
	}
	return m.inspectKeyInWorkbench(hk.Key, crumb)
}

func (m Model) inspectKeyInWorkbench(key string, crumb navCrumb) (tea.Model, tea.Cmd) {
	m.navStack = append(m.navStack, crumb)
	m.activeView = ViewWorkbench
	m.closeInspector()
	m.setWorkbenchMode(WorkbenchInspect)
	m.wbEditing = false
	m.wbLastRESP = nil
	m.wbLastInspect = nil
	m.wbLastErr = ""
	m.wbOutputLines = nil
	m.wbRawJSON = ""
	m.wbScroll = 0
	m.wbInput.SetText(key)
	redactedKey := redact.SanitizeInline(redact.RedactString(key))
	m.wbLastHeader = "INSPECT " + redactedKey
	m.wbLoading = true
	m.appendWorkbenchHistory(WorkbenchInspect, redactedKey)
	return m, m.execWorkbenchInspectCmd(key)
}

func pickConcreteKeyForPrefix(p model.PrefixStat, rep *model.PrefixReport) string {
	if rep != nil && len(rep.TopKeys) > 0 {
		var best *model.BigKey
		for i := range rep.TopKeys {
			bk := &rep.TopKeys[i]
			if bk.Pattern != p.Pattern {
				continue
			}
			k := strings.TrimSpace(bk.Key)
			if k == "" || strings.Contains(k, redact.RedactedPlaceholder) {
				continue
			}
			if best == nil || bk.EstBytes > best.EstBytes {
				best = bk
			}
		}
		if best != nil {
			return strings.TrimSpace(best.Key)
		}
	}
	ex := strings.TrimSpace(p.ExampleKey)
	if ex != "" &&
		!strings.Contains(ex, redact.RedactedPlaceholder) &&
		(ex != p.Pattern || !strings.Contains(ex, "<")) {
		return ex
	}
	return ""
}

func prefixMatchPattern(p model.PrefixStat) string {
	top := strings.TrimSpace(redact.TopPrefix(p.Pattern, 2))
	if top == "" {
		top = strings.TrimSpace(p.TopPrefix)
	}
	// Strip placeholder segments such as <uuid> or <int> so SCAN MATCH matches literal keys.
	if idx := strings.IndexByte(top, '<'); idx >= 0 {
		top = top[:idx]
	}
	top = redact.SanitizeInline(strings.TrimSpace(top))
	if top == "" {
		return "*"
	}
	if !strings.HasSuffix(top, "*") {
		top += "*"
	}
	return top
}

func (m Model) prefixScanSortBy() string {
	switch m.tableStates[ViewPrefixes].SortCol {
	case 4:
		return "keys"
	case 5:
		return "nottl"
	default:
		return "memory"
	}
}

func (m Model) helpMaxScroll() int {
	contentH := max(1, m.height-4)
	return max(0, len(m.helpLines())-contentH)
}

func (m Model) visibleTableRows(v ViewID) int {
	bodyH := max(1, m.height-3)
	if m.inspectorOpen && !m.inspectorZoom && m.width < splitSideBySideMinWidth {
		botH := max(4, (bodyH*45)/100)
		if botH >= bodyH-2 {
			botH = max(2, bodyH/2)
		}
		bodyH = max(2, bodyH-botH)
	}
	overhead := 1
	switch v {
	case ViewTriage:
		if bodyH >= 5 {
			overhead += 2
		} else if bodyH >= 3 {
			overhead++
		}
	case ViewPrefixes:
		if bodyH >= 4 {
			overhead++
		}
	case ViewSlowlog:
		if len(m.latencyEvents) > 0 && bodyH >= 4 {
			overhead++
		}
	}
	return max(1, bodyH-overhead)
}

func (m Model) viewRowCount(v ViewID) int {
	switch v {
	case ViewTriage:
		return len(m.activeFindings())
	case ViewPrefixes:
		if m.hotKeysMode {
			return len(m.filteredHotKeys())
		}
		rows, _ := m.getFilteredPrefixes()
		return len(rows)
	case ViewNodes:
		return len(m.filteredNodes())
	case ViewStreams:
		return len(m.filteredStreams())
	case ViewSlowlog:
		return len(m.filteredSlowlog())
	case ViewClients:
		return len(m.filteredClients())
	default:
		return 0
	}
}

func (m Model) viewKeyAccessors(v ViewID) (total int, keyAt func(int) string, findKey func(string) int) {
	switch v {
	case ViewTriage:
		rows := m.activeFindings()
		return len(rows), func(i int) string { return findingEntityKey(rows[i]) }, nil
	case ViewPrefixes:
		if m.hotKeysMode {
			rows := m.filteredHotKeys()
			return len(rows), func(i int) string { return hotKeyEntityKey(rows[i]) }, nil
		}
		rows, idxMap := m.getFilteredPrefixes()
		return len(rows), func(i int) string { return rows[i].Pattern }, func(k string) int {
			if idx, ok := idxMap[k]; ok {
				return idx
			}
			return -1
		}
	case ViewNodes:
		rows := m.filteredNodes()
		return len(rows), func(i int) string { return nodeEntityKey(rows[i]) }, nil
	case ViewStreams:
		rows := m.filteredStreams()
		return len(rows), func(i int) string { return streamEntityKey(rows[i]) }, nil
	case ViewSlowlog:
		rows := m.filteredSlowlog()
		return len(rows), func(i int) string { return slowlogEntityKey(rows[i]) }, nil
	case ViewClients:
		rows, idxMap := m.getFilteredClients()
		return len(rows), func(i int) string { return clientEntityKey(rows[i]) }, func(k string) int {
			if idx, ok := idxMap[k]; ok {
				return idx
			}
			return -1
		}
	default:
		return 0, func(int) string { return "" }, nil
	}
}

func (m *Model) syncTableSelection(v ViewID) {
	if v == ViewWorkbench {
		return
	}
	tk := m.activeTableKey(v)
	total, keyAt, findKey := m.viewKeyAccessors(v)
	ts := m.tableStates[tk]
	ts.SyncVirtual(total, m.visibleTableRows(v), keyAt, findKey)
	m.tableStates[tk] = ts
}

func (m Model) moveActiveTable(delta int) (tea.Model, tea.Cmd) {
	tk := m.activeTableKey(m.activeView)
	total, keyAt, findKey := m.viewKeyAccessors(m.activeView)
	ts := m.tableStates[tk]
	ts.MoveCount(delta, total, m.visibleTableRows(m.activeView), keyAt, findKey)
	m.tableStates[tk] = ts
	if m.inspectorOpen {
		return m, m.syncInspectorForSelection(false)
	}
	return m, nil
}

func (m Model) jumpActiveTable(idx int) (tea.Model, tea.Cmd) {
	tk := m.activeTableKey(m.activeView)
	total, keyAt, findKey := m.viewKeyAccessors(m.activeView)
	ts := m.tableStates[tk]
	if total > 0 {
		ts.Selected = min(max(0, idx), total-1)
		ts.SelectedKey = keyAt(ts.Selected)
	}
	ts.SyncVirtual(total, m.visibleTableRows(m.activeView), keyAt, findKey)
	m.tableStates[tk] = ts
	if m.inspectorOpen {
		return m, m.syncInspectorForSelection(false)
	}
	return m, nil
}

func (m Model) selectedFinding() (doctor.Finding, bool) {
	rows := m.activeFindings()
	if len(rows) == 0 {
		return doctor.Finding{}, false
	}
	sel := min(max(0, m.tableStates[ViewTriage].Selected), len(rows)-1)
	return rows[sel], true
}

func (m Model) selectedPrefix() (model.PrefixStat, bool) {
	rows, _ := m.getFilteredPrefixes()
	if len(rows) == 0 {
		return model.PrefixStat{}, false
	}
	sel := min(max(0, m.tableStates[ViewPrefixes].Selected), len(rows)-1)
	return rows[sel], true
}

func (m Model) selectedHotKey() (client.HotKeyEntry, bool) {
	rows := m.filteredHotKeys()
	if len(rows) == 0 {
		return client.HotKeyEntry{}, false
	}
	sel := min(max(0, m.tableStates[tableKeyHotKeys].Selected), len(rows)-1)
	return rows[sel], true
}

func (m Model) selectedNode() (client.NodeSnapshot, bool) {
	rows := m.filteredNodes()
	if len(rows) == 0 {
		return client.NodeSnapshot{}, false
	}
	sel := min(max(0, m.tableStates[ViewNodes].Selected), len(rows)-1)
	return rows[sel], true
}

func (m Model) selectedStream() (client.StreamInfo, bool) {
	rows := m.filteredStreams()
	if len(rows) == 0 {
		return client.StreamInfo{}, false
	}
	sel := min(max(0, m.tableStates[ViewStreams].Selected), len(rows)-1)
	return rows[sel], true
}

func (m Model) selectedSlowlog() (client.SlowlogEntry, bool) {
	rows := m.filteredSlowlog()
	if len(rows) == 0 {
		return client.SlowlogEntry{}, false
	}
	sel := min(max(0, m.tableStates[ViewSlowlog].Selected), len(rows)-1)
	return rows[sel], true
}

func (m Model) selectedClient() (client.ClientConn, bool) {
	rows := m.filteredClients()
	if len(rows) == 0 {
		return client.ClientConn{}, false
	}
	sel := min(max(0, m.tableStates[ViewClients].Selected), len(rows)-1)
	return rows[sel], true
}
