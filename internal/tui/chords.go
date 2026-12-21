package tui

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
)

type yankOption struct {
	Key     rune
	Label   string
	Payload string
}

type sortOption struct {
	Key         rune
	Label       string
	Col         int
	DefaultDesc bool
}

type paletteItem struct {
	Command string
	Desc    string
	Hotkey  string
}

type profileEntry struct {
	Name   string
	URL    string
	DB     int
	Mode   string
	Active bool
}

var basePaletteItems = []paletteItem{
	{"triage", "1:Triage cluster health KPIs & findings", "1"},
	{"prefixes", "2:Prefixes keyspace memory & TTL profiler", "2"},
	{"nodes", "3:Nodes cluster topology & server metrics", "3"},
	{"streams", "4:Streams length, groups, pending & lag", "4"},
	{"slowlog", "5:Slowlog slow commands & latency spikes", "5"},
	{"clients", "6:Clients active connections & buffers", "6"},
	{"workbench", "7:Workbench [RO]-guarded command & inspect", "7"},
	{"scan", "Run replica-preferred prefix scan (:scan [N])", "R"},
	{"hotkeys", "Run hot-keys profiler in 2:Prefixes", "H"},
	{"inspect ", "Inspect key in Workbench (:inspect <key>)", "m"},
	{"cmd", "Switch Workbench to CMD mode", "m"},
	{"pause", "Toggle 5s background auto-refresh pause", "p"},
	{"profile", "Open saved profile switcher (:profile [name])", "P"},
	{"ro", "Drop [RW] mode back to read-only [RO]", ""},
	{"help", "Show keybinding reference", "?"},
	{"q", "Quit keystat", "q"},
}

func loadProfileEntries(cfgPath, activeName string) ([]profileEntry, int, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, 0, err
	}
	names := cfg.SortedNames()
	entries := make([]profileEntry, 0, len(names))
	sel := 0
	for i, name := range names {
		orig := cfg.Profiles[name]
		p := orig.Redacted()
		mode := "standalone"
		if p.Cluster {
			mode = "cluster"
		} else if p.SentinelMaster != "" {
			mode = "sentinel"
		}
		db := orig.EffectiveDB()
		isActive := (activeName != "" && name == activeName) || (activeName == "" && name == cfg.ActiveProfile)
		if isActive {
			sel = i
		}
		entries = append(entries, profileEntry{
			Name:   name,
			URL:    dashEmpty(p.URL),
			DB:     db,
			Mode:   mode,
			Active: isActive,
		})
	}
	return entries, sel, nil
}

func (m Model) openProfilesOverlay() Model {
	entries, sel, err := loadProfileEntries(m.configPath, m.profileName)
	if err != nil {
		m.errMsg = "Load profiles: " + redact.SanitizeInline(err.Error())
		return m
	}
	m.profileList = entries
	m.profileSel = sel
	m.overlay = OverlayProfiles
	return m
}

var profileSwitchStrippedEnv = map[string]bool{
	"KEYSTAT_URL":      true,
	"REDIS_URL":        true,
	"VALKEY_URL":       true,
	"REDISCLI_AUTH":    true,
	"KEYSTAT_PASSWORD": true,
	"REDIS_PASSWORD":   true,
	"VALKEY_PASSWORD":  true,
}

func profileSwitchEnvLookup(cfg *config.File, name string, base func(string) (string, bool)) func(string) (string, bool) {
	var passwordEnv string
	if cfg != nil {
		if prof, ok := cfg.Profiles[name]; ok {
			passwordEnv = strings.TrimSpace(prof.PasswordEnv)
		}
	}
	return func(key string) (string, bool) {
		if profileSwitchStrippedEnv[key] {
			if passwordEnv != "" && key == passwordEnv && key != "KEYSTAT_URL" && key != "REDIS_URL" && key != "VALKEY_URL" {
				return base(key)
			}
			return "", false
		}
		return base(key)
	}
}

func (m Model) switchToProfile(name string) (Model, tea.Cmd) {
	name = strings.TrimSpace(name)
	if name == "" {
		return m, nil
	}
	cfg, err := config.Load(m.configPath)
	if err != nil {
		m.errMsg = "Load config: " + redact.SanitizeInline(err.Error())
		m.overlay = OverlayNone
		return m, nil
	}
	target, err := config.ResolveWithLookup(cfg, config.Overrides{
		ProfileName: name,
		AllowWrite:  false,
	}, profileSwitchEnvLookup(cfg, name, os.LookupEnv))
	if err != nil {
		m.errMsg = "Resolve profile: " + redact.SanitizeInline(err.Error())
		m.overlay = OverlayNone
		return m, nil
	}
	newClient, err := client.New(target)
	if err != nil {
		m.errMsg = "Connect profile: " + redact.SanitizeInline(err.Error())
		m.overlay = OverlayNone
		return m, nil
	}

	m.cancelPollCtx()
	m.pollCtx, m.pollCancel = context.WithCancel(context.Background())

	if m.client != nil {
		_ = m.client.Close()
	}

	m.client = newClient
	m.profileName = name
	// Profile switches ALWAYS reset to safe read-only [RO] mode.
	m.readOnly = true
	m.profileGen++
	m.fetchSeq++
	m.scanSeq++
	m.hotKeysSeq++

	m.doctorRep = nil
	m.topo = nil
	m.prefixRep = nil
	m.prefixScannedOnce = false
	m.scanning = false
	m.hotKeysMode = false
	m.hotKeysRep = nil
	m.hotKeysLoading = false
	m.streams = nil
	m.streamsLoaded = false
	m.streamsLoading = false
	m.slowlog = nil
	m.latencyEvents = nil
	m.clients = nil
	m.clientsFetchedAt = time.Time{}
	m.clientsLoading = false
	m.cachedConfig = nil
	m.cachedACLs = nil
	m.cachedMetaAt = time.Time{}
	m.lastWarnings = nil
	m.prevPoll = pollDeltaBaseline{}
	m.liveStats = liveDeltaStats{}
	m.streamInspectCache = map[string]*client.KeyInspection{}
	m.filters = make(map[ViewID]string)
	m.filterEditor.Clear()
	m.filterRevert = ""
	m.cache = &viewCache{}
	m.navStack = nil
	m.pendingWriteArgs = nil
	m.pendingWriteRedacted = ""
	m.wbLastRESP = nil
	m.wbLastInspect = nil
	m.wbLastErr = ""
	m.wbLastHeader = ""
	m.wbOutputLines = nil
	m.wbRawJSON = ""
	m.wbSavedCMD = ""
	m.wbSavedInspect = ""
	m.wbInput.Clear()
	m.wbHistoryIdx = -1
	m.wbEditing = false
	m.closeInspector()
	m.overlay = OverlayNone
	m.errMsg = ""
	m.loading = true
	m.setTimedStatus("Switched profile to "+redact.SanitizeInline(name)+" ([RO])", 4*time.Second)

	return m, m.fetchClusterCmd(m.fetchSeq)
}

func (m Model) buildCLICommand(subcmd string) string {
	parts := []string{"keystat"}
	if strings.TrimSpace(subcmd) != "" {
		parts = append(parts, strings.TrimSpace(subcmd))
	}

	if m.client != nil {
		if target := m.client.DisplayTarget(); target != "" {
			parts = append(parts, "-u", shellQuoteSafe(redact.SanitizeInline(target)))
		}
		if t := m.client.Target(); t != nil {
			if t.DB > 0 && !strings.HasSuffix(m.client.DisplayTarget(), "/"+strconv.Itoa(t.DB)) {
				parts = append(parts, "-n", strconv.Itoa(t.DB))
			}
			disp := m.client.DisplayTarget()
			if t.TLS &&
				!strings.HasPrefix(disp, "rediss://") &&
				!strings.HasPrefix(disp, "valkeys://") &&
				!strings.HasPrefix(disp, "rediss-sentinel://") &&
				!strings.HasPrefix(disp, "valkeys-sentinel://") {
				parts = append(parts, "--tls")
			}
		}
	}
	return strings.Join(parts, " ")
}

func isShellSafeByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '.' || c == '-' || c == '_' || c == ':' || c == '/' || c == '*'
}

func shellQuoteSafe(s string) string {
	clean := redact.SanitizeInline(s)
	if clean == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(clean); i++ {
		if !isShellSafeByte(clean[i]) {
			safe = false
			break
		}
	}
	if safe {
		return clean
	}
	return "'" + strings.ReplaceAll(clean, "'", `'\''`) + "'"
}

func shellJoinRedactedArgs(args []string) string {
	red := redact.RedactCommandArgs(args)
	quoted := make([]string, len(red))
	for i, a := range red {
		quoted[i] = shellQuoteSafe(a)
	}
	return strings.Join(quoted, " ")
}

func (m Model) buildWorkbenchYank() (primaryVal, jsonVal, cliSubcmd string) {
	raw := strings.TrimSpace(m.wbInput.Text())
	jsonVal = m.wbRawJSON

	if m.wbMode == WorkbenchInspect {
		redactedKey := redact.RedactString(raw)
		primaryVal = redact.SanitizeInline(redactedKey)
		if raw != "" {
			cliSubcmd = "inspect " + shellQuoteSafe(redactedKey)
		}
		return primaryVal, jsonVal, cliSubcmd
	}

	if args, err := parseCommandArgs(raw); err == nil && len(args) > 0 {
		primaryVal = render.FormatRedactedCommand(args, 0)
		cliSubcmd = "cmd " + shellJoinRedactedArgs(args)
		return primaryVal, jsonVal, cliSubcmd
	}
	if raw != "" {
		redacted := redact.RedactString(raw)
		primaryVal = redact.SanitizeInline(redacted)
		cliSubcmd = "cmd " + shellQuoteSafe(redacted)
		return primaryVal, jsonVal, cliSubcmd
	}
	return "PING", jsonVal, "cmd PING"
}

func (m Model) buildPrefixYank() (primaryLabel, primaryVal, jsonVal, cliSubcmd string) {
	s := redact.SanitizeInline
	if m.hotKeysMode {
		if hk, ok := m.selectedHotKey(); ok {
			return "hot key (" + render.TruncateMiddle(s(hk.Key), 22) + ")",
				s(hk.Key),
				marshalPrettySafe(hk),
				"inspect " + shellQuoteSafe(hk.Key)
		}
		return "", "", "", ""
	}
	if p, ok := m.selectedPrefix(); ok {
		cli := "prefixes " + shellQuoteSafe(prefixMatchPattern(p))
		if k := pickConcreteKeyForPrefix(p, m.prefixRep); k != "" {
			cli = "inspect " + shellQuoteSafe(k)
		}
		return "prefix pattern (" + render.TruncateMiddle(s(p.Pattern), 22) + ")",
			s(p.Pattern),
			marshalPrettySafe(p),
			cli
	}
	return "", "", "", ""
}

func (m Model) buildYankOptions() []yankOption {
	s := redact.SanitizeInline
	var primaryLabel, primaryVal, jsonVal, cliSubcmd string

	switch m.activeView {
	case ViewTriage:
		if f, ok := m.selectedFinding(); ok {
			primaryLabel = "finding code (" + render.Truncate(s(f.Code), 24) + ")"
			primaryVal = s(f.Code)
			jsonVal = marshalPrettySafe(f)
			cliSubcmd = "doctor"
		} else if m.doctorRep != nil {
			primaryLabel = "cluster target"
			primaryVal = s(m.targetLabel())
			jsonVal = marshalPrettySafe(m.doctorRep)
			cliSubcmd = "doctor"
		}
	case ViewPrefixes:
		primaryLabel, primaryVal, jsonVal, cliSubcmd = m.buildPrefixYank()
	case ViewNodes:
		if n, ok := m.selectedNode(); ok {
			primaryLabel = "node addr (" + render.Truncate(s(n.Addr), 22) + ")"
			primaryVal = s(n.Addr)
			jsonVal = marshalPrettySafe(n)
			cliSubcmd = "nodes"
		}
	case ViewStreams:
		if st, ok := m.selectedStream(); ok {
			primaryLabel = "stream key (" + render.TruncateMiddle(s(st.Key), 22) + ")"
			primaryVal = s(st.Key)
			jsonVal = marshalPrettySafe(st)
			cliSubcmd = "streams " + shellQuoteSafe(st.Key)
		}
	case ViewSlowlog:
		if e, ok := m.selectedSlowlog(); ok {
			cmdStr := render.FormatRedactedCommand(e.Args, 0)
			primaryLabel = "redacted command"
			primaryVal = cmdStr
			jsonVal = marshalPrettySafe(e)
			cliSubcmd = "slowlog"
		}
	case ViewClients:
		if c, ok := m.selectedClient(); ok {
			primaryLabel = "client addr (" + render.Truncate(s(c.Addr), 22) + ")"
			primaryVal = s(c.Addr)
			jsonVal = marshalPrettySafe(c)
			cliSubcmd = "clients"
		}
	case ViewWorkbench:
		primaryLabel = "workbench input"
		primaryVal, jsonVal, cliSubcmd = m.buildWorkbenchYank()
	}

	var opts []yankOption
	if primaryVal != "" {
		opts = append(opts, yankOption{Key: '1', Label: "Copy " + primaryLabel, Payload: primaryVal})
	}
	if jsonVal != "" {
		opts = append(opts, yankOption{Key: '2', Label: "Copy item as redacted JSON", Payload: redact.RedactString(jsonVal)})
	}
	if cliSubcmd != "" {
		cliCmd := m.buildCLICommand(cliSubcmd)
		opts = append(opts, yankOption{Key: '3', Label: "Copy redacted CLI command", Payload: cliCmd})
	}
	if m.activeView == ViewWorkbench && len(m.wbOutputLines) > 0 {
		rendered := ansi.Strip(strings.Join(m.wbOutputLines, "\n"))
		if strings.TrimSpace(rendered) != "" {
			opts = append(opts, yankOption{Key: '4', Label: "Copy rendered output", Payload: rendered})
		}
	}
	return opts
}

func (m Model) executeYank(opt yankOption) (Model, tea.Cmd) {
	m.overlay = OverlayNone
	payload := redact.SanitizeTerminal(opt.Payload)
	m.lastYanked = payload
	m.setTimedStatus("Yanked: "+render.Truncate(redact.SanitizeInline(payload), 48), 3*time.Second)
	if m.disableOSClipboard {
		return m, nil
	}
	return m, tea.SetClipboard(payload)
}

func (m Model) buildSortOptions() []sortOption {
	switch m.activeView {
	case ViewTriage:
		return []sortOption{
			{'1', "Severity", 0, false},
			{'2', "Code", 1, false},
			{'3', "Title", 2, false},
		}
	case ViewPrefixes:
		if m.hotKeysMode {
			rankLabel := "Idle"
			rankDesc := false
			if m.isHotKeysLFU() {
				rankLabel = "Freq"
				rankDesc = true
			}
			return []sortOption{
				{'1', "Key", 0, false},
				{'2', "Type", 1, false},
				{'3', rankLabel, 2, rankDesc},
				{'4', "Memory", 3, true},
				{'5', "TTL", 4, false},
				{'6', "Pattern", 5, false},
			}
		}
		return []sortOption{
			{'1', "Pattern", 0, false},
			{'2', "Type", 1, false},
			{'3', "Est Memory", 2, true},
			{'4', "Memory Share %", 3, true},
			{'5', "Est Keys", 4, true},
			{'6', "No-TTL %", 5, true},
			{'7', "Idle P50", 6, true},
		}
	case ViewNodes:
		return []sortOption{
			{'1', "Role", 0, false},
			{'2', "Shard", 1, false},
			{'3', "Address", 2, false},
			{'4', "Slots", 3, true},
			{'5', "Keys", 4, true},
			{'6', "Memory", 5, true},
			{'7', "Ops/s", 7, true},
			{'8', "RTT", 9, true},
		}
	case ViewStreams:
		return []sortOption{
			{'1', "Stream", 0, false},
			{'2', "Length", 2, true},
			{'3', "Groups", 3, true},
			{'4', "Pending", 4, true},
			{'5', "Max Lag", 5, true},
		}
	case ViewSlowlog:
		return []sortOption{
			{'1', "ID", 0, true},
			{'2', "Time", 1, true},
			{'3', "Duration", 2, true},
			{'4', "Node", 3, false},
			{'5', "Command", 5, false},
		}
	case ViewClients:
		return []sortOption{
			{'1', "Address", 1, false},
			{'2', "Idle", 6, true},
			{'3', "Age", 7, true},
			{'4', "QBuf", 8, true},
			{'5', "OMem", 9, true},
		}
	default:
		return nil
	}
}

func (m Model) applySortOption(opt sortOption) Model {
	tk := m.activeTableKey(m.activeView)
	ts := m.tableStates[tk]
	if ts.SortCol == opt.Col {
		ts.SortDesc = !ts.SortDesc
	} else {
		ts.SortCol = opt.Col
		ts.SortDesc = opt.DefaultDesc
	}
	m.tableStates[tk] = ts
	m.overlay = OverlayNone
	m.syncTableSelection(m.activeView)
	return m
}

func (m Model) filteredPaletteItems() []paletteItem {
	q := strings.ToLower(strings.TrimSpace(m.cmdEditor.Text()))
	if q == "" {
		return basePaletteItems
	}
	var out []paletteItem
	for _, it := range basePaletteItems {
		if strings.Contains(strings.ToLower(it.Command), q) || strings.Contains(strings.ToLower(it.Desc), q) {
			out = append(out, it)
		}
	}
	return out
}

func (m Model) executeCommandPalette(raw string) (tea.Model, tea.Cmd) {
	m.overlay = OverlayNone
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), ":"))
	if trimmed == "" {
		items := m.filteredPaletteItems()
		if len(items) > 0 {
			sel := min(max(0, m.paletteSel), len(items)-1)
			trimmed = strings.TrimSpace(items[sel].Command)
		}
	}
	if trimmed == "" {
		return m, nil
	}

	fields := strings.Fields(trimmed)
	verb := strings.ToLower(fields[0])
	rest := strings.TrimSpace(strings.TrimPrefix(trimmed, fields[0]))

	switch verb {
	case "q", "quit", "exit":
		m.cancelPollCtx()
		return m, tea.Quit
	case "1", "triage":
		return m.switchWorkspace(ViewTriage)
	case "2", "prefixes", "prefix":
		return m.switchWorkspace(ViewPrefixes)
	case "3", "nodes", "node":
		return m.switchWorkspace(ViewNodes)
	case "4", "streams", "stream":
		return m.switchWorkspace(ViewStreams)
	case "5", "slowlog", "slow":
		return m.switchWorkspace(ViewSlowlog)
	case "6", "clients", "client":
		return m.switchWorkspace(ViewClients)
	case "7", "workbench", "wb":
		return m.switchWorkspace(ViewWorkbench)
	case "scan":
		sampleN := defaultScanSampleSize
		if rest != "" {
			if n, err := strconv.Atoi(rest); err == nil && n > 0 {
				sampleN = n
			}
		}
		m.activeView = ViewPrefixes
		m.hotKeysMode = false
		m.scanSampleSize = sampleN
		m.scanSeq++
		m.scanning = true
		m.prefixScannedOnce = true
		m.setTimedStatus(fmt.Sprintf("Scanning %d keys (replica-preferred)...", sampleN), 5*time.Second)
		return m, m.runPrefixScanCmd(m.scanSeq, sampleN, m.prefixScanSortBy())
	case "hotkeys", "hotkey":
		m.activeView = ViewPrefixes
		m.hotKeysMode = true
		m.syncTableSelection(ViewPrefixes)
		return m.startHotKeysScan()
	case "pause":
		m.pollingPaused = !m.pollingPaused
		if m.pollingPaused {
			m.setTimedStatus("Auto-refresh paused", 3*time.Second)
		} else {
			m.setTimedStatus("Auto-refresh resumed", 3*time.Second)
		}
		return m, nil
	case "profile", "profiles", "ctx":
		if rest != "" {
			return m.switchToProfile(rest)
		}
		return m.openProfilesOverlay(), nil
	case "ro":
		m.readOnly = true
		if m.client != nil {
			m.client.DisableWrite()
		}
		m.pendingWriteArgs = nil
		m.pendingWriteRedacted = ""
		m.setTimedStatus("Switched session to [RO] read-only mode", 4*time.Second)
		return m, nil
	case "inspect":
		m.activeView = ViewWorkbench
		m.closeInspector()
		m.setWorkbenchMode(WorkbenchInspect)
		if rest != "" {
			m.wbInput.SetText(rest)
			return m.submitWorkbenchInput()
		}
		m.wbEditing = true
		return m, nil
	case "cmd":
		m.activeView = ViewWorkbench
		m.closeInspector()
		m.setWorkbenchMode(WorkbenchCMD)
		if rest != "" {
			m.wbInput.SetText(rest)
			return m.submitWorkbenchInput()
		}
		m.wbEditing = true
		return m, nil
	case "help":
		m.overlay = OverlayHelp
		m.helpScroll = 0
		return m, nil
	default:
		m.errMsg = "Unknown command: :" + redact.SanitizeInline(trimmed)
		return m, nil
	}
}

func (m Model) handleOverlayKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch m.overlay {
	case OverlayHelp:
		return m.handleOverlayHelpKey(msg), nil
	case OverlayFilter:
		return m.handleOverlayFilterKey(msg)
	case OverlayCommand:
		return m.handleOverlayCommandKey(msg)
	case OverlayConfirmWrite:
		return m.handleOverlayConfirmWriteKey(msg)
	case OverlayProfiles:
		return m.handleOverlayProfilesKey(msg)
	case OverlayYank:
		return m.handleOverlayYankKey(msg)
	case OverlaySort:
		return m.handleOverlaySortKey(msg), nil
	default:
		return m, nil
	}
}

func (m Model) handleOverlayHelpKey(msg tea.KeyPressMsg) Model {
	k := msg.Key()
	ks := msg.String()
	page := max(1, m.height-6)
	maxScroll := m.helpMaxScroll()

	switch {
	case k.Code == tea.KeyEscape, k.Code == tea.KeyBackspace, ks == "?", ks == "q":
		m.overlay = OverlayNone
	case ks == "j", k.Code == tea.KeyDown:
		m.helpScroll = min(maxScroll, m.helpScroll+1)
	case ks == "k", k.Code == tea.KeyUp:
		m.helpScroll = max(0, m.helpScroll-1)
	case k.Code == tea.KeyPgDown, ks == "ctrl+d", ks == "]":
		m.helpScroll = min(maxScroll, m.helpScroll+page)
	case k.Code == tea.KeyPgUp, ks == "ctrl+u", ks == "[":
		m.helpScroll = max(0, m.helpScroll-page)
	case ks == "g":
		m.helpScroll = 0
	case ks == "G":
		m.helpScroll = maxScroll
	}
	return m
}

func (m Model) handleOverlayFilterKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.Key()
	switch k.Code {
	case tea.KeyEscape:
		m.filters[m.activeView] = m.filterRevert
		m.overlay = OverlayNone
		m.syncTableSelection(m.activeView)
		return m, m.syncInspectorForSelection(false)
	case tea.KeyEnter:
		m.filters[m.activeView] = strings.TrimSpace(m.filterEditor.Text())
		m.overlay = OverlayNone
		m.syncTableSelection(m.activeView)
		return m, m.syncInspectorForSelection(false)
	default:
		if m.filterEditor.HandleKey(msg) {
			m.filters[m.activeView] = strings.TrimSpace(m.filterEditor.Text())
			tk := m.activeTableKey(m.activeView)
			ts := m.tableStates[tk]
			ts.Selected = 0
			ts.Offset = 0
			ts.SelectedKey = ""
			m.tableStates[tk] = ts
			m.syncTableSelection(m.activeView)
		}
		return m, nil
	}
}

func (m Model) handleOverlayCommandKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.Key()
	items := m.filteredPaletteItems()
	switch k.Code {
	case tea.KeyEscape:
		m.overlay = OverlayNone
		return m, nil
	case tea.KeyUp:
		if len(items) > 0 {
			m.paletteSel = max(0, m.paletteSel-1)
		}
		return m, nil
	case tea.KeyDown:
		if len(items) > 0 {
			m.paletteSel = min(len(items)-1, m.paletteSel+1)
		}
		return m, nil
	case tea.KeyTab:
		if len(items) > 0 {
			sel := min(max(0, m.paletteSel), len(items)-1)
			m.cmdEditor.SetText(items[sel].Command)
		}
		return m, nil
	case tea.KeyEnter:
		text := strings.TrimSpace(m.cmdEditor.Text())
		if text == "" && len(items) > 0 {
			sel := min(max(0, m.paletteSel), len(items)-1)
			text = items[sel].Command
		}
		return m.executeCommandPalette(text)
	default:
		if m.cmdEditor.HandleKey(msg) {
			m.paletteSel = 0
		}
		return m, nil
	}
}

func (m Model) handleOverlayConfirmWriteKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.Key()
	ks := msg.String()
	switch {
	case ks == "y", ks == "Y":
		m.statusMsg = ""
		m.statusExpiresAt = time.Time{}
		return m.confirmPendingWrite()
	case ks == "n", ks == "N", k.Code == tea.KeyEscape, k.Code == tea.KeyEnter:
		m.pendingWriteArgs = nil
		m.pendingWriteRedacted = ""
		m.overlay = OverlayNone
		m.setTimedStatus("Write command cancelled", 3*time.Second)
		return m, nil
	}
	return m, nil
}

func (m Model) handleOverlayProfilesKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.Key()
	ks := msg.String()
	switch {
	case k.Code == tea.KeyEscape, k.Code == tea.KeyBackspace, ks == "q":
		m.overlay = OverlayNone
		return m, nil
	case ks == "j", k.Code == tea.KeyDown:
		if len(m.profileList) > 0 {
			m.profileSel = min(len(m.profileList)-1, m.profileSel+1)
		}
		return m, nil
	case ks == "k", k.Code == tea.KeyUp:
		m.profileSel = max(0, m.profileSel-1)
		return m, nil
	case k.Code == tea.KeyEnter:
		if len(m.profileList) > 0 {
			sel := min(max(0, m.profileSel), len(m.profileList)-1)
			return m.switchToProfile(m.profileList[sel].Name)
		}
		m.overlay = OverlayNone
		return m, nil
	}
	return m, nil
}

func (m Model) handleOverlayYankKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.Key()
	ks := msg.String()
	opts := m.buildYankOptions()
	switch {
	case k.Code == tea.KeyEscape, k.Code == tea.KeyBackspace, ks == "q":
		m.overlay = OverlayNone
		return m, nil
	case ks == "j", k.Code == tea.KeyDown:
		if len(opts) > 0 {
			m.popupSel = min(len(opts)-1, m.popupSel+1)
		}
		return m, nil
	case ks == "k", k.Code == tea.KeyUp:
		m.popupSel = max(0, m.popupSel-1)
		return m, nil
	case k.Code == tea.KeyEnter:
		if len(opts) > 0 {
			sel := min(max(0, m.popupSel), len(opts)-1)
			return m.executeYank(opts[sel])
		}
		m.overlay = OverlayNone
		return m, nil
	default:
		if len(ks) == 1 {
			r := rune(ks[0])
			for _, opt := range opts {
				if opt.Key == r {
					return m.executeYank(opt)
				}
			}
		}
	}
	return m, nil
}

func (m Model) handleOverlaySortKey(msg tea.KeyPressMsg) Model {
	k := msg.Key()
	ks := msg.String()
	opts := m.buildSortOptions()
	switch {
	case k.Code == tea.KeyEscape, k.Code == tea.KeyBackspace, ks == "q":
		m.overlay = OverlayNone
		return m
	case ks == "j", k.Code == tea.KeyDown:
		if len(opts) > 0 {
			m.popupSel = min(len(opts)-1, m.popupSel+1)
		}
		return m
	case ks == "k", k.Code == tea.KeyUp:
		m.popupSel = max(0, m.popupSel-1)
		return m
	case ks == "S":
		tk := m.activeTableKey(m.activeView)
		ts := m.tableStates[tk]
		ts.SortDesc = !ts.SortDesc
		m.tableStates[tk] = ts
		m.overlay = OverlayNone
		m.syncTableSelection(m.activeView)
		return m
	case k.Code == tea.KeyEnter:
		if len(opts) > 0 {
			sel := min(max(0, m.popupSel), len(opts)-1)
			return m.applySortOption(opts[sel])
		}
		m.overlay = OverlayNone
		return m
	default:
		if len(ks) == 1 {
			r := rune(ks[0])
			for _, opt := range opts {
				if opt.Key == r {
					return m.applySortOption(opt)
				}
			}
		}
	}
	return m
}

func (m Model) overlayBottomDrawer(base, drawer []string) []string {
	if len(base) == 0 || len(drawer) == 0 {
		return base
	}
	out := make([]string, len(base))
	copy(out, base)
	h := min(len(drawer), len(out))
	start := len(out) - h
	for i := range h {
		out[start+i] = render.Truncate(drawer[i], max(1, m.width))
	}
	return out
}

func (m Model) overlayBottomRightCard(base []string, title string, rows []string) []string {
	if len(base) == 0 {
		return base
	}
	st := m.styles
	w := max(1, m.width)
	cardW := lipgloss.Width(title) + 4
	for _, r := range rows {
		trimmed := strings.TrimLeft(r, " ")
		if rw := lipgloss.Width(trimmed) + 4; rw > cardW {
			cardW = rw
		}
	}
	cardW = min(max(28, cardW), w)

	card := make([]string, 0, len(rows)+1)
	card = append(card, renderSurfaceLine(" "+title, cardW, st.BandHeader, st.Color))
	for i, r := range rows {
		trimmed := strings.TrimLeft(r, " ")
		if i == m.popupSel && len(rows) > 0 {
			card = append(card, renderSurfaceLine("> "+trimmed, cardW, st.SelectedRow, st.Color))
		} else {
			card = append(card, renderSurfaceLine("  "+trimmed, cardW, st.Masthead2, st.Color))
		}
	}

	out := make([]string, len(base))
	copy(out, base)
	h := min(len(card), len(out))
	startY := len(out) - h
	leftW := max(0, w-cardW)

	for i := range h {
		if leftW == 0 {
			out[startY+i] = render.Truncate(card[i], w)
			continue
		}
		leftPart := render.Truncate(out[startY+i], leftW)
		if lw := lipgloss.Width(leftPart); lw < leftW {
			leftPart += strings.Repeat(" ", leftW-lw)
		}
		out[startY+i] = render.Truncate(leftPart+card[i], w)
	}
	return out
}

func (m Model) renderCommandDrawerLines(maxH int) []string {
	st := m.styles
	s := redact.SanitizeInline
	w := max(1, m.width)
	items := m.filteredPaletteItems()
	hdr := renderBandBetween("COMMAND PALETTE", "Enter run · Tab complete · Esc close", w, st)
	lines := []string{hdr}
	if len(items) == 0 {
		lines = append(lines, renderSurfaceLine("  (press Enter to run custom command)", w, st.Masthead2, st.Color))
		return lines
	}
	sel := min(max(0, m.paletteSel), len(items)-1)
	limit := max(1, maxH-1)
	offset := 0
	if sel >= limit {
		offset = sel - limit + 1
	}
	for i := offset; i < min(len(items), offset+limit); i++ {
		it := items[i]
		hk := ""
		if it.Hotkey != "" {
			hk = "[" + s(it.Hotkey) + "]"
		}
		prefix := "  "
		if i == sel {
			prefix = "> "
		}
		cmdCell := render.PadRight(":"+render.Truncate(s(it.Command), 14), 15)
		descW := max(10, w-len(prefix)-15-10)
		descCell := render.PadRight(render.Truncate(s(it.Desc), descW), descW)
		rowPlain := fmt.Sprintf("%s%s %s %7s", prefix, cmdCell, descCell, hk)
		if i == sel {
			lines = append(lines, renderSurfaceLine(rowPlain, w, st.SelectedRow, st.Color))
		} else {
			lines = append(lines, renderSurfaceLine(rowPlain, w, st.Masthead2, st.Color))
		}
	}
	return lines
}

func (m Model) renderConfirmDrawerLines() []string {
	st := m.styles
	s := redact.SanitizeInline
	w := max(1, m.width)
	prompt := fmt.Sprintf(`  Execute write/blocking command "%s"? [y/N]`, s(m.pendingWriteRedacted))
	return []string{
		renderBandBetween("CONFIRM WRITE / BLOCKING COMMAND ([RW])", "y execute · n / Esc cancel", w, st),
		renderSurfaceLine(prompt, w, st.Masthead1RW, st.Color),
	}
}

func (m Model) renderProfilesDrawerLines(maxH int) []string {
	st := m.styles
	s := redact.SanitizeInline
	w := max(1, m.width)
	hdr := renderBandBetween("PROFILES (switching resets to [RO])", s(m.configPath), w, st)
	if len(m.profileList) == 0 {
		return []string{
			hdr,
			renderSurfaceLine("  No saved profiles found. Run: keystat profile add <name> --url valkey://...", w, st.Masthead2, st.Color),
		}
	}
	cols := []Column{
		{Title: "CUR", MinWidth: 3, Weight: 0},
		{Title: "PROFILE", MinWidth: 14, Weight: 2},
		{Title: "URL", MinWidth: 24, Weight: 4},
		{Title: "DB", MinWidth: 3, Weight: 0, RightAlign: true},
		{Title: "MODE", MinWidth: 10, Weight: 1},
	}
	const marginW = 2
	widths := computeStyledColWidths(cols, w, marginW, -1)

	var colHdr strings.Builder
	colHdr.WriteString("  ")
	for i, c := range cols {
		if i > 0 {
			colHdr.WriteByte(' ')
		}
		colHdr.WriteString(padPlainCell(c.Title, widths[i], c.RightAlign, false))
	}

	sel := min(max(0, m.profileSel), len(m.profileList)-1)
	limit := max(1, min(maxH-2, len(m.profileList)))
	offset := 0
	if sel >= limit {
		offset = sel - limit + 1
	}

	out := make([]string, 0, limit+2)
	out = append(out, hdr, renderSurfaceLine(colHdr.String(), w, st.BandHeader, st.Color))
	for i := offset; i < min(len(m.profileList), offset+limit); i++ {
		p := m.profileList[i]
		cur := ""
		if p.Active {
			cur = "*"
		}
		prefix := "  "
		if i == sel {
			prefix = "> "
		}
		cells := []string{cur, s(p.Name), s(p.URL), strconv.Itoa(p.DB), s(p.Mode)}
		var rowBuf strings.Builder
		rowBuf.WriteString(prefix)
		for cIdx, c := range cols {
			if cIdx > 0 {
				rowBuf.WriteByte(' ')
			}
			rowBuf.WriteString(padPlainCell(cells[cIdx], widths[cIdx], c.RightAlign, false))
		}
		if i == sel {
			out = append(out, renderSurfaceLine(rowBuf.String(), w, st.SelectedRow, st.Color))
		} else {
			out = append(out, renderSurfaceLine(rowBuf.String(), w, st.Masthead2, st.Color))
		}
	}
	return out
}
