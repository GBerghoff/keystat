package tui

import (
	"image/color"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/resp"
	"github.com/GBerghoff/keystat/internal/ui"
)

func seedPopulatedModel(st ui.Styles, allowWrite bool) Model {
	m := NewModel(nil, st, Options{
		ProfileName:        "prod-valkey",
		DisableOSClipboard: true,
	})
	m.readOnly = !allowWrite
	m.loading = false
	m.pollMs = 14
	m.lastRefresh = time.Now()
	m.doctorRep = &doctor.Report{
		Target: "valkeys://prod.internal:6379",
		Summary: doctor.Summary{
			Engine:           "valkey",
			Version:          "8.0.2",
			Mode:             "cluster",
			Status:           "warn",
			Nodes:            4,
			Primaries:        2,
			Replicas:         2,
			TotalKeys:        250000,
			UsedMemory:       4 << 30,
			MaxMemory:        8 << 30,
			MaxMemPct:        50.0,
			MaxFragRatio:     1.32,
			OpsPerSec:        48200,
			HitRatePct:       96.4,
			EvictedKeys:      12,
			ConnectedClients: 180,
			BlockedClients:   2,
		},
		Findings: []doctor.Finding{
			{
				Code:        "SHARD_SKEW",
				Severity:    doctor.SeverityWarning,
				Title:       "Cluster shards are unevenly balanced",
				Explanation: "Shard 0 holds 3.2x median memory due to {hot} hash tag.",
				Fix:         "Inspect prefixes and remove hot hash-tag pinning.",
				Nodes:       []string{"10.0.1.10:6379"},
			},
			{
				Code:        "MISSING_TTL_DOMINANT_PREFIX",
				Severity:    doctor.SeverityWarning,
				Title:       "Dominant prefix lacks TTL expiration",
				Explanation: "sess:v2:<uuid> holds 52% of memory with 99.8% no-TTL keys.",
				Fix:         "Set explicit EX/PX expiration on session keys.",
				Prefixes:    []string{"sess:v2:<uuid>"},
			},
		},
	}
	m.topo = &client.Topology{
		Mode:         "cluster",
		ClusterState: "ok",
		KnownNodes:   2,
		ClusterSize:  1,
		Nodes: []client.NodeSnapshot{
			{
				ID:            "node-pri-01",
				Addr:          "10.0.1.10:6379",
				Role:          "primary",
				ShardIndex:    0,
				Slots:         []client.SlotRange{{Start: 0, End: 16383}},
				SlotCount:     16384,
				LinkState:     "connected",
				PingRTTMillis: 0.85,
				TotalKeys:     250000,
				Info: client.ServerInfo{
					Engine:                 "valkey",
					Version:                "8.0.2",
					Mode:                   "cluster",
					Role:                   "master",
					UsedMemory:             4 << 30,
					UsedMemoryRSS:          5 << 30,
					MaxMemory:              8 << 30,
					MaxMemoryPolicy:        "allkeys-lru",
					MemFragmentationRatio:  1.25,
					InstantaneousOpsPerSec: 48200,
					HitRatePct:             96.4,
					ConnectedClients:       180,
					Keyspace:               map[int]client.DBKeyspace{0: {Keys: 250000, Expires: 12000, AvgTTLMs: 3600000}},
				},
			},
			{
				ID:            "node-rep-01",
				Addr:          "10.0.1.11:6379",
				Role:          "replica",
				MasterID:      "node-pri-01",
				ShardIndex:    0,
				LinkState:     "connected",
				PingRTTMillis: 1.12,
				TotalKeys:     250000,
				Info: client.ServerInfo{
					Engine:                 "valkey",
					Version:                "8.0.2",
					Mode:                   "cluster",
					Role:                   "slave",
					MasterHost:             "10.0.1.10",
					MasterPort:             6379,
					MasterLinkStatus:       "up",
					UsedMemory:             4 << 30,
					MaxMemory:              8 << 30,
					InstantaneousOpsPerSec: 1200,
					HitRatePct:             99.1,
				},
			},
		},
	}
	m.prefixRep = &model.PrefixReport{
		Source:        "live",
		UsedReplica:   true,
		TotalDBKeys:   250000,
		SampledKeys:   2000,
		EstTotalBytes: 4 << 30,
		NoTTLPct:      82.5,
		ConfidencePct: 2.1,
		Prefixes: []model.PrefixStat{
			{
				Pattern:          "sess:v2:<uuid>",
				TopPrefix:        "sess:v2:*",
				DominantType:     "string",
				Types:            map[string]int{"string": 1200},
				SampledKeys:      1200,
				EstKeys:          150000,
				SampledBytes:     24 << 20,
				EstBytes:         2 << 30,
				MemorySharePct:   52.0,
				MaxKeyBytes:      16384,
				ExampleKey:       "sess:v2:<uuid>",
				NoTTLKeys:        149700,
				NoTTLPct:         99.8,
				ExpiringSoonKeys: 10,
				AvgTTLSeconds:    0,
				IdleP50Seconds:   7200,
				IdleP95Seconds:   86400,
			},
		},
	}
	m.streams = []client.StreamInfo{
		{
			Node:            "10.0.1.10:6379",
			Key:             "events:payments",
			Length:          42000,
			GroupsCount:     2,
			TotalPending:    15,
			MaxLag:          8,
			LastGeneratedID: "1734600000000-0",
			Groups: []client.StreamGroupInfo{
				{Name: "billing", Consumers: 4, Pending: 15, Lag: 8, LastDeliveredID: "1734600000000-0", PendingMinID: "1734599900000-0", PendingMaxID: "1734600000000-0"},
			},
		},
	}
	m.slowlog = []client.SlowlogEntry{
		{
			Node:       "10.0.1.10:6379",
			ID:         101,
			Timestamp:  time.Now().UTC(),
			DurationUs: 125000,
			Args:       []string{"KEYS", "sess:*"},
			ClientAddr: "10.0.2.5:49102",
			ClientName: "admin-cli",
		},
	}
	m.latencyEvents = []client.LatencyEvent{
		{Node: "10.0.1.10:6379", Event: "command", Timestamp: time.Now().UTC(), LatestMs: 145, MaxMs: 210},
	}
	m.clients = []client.ClientConn{
		{
			Node:      "10.0.1.10:6379",
			ID:        "77",
			Addr:      "10.0.2.5:49102",
			Name:      "api-gw",
			User:      "app",
			DB:        0,
			Cmd:       "get",
			IdleSec:   12,
			AgeSec:    3600,
			QBufBytes: 1024,
			OMemBytes: 40 << 20,
			Flags:     "N",
		},
	}
	m.profileList = []profileEntry{
		{Name: "prod-valkey", URL: "valkeys://prod.internal:6379", DB: 0, Mode: "cluster", Active: true},
		{Name: "staging", URL: "valkey://staging.internal:6379", DB: 1, Mode: "standalone", Active: false},
	}
	val := resp.Value{Kind: resp.KindSimpleString, Str: "PONG"}
	m.wbLastRESP = &val
	m.wbLastHeader = "CMD OK (2ms) · PING"
	m.restyleWorkbenchForTheme()
	return m
}

func assertStrictViewport(t *testing.T, label string, m Model, width, height int, noColor bool) {
	t.Helper()
	m.width = width
	m.height = height
	v := m.View()
	lines := strings.Split(v.Content, "\n")
	if len(lines) != height {
		t.Fatalf("[%s %dx%d] got %d lines, want exactly %d", label, width, height, len(lines), height)
	}
	for i, line := range lines {
		if w := lipgloss.Width(line); w > width {
			t.Fatalf("[%s %dx%d] line %d width %d exceeds %d: %q", label, width, height, i, w, width, line)
		}
		if noColor && strings.Contains(line, "\x1b[") {
			t.Fatalf("[%s %dx%d] NO_COLOR emitted ANSI escape on line %d: %q", label, width, height, i, line)
		}
		if strings.Contains(line, "\u2014") {
			t.Fatalf("[%s %dx%d] em-dash found on line %d: %q", label, width, height, i, line)
		}
	}
}

func TestViewportClampingAcrossThemesSizesViewsAndOverlays(t *testing.T) {
	sizes := [][2]int{
		{80, 24},
		{132, 38},
	}
	themes := []struct {
		name    string
		styles  ui.Styles
		noColor bool
		rw      bool
	}{
		{"dark-ro", ui.NewStylesWithBg(true, true), false, false},
		{"light-ro", ui.NewStylesWithBg(true, false), false, false},
		{"dark-rw", ui.NewStylesWithBg(true, true), false, true},
		{"no-color", ui.NewStylesWithBg(false, true), true, false},
	}

	overlays := []OverlayID{
		OverlayNone,
		OverlayHelp,
		OverlayCommand,
		OverlayFilter,
		OverlayConfirmWrite,
		OverlayProfiles,
		OverlayYank,
		OverlaySort,
	}

	for _, th := range themes {
		for _, sz := range sizes {
			w, h := sz[0], sz[1]
			for _, viewID := range orderedViews {
				m := seedPopulatedModel(th.styles, th.rw)
				m.activeView = viewID
				m.width = w
				m.height = h
				m.syncTableSelection(viewID)
				assertStrictViewport(t, th.name+"/"+viewID.String(), m, w, h, th.noColor)

				if viewID != ViewWorkbench {
					// Open split inspector.
					m.inspectorOpen = true
					_ = m.syncInspectorForSelection(false)
					assertStrictViewport(t, th.name+"/"+viewID.String()+"/split", m, w, h, th.noColor)

					// Zoomed + wrapped inspector.
					m.inspectorZoom = true
					m.wrapLines = true
					assertStrictViewport(t, th.name+"/"+viewID.String()+"/zoom", m, w, h, th.noColor)
				}
			}

			// Every overlay on Triage.
			for _, ov := range overlays {
				m := seedPopulatedModel(th.styles, th.rw)
				m.overlay = ov
				m.pendingWriteRedacted = "DEL sess:123"
				assertStrictViewport(t, th.name+"/overlay", m, w, h, th.noColor)
			}
		}
	}
}

func TestBackgroundColorMsgSwitchesThemeAndRestyles(t *testing.T) {
	m := seedPopulatedModel(ui.NewStylesWithBg(true, true), false)
	m.activeView = ViewPrefixes
	m.inspectorOpen = true
	_ = m.syncInspectorForSelection(false)
	darkView := m.View().Content

	// Switch to light background.
	next, _ := m.Update(tea.BackgroundColorMsg{Color: color.White})
	mLight := next.(Model)
	if mLight.styles.DarkBg {
		t.Fatal("expected DarkBg=false after light BackgroundColorMsg")
	}
	lightView := mLight.View().Content
	if darkView == lightView {
		t.Fatal("expected rendered output to restyle when switching dark -> light")
	}

	// Switch back to dark background.
	next2, _ := mLight.Update(tea.BackgroundColorMsg{Color: color.Black})
	mDark := next2.(Model)
	if !mDark.styles.DarkBg {
		t.Fatal("expected DarkBg=true after dark BackgroundColorMsg")
	}
}

func TestHostileANSIAndBiDiKeysSanitized(t *testing.T) {
	m := seedPopulatedModel(ui.NewStyles(false), false)
	hostile := "evil\x1b[31mRED\x1b]0;pwn\x07\u202ekey"
	m.prefixRep.Prefixes = []model.PrefixStat{
		{
			Pattern:      hostile,
			TopPrefix:    hostile,
			DominantType: "string",
			EstBytes:     4096,
			ExampleKey:   hostile,
		},
	}
	m.activeView = ViewPrefixes
	m.inspectorOpen = true
	_ = m.syncInspectorForSelection(false)
	m.width = 120
	m.height = 30

	rendered := m.View().Content
	if strings.Contains(rendered, "\x1b[") || strings.Contains(rendered, "\x1b]") || strings.Contains(rendered, "\u202e") {
		t.Fatalf("hostile ANSI or BiDi sequence survived into rendered output: %q", rendered)
	}
	if !strings.Contains(rendered, "evilREDkey") {
		t.Fatalf("expected sanitized text 'evilREDkey' in output, got:\n%s", rendered)
	}
}

func TestResponsiveSplitLayoutAndSortIndicators(t *testing.T) {
	t.Run("split threshold switches side-by-side at 126 cols", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.activeView = ViewNodes
		m.inspectorOpen = true
		_ = m.syncInspectorForSelection(false)

		m.width = 120
		m.height = 24
		lines120 := strings.Split(m.View().Content, "\n")
		if strings.Contains(lines120[2], "|") {
			t.Fatalf("width=120 should use top/bottom split, not side-by-side:\n%s", lines120[2])
		}

		m.width = 126
		m.height = 24
		lines126 := strings.Split(m.View().Content, "\n")
		if !strings.Contains(lines126[2], "|") {
			t.Fatalf("width=126 should use side-by-side split with divider:\n%s", lines126[2])
		}
	})

	t.Run("shard 0 cluster replica displays s0", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.activeView = ViewNodes
		m.width = 100
		m.height = 24
		nodesView := m.View().Content
		foundRep0 := false
		for _, line := range strings.Split(nodesView, "\n") {
			if strings.Contains(line, "10.0.1.11:6379") {
				foundRep0 = true
				if !strings.Contains(line, "s0") {
					t.Fatalf("expected shard 0 cluster replica to display s0 in ViewNodes: %q", line)
				}
			}
		}
		if !foundRep0 {
			t.Fatalf("replica row not found in ViewNodes:\n%s", nodesView)
		}
	})

	t.Run("narrow-width column dropping below 76 cols", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.height = 24
		m.activeView = ViewNodes
		m.width = 74
		narrowNodes := strings.Split(m.View().Content, "\n")[2]
		if strings.Contains(narrowNodes, "SHARD") || strings.Contains(narrowNodes, "HIT%") {
			t.Fatalf("width=74 Nodes should hide SHARD and HIT%%, got header: %q", narrowNodes)
		}
		m.width = 80
		wideNodes := strings.Split(m.View().Content, "\n")[2]
		if !strings.Contains(wideNodes, "SHARD") || !strings.Contains(wideNodes, "HIT%") {
			t.Fatalf("width=80 Nodes should show SHARD and HIT%%, got header: %q", wideNodes)
		}

		m.activeView = ViewPrefixes
		m.width = 74
		narrowPfx := strings.Split(m.View().Content, "\n")[3]
		if strings.Contains(narrowPfx, "IDLE_P50") {
			t.Fatalf("width=74 Prefixes should hide IDLE_P50, got header: %q", narrowPfx)
		}

		m.activeView = ViewClients
		m.width = 74
		narrowCli := strings.Split(m.View().Content, "\n")[2]
		if strings.Contains(narrowCli, "AGE") || strings.Contains(narrowCli, "FLAGS") {
			t.Fatalf("width=74 Clients should hide AGE and FLAGS, got header: %q", narrowCli)
		}
	})

	t.Run("sort arrow preserves column headers", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.width = 100
		m.height = 24
		m.activeView = ViewPrefixes
		m.tableStates[ViewPrefixes] = TableState{SortCol: 5, SortDesc: true}
		pfxHdr := strings.Split(m.View().Content, "\n")[3]
		if !strings.Contains(pfxHdr, "NO_TTL%▼") {
			t.Fatalf("expected unclipped NO_TTL%%▼ in Prefixes header, got: %q", pfxHdr)
		}

		m.activeView = ViewSlowlog
		m.tableStates[ViewSlowlog] = TableState{SortCol: 2, SortDesc: true}
		slwHdr := strings.Split(m.View().Content, "\n")[3]
		if !strings.Contains(slwHdr, "DURATION▼") {
			t.Fatalf("expected unclipped DURATION▼ in Slowlog header, got: %q", slwHdr)
		}
	})

	t.Run("prefixes key-share margin label and empty hints", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.activeView = ViewPrefixes
		m.width = 80
		m.height = 24
		pfx80 := m.View().Content
		if !strings.Contains(pfx80, "±2.1% share") {
			t.Fatalf("expected ±2.1%% share in narrow Prefixes banner:\n%s", pfx80)
		}
		if !strings.Contains(pfx80, "R rescan(2k) · F deep(10k)") {
			t.Fatalf("expected R rescan(2k) · F deep(10k) visible at 80x24:\n%s", pfx80)
		}

		m.width = 120
		pfx120 := m.View().Content
		if !strings.Contains(pfx120, "±2.1% key-share") {
			t.Fatalf("expected ±2.1%% key-share in wide Prefixes banner:\n%s", pfx120)
		}

		hints := m.restingHints()
		has17, hasQuit := false, false
		for _, h := range hints {
			if h[0] == "1-7" && h[1] == "view" {
				has17 = true
			}
			if h[0] == "q" && h[1] == "quit" {
				hasQuit = true
			}
		}
		if !has17 || !hasQuit {
			t.Fatalf("expected 1-7 view and q quit in ViewPrefixes restingHints, got: %+v", hints)
		}

		m.prefixRep = &model.PrefixReport{Source: "live", Prefixes: nil}
		emptyPfx := m.View().Content
		if !strings.Contains(emptyPfx, "No keys found (press R to rescan)") {
			t.Fatalf("expected empty prefix scan hint, got:\n%s", emptyPfx)
		}
	})

	t.Run("triage empty hint prompts prefix scan when unscanned", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.width = 80
		m.height = 24
		m.activeView = ViewTriage
		m.doctorRep = &doctor.Report{Summary: doctor.Summary{Status: "ok", Nodes: 1}}
		m.prefixRep = nil
		triageEmpty := m.View().Content
		if !strings.Contains(triageEmpty, "No active findings (press 2 to run prefix/TTL scan)") {
			t.Fatalf("expected on-demand prefix scan hint in Triage, got:\n%s", triageEmpty)
		}
	})
}

func TestNarrow80x24ViewportColumnsAndChrome(t *testing.T) {
	t.Run("clients preserves omem byte units and hides wide columns", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.clients = []client.ClientConn{
			{ID: "1", Addr: "10.0.2.5:49102", Name: "api-gw", User: "app", DB: 0, Cmd: "get", IdleSec: 5, AgeSec: 120, QBufBytes: 20 << 10, OMemBytes: 20 << 10, Flags: "N"},
			{ID: "2", Addr: "10.0.2.6:49103", Name: "worker", User: "app", DB: 1, Cmd: "blpop", IdleSec: 12, AgeSec: 3600, QBufBytes: 20 << 20, OMemBytes: 20 << 20, Flags: "b"},
		}
		m.activeView = ViewClients
		m.width = 80
		m.height = 24
		cli80 := m.View().Content
		cliLines := strings.Split(cli80, "\n")
		if !strings.Contains(cli80, "20.0 KB") || !strings.Contains(cli80, "20.0 MB") {
			t.Fatalf("6:Clients at 80x24 truncated byte units:\n%s", cli80)
		}
		for _, hidden := range []string{"USER", "QBUF", "AGE", "FLAGS"} {
			if strings.Contains(cliLines[2], hidden) {
				t.Errorf("6:Clients at 80x24 should hide %s, got header: %q", hidden, cliLines[2])
			}
		}
	})

	t.Run("masthead poll label formats ms and seconds", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.width = 80
		m.height = 24
		if got := strings.Split(m.View().Content, "\n")[0]; !strings.Contains(got, "poll 14ms") {
			t.Fatalf("expected 'poll 14ms' in masthead, got: %q", got)
		}
		m.pollMs = 1500
		if got := strings.Split(m.View().Content, "\n")[0]; !strings.Contains(got, "poll 1.5s") {
			t.Fatalf("expected 'poll 1.5s' in masthead for 1500ms, got: %q", got)
		}
		m.profileName = "very-long-production-cluster-profile-name-east"
		m.pollingPaused = true
		if got := strings.Split(m.View().Content, "\n")[0]; !strings.Contains(got, "[PAUSED]") {
			t.Fatalf("expected right-priority [PAUSED] badge unclipped at 80 cols, got: %q", got)
		}
	})

	t.Run("resting footer keeps help and quit hints and breadcrumb badge", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.width = 80
		m.height = 24
		for _, v := range orderedViews {
			m.activeView = v
			footer := strings.Split(m.View().Content, "\n")[23]
			if !strings.Contains(footer, "? help") || !strings.Contains(footer, "q quit") {
				t.Errorf("view %v footer at 80x24 missing '? help' or 'q quit': %q", v, footer)
			}
		}

		m.activeView = ViewClients
		m.navStack = []navCrumb{{view: ViewTriage, targetView: ViewClients, label: "Triage:HOG"}}
		bcFooter := strings.Split(m.View().Content, "\n")[23]
		if !strings.Contains(bcFooter, "<- 1:Tri (Esc)") || !strings.Contains(bcFooter, "? help") || !strings.Contains(bcFooter, "q quit") {
			t.Fatalf("expected breadcrumb badge, '? help', and 'q quit' in footer, got: %q", bcFooter)
		}
	})

	t.Run("standalone nodes and slowlog hide cluster columns", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.activeView = ViewNodes
		m.topo = &client.Topology{
			Mode: "standalone",
			Nodes: []client.NodeSnapshot{
				{Addr: "127.0.0.1:6379", Role: "primary", LinkState: "connected", PingRTTMillis: 0.5, Info: client.ServerInfo{HitRatePct: 95}},
				{Addr: "127.0.0.2:6379", Role: "replica", Err: "dial refused"},
			},
		}
		m.width = 80
		m.height = 24
		nodes80 := m.View().Content
		nodesHdr := strings.Split(nodes80, "\n")[2]
		if strings.Contains(nodesHdr, "SHARD") || strings.Contains(nodesHdr, "SLOTS") {
			t.Fatalf("standalone 3:Nodes at 80x24 should hide SHARD and SLOTS, got: %q", nodesHdr)
		}
		if !strings.Contains(nodes80, "connected") {
			t.Fatalf("standalone 3:Nodes at 80x24 should not clip 'connected':\n%s", nodes80)
		}
		for _, line := range strings.Split(nodes80, "\n") {
			if strings.Contains(line, "127.0.0.2:6379") && (strings.Contains(line, "0%") || strings.Contains(line, "0.0ms")) {
				t.Fatalf("errored node should render '-' instead of 0%%/0.0ms: %q", line)
			}
		}

		m.activeView = ViewSlowlog
		m.topo.Nodes = m.topo.Nodes[:1]
		slwLines := strings.Split(m.View().Content, "\n")
		if strings.Contains(slwLines[3], "NODE") {
			t.Fatalf("standalone 5:Slowlog at 80x24 should hide NODE, got: %q", slwLines[3])
		}
	})

	t.Run("streams renders dash for unknown lag", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.width = 80
		m.height = 24
		m.activeView = ViewStreams
		m.streams = []client.StreamInfo{
			{
				Node: "127.0.0.1:6379", Key: "stream:unk", Length: 10, GroupsCount: 1, MaxLagUnknown: true,
				Groups: []client.StreamGroupInfo{{Name: "g1", Consumers: 1, LagUnknown: true}},
			},
		}
		m.inspectorOpen = true
		_ = m.syncInspectorForSelection(false)
		strOut := m.View().Content
		if !strings.Contains(strOut, "max_lag=-") || !strings.Contains(strOut, "lag=-") {
			t.Fatalf("4:Streams inspector should render max_lag=- and lag=- for unknown lag:\n%s", strOut)
		}
	})

	t.Run("help overlay shows scroll indicator without truncating keys", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.width = 80
		m.height = 24
		m.overlay = OverlayHelp
		m.helpScroll = 0
		helpLines := strings.Split(m.View().Content, "\n")
		if !strings.Contains(helpLines[2], "j/k scroll") || !strings.Contains(helpLines[2], "1-") {
			t.Fatalf("expected scroll range indicator in '?' Help header, got: %q", helpLines[2])
		}
		for _, row := range m.helpLines() {
			if strings.Contains(row, "…") {
				t.Errorf("Help overlay row truncated at 80x24: %q", row)
			}
		}
	})

	t.Run("pickers render selection cursor in color and plain modes", func(t *testing.T) {
		for _, colored := range []bool{true, false} {
			mc := seedPopulatedModel(ui.NewStyles(colored), false)
			mc.width = 100
			mc.height = 28
			mc.activeView = ViewNodes
			for _, ov := range []OverlayID{OverlaySort, OverlayYank, OverlayProfiles, OverlayCommand} {
				mc.overlay = ov
				mc.popupSel = 0
				mc.profileSel = 0
				mc.paletteSel = 0
				out := mc.View().Content
				if !strings.Contains(out, "> ") {
					t.Errorf("overlay %v (color=%v) missing '>' selection cursor prefix", ov, colored)
				}
			}
		}
	})

	t.Run("workbench shows preloaded scan and edit hints", func(t *testing.T) {
		m := seedPopulatedModel(ui.NewStyles(false), false)
		m.width = 80
		m.height = 24
		m.activeView = ViewPrefixes
		m, _ = sendKey(m, keyCode(tea.KeyEnter))
		wbView := m.View().Content
		if !strings.Contains(wbView, "Press Enter or Ctrl+R to run preloaded SCAN") {
			t.Fatalf("expected preloaded SCAN hint in Workbench:\n%s", wbView)
		}
		m.wbEditing = true
		wbEditView := m.View().Content
		if !strings.Contains(wbEditView, "Ctrl+U clear") {
			t.Fatalf("expected 'Ctrl+U clear' hint in Workbench [EDIT] mode:\n%s", wbEditView)
		}
	})
}

func TestPrefixNoTTLSeverityStylingAndInspectorMinAvgMax(t *testing.T) {
	st := ui.NewStylesWithBg(true, true)
	m := seedPopulatedModel(st, false)
	m.activeView = ViewPrefixes
	m.width = 120
	m.height = 28
	m.prefixRep.Prefixes = []model.PrefixStat{
		{
			Pattern:        "hog:cache:<uuid>",
			TopPrefix:      "hog:cache:*",
			DominantType:   "string",
			SampledKeys:    100,
			SampledBytes:   100 * 4096,
			EstBytes:       40 << 20,
			MemorySharePct: 40.0,
			MinKeyBytes:    128,
			MaxKeyBytes:    16384,
			NoTTLPct:       99.0,
		},
		{
			Pattern:        "amber:cache:<int>",
			TopPrefix:      "amber:cache:*",
			DominantType:   "string",
			SampledKeys:    50,
			SampledBytes:   50 * 2048,
			EstBytes:       8 << 20,
			MemorySharePct: 8.0,
			MinKeyBytes:    0,
			MaxKeyBytes:    8192,
			NoTTLPct:       97.0,
		},
		{
			Pattern:        "tiny:cfg:<int>",
			TopPrefix:      "tiny:cfg:*",
			DominantType:   "string",
			SampledKeys:    10,
			SampledBytes:   10 * 512,
			EstBytes:       256 << 10,
			MemorySharePct: 0.2,
			NoTTLPct:       100.0,
		},
	}
	m.tableStates[ViewPrefixes] = TableState{Selected: 2, SelectedKey: "tiny:cfg:<int>", SortCol: 2, SortDesc: true}
	viewOut := m.View().Content

	// Selected row uses SelectedRow surface; verify unselected resting rows for hog (Fail) and amber (Warn).
	if !strings.Contains(viewOut, st.Fail.Render("  99.0%")) && !strings.Contains(viewOut, st.Fail.Render(" 99.0%")) && !strings.Contains(viewOut, st.Fail.Render("99.0%")) {
		t.Fatalf("expected >=32 MiB no-TTL prefix to render in Fail (red) style")
	}
	if !strings.Contains(viewOut, st.Warn.Render("  97.0%")) && !strings.Contains(viewOut, st.Warn.Render(" 97.0%")) && !strings.Contains(viewOut, st.Warn.Render("97.0%")) {
		t.Fatalf("expected 8 MiB no-TTL prefix to render in Warn (amber) style")
	}

	// Move selection off tiny row so tiny row renders as resting and verify it does NOT get Warn/Fail.
	m.tableStates[ViewPrefixes] = TableState{Selected: 0, SelectedKey: "hog:cache:<uuid>", SortCol: 2, SortDesc: true}
	viewOut2 := m.View().Content
	if strings.Contains(viewOut2, st.Warn.Render(" 100.0%")) || strings.Contains(viewOut2, st.Warn.Render("100.0%")) ||
		strings.Contains(viewOut2, st.Fail.Render(" 100.0%")) || strings.Contains(viewOut2, st.Fail.Render("100.0%")) {
		t.Fatalf("expected <1 MiB prefix with 100%% no-TTL not to use Warn/Fail style")
	}

	// Prefix inspector uses MinKeyBytes (128 B) instead of avgBytes (4.0 KB) when MinKeyBytes > 0.
	plain := ui.NewStyles(false)
	linesWithMin := strings.Join(buildPrefixInspectorLines(m.prefixRep.Prefixes[0], m.prefixRep, plain), "\n")
	if !strings.Contains(linesWithMin, "128 B / 4.0 KB / 16.0 KB") {
		t.Fatalf("expected Min/Avg/Max '128 B / 4.0 KB / 16.0 KB' using MinKeyBytes, got:\n%s", linesWithMin)
	}

	// Prefix inspector falls back to avgBytes when MinKeyBytes <= 0.
	linesFallback := strings.Join(buildPrefixInspectorLines(m.prefixRep.Prefixes[1], m.prefixRep, plain), "\n")
	if !strings.Contains(linesFallback, "2.0 KB / 2.0 KB / 8.0 KB") {
		t.Fatalf("expected Min/Avg/Max fallback '2.0 KB / 2.0 KB / 8.0 KB' when MinKeyBytes is 0, got:\n%s", linesFallback)
	}
}
