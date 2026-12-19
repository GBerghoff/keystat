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
