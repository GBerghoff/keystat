// Package tui implements the 7-workspace interactive Bubble Tea v2 terminal UI for keystat.
package tui

import (
	"unicode"

	tea "charm.land/bubbletea/v2"
)

// ViewID identifies one of the 7 operator workspaces.
type ViewID int

const (
	ViewTriage ViewID = iota
	ViewPrefixes
	ViewNodes
	ViewStreams
	ViewSlowlog
	ViewClients
	ViewWorkbench

	tableKeyHotKeys ViewID = 100
)

var orderedViews = []ViewID{
	ViewTriage,
	ViewPrefixes,
	ViewNodes,
	ViewStreams,
	ViewSlowlog,
	ViewClients,
	ViewWorkbench,
}

func (v ViewID) String() string {
	switch v {
	case ViewTriage:
		return "Triage"
	case ViewPrefixes:
		return "Prefixes"
	case ViewNodes:
		return "Nodes"
	case ViewStreams:
		return "Streams"
	case ViewSlowlog:
		return "Slowlog"
	case ViewClients:
		return "Clients"
	case ViewWorkbench:
		return "Workbench"
	default:
		return "Unknown"
	}
}

func (v ViewID) ShortString() string {
	switch v {
	case ViewTriage:
		return "Tri"
	case ViewPrefixes:
		return "Pfx"
	case ViewNodes:
		return "Nod"
	case ViewStreams:
		return "Str"
	case ViewSlowlog:
		return "Slw"
	case ViewClients:
		return "Cli"
	case ViewWorkbench:
		return "Wrk"
	default:
		return "Unk"
	}
}

// OverlayID identifies an active modal drawer, chord popup, or help screen.
type OverlayID int

const (
	OverlayNone OverlayID = iota
	OverlayHelp
	OverlayCommand
	OverlayFilter
	OverlayConfirmWrite
	OverlayProfiles
	OverlayYank
	OverlaySort
)

// navCrumb records a cross-view pivot so Backspace or Esc restores the origin workspace.
type navCrumb struct {
	view             ViewID
	filter           string
	selectedKey      string
	targetView       ViewID
	targetPrevFilter string
	label            string
}

type helpSection struct {
	Title string
	Rows  []helpRow
}

type helpRow struct {
	Key  string
	Desc string
}

var helpSections = []helpSection{
	{
		Title: "NAVIGATION & WORKSPACES",
		Rows: []helpRow{
			{"1 - 7", "Switch workspace (1:Triage 2:Prefixes 3:Nodes 4:Streams 5:Slowlog 6:Clients 7:Workbench)"},
			{"j/k · Up/Down", "Move row selection or scroll active pane"},
			{"PgUp/Dn · g/G", "Page scroll or jump to top / bottom"},
			{"Enter", "Triage: pivot | Prefixes/HotKeys: inspect key in Workbench | Workbench: run or edit"},
			{"Esc / Backspace", "Close overlay or inspector, cancel edit, or pop cross-view pivot breadcrumb"},
			{"/", "Multi-token filter across row fields (prefix token with ! to negate, e.g. 'sess !temp')"},
			{"X", "Clear active filter on current workspace"},
			{"s / S", "Open Sort menu (s) or reverse sort direction ascending/descending (S)"},
			{"r / p", "Refresh live snapshot now (r), or pause/resume 5s auto-refresh polling (p)"},
			{"P", "Switch saved connection profile (always resets session to [RO] read-only mode)"},
			{":", "Open command palette (:1..:7, :scan, :hotkeys, :pause, :profile, :ro, :inspect, :cmd, :help, :q)"},
			{"?", "Toggle this keybinding reference"},
			{"q / Ctrl+C", "Quit keystat"},
		},
	},
	{
		Title: "SPLIT INSPECTOR & YANK",
		Rows: []helpRow{
			{"Space", "Toggle synchronized Split Inspector (right split >=126 cols, bottom split <126 cols)"},
			{"Tab", "Switch keyboard focus between primary table and open Split Inspector"},
			{"z", "Toggle full-body zoom on open Split Inspector (auto-focuses for scrolling)"},
			{"w", "Toggle line wrapping in open Split Inspector or Workbench output"},
			{"y", "Open Yank menu (1: item, 2: redacted JSON, 3: redacted CLI cmd, 4: Workbench output)"},
		},
	},
	{
		Title: "2:PREFIXES",
		Rows: []helpRow{
			{"H", "Toggle Hot Keys view (LFU OBJECT FREQ or active IDLETIME; Enter inspects selected key)"},
			{"R / F", "Trigger 2,000-key replica-preferred rescan (R) or deeper 10,000-key sample scan (F)"},
		},
	},
	{
		Title: "7:WORKBENCH",
		Rows: []helpRow{
			{"i / e / Enter", "Focus input to edit (i/e); Enter runs a preloaded command or enters edit mode"},
			{"Ctrl+R / Enter", "Execute command or inspect key ([RO] guard and [RW] write confirmation enforced)"},
			{"m", "Toggle between CMD (RESP command runner) and INSPECT (bounded key inspector) modes"},
			{"J", "Toggle JSON output highlighting vs native RESP/inspect formatting"},
			{"Up / Down", "Cycle persisted redacted history for current mode while editing"},
			{"Ctrl+U", "Clear the active Workbench input line while editing"},
		},
	},
}

func printableText(msg tea.KeyPressMsg) string {
	k := msg.Key()
	if k.Mod&(tea.ModCtrl|tea.ModAlt|tea.ModSuper|tea.ModMeta|tea.ModHyper) != 0 {
		return ""
	}
	if k.Text != "" {
		return k.Text
	}
	if k.Code == tea.KeySpace {
		return " "
	}
	if k.Code >= 0x20 && unicode.IsPrint(k.Code) && k.Code != tea.KeyDelete {
		return string(k.Code)
	}
	return ""
}
