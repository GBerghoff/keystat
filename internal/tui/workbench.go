package tui

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
)

const maxWorkbenchHistory = 50

// WorkbenchMode selects between the RESP command runner and bounded key inspector.
type WorkbenchMode int

const (
	WorkbenchCMD WorkbenchMode = iota
	WorkbenchInspect
)

func (wm WorkbenchMode) String() string {
	if wm == WorkbenchInspect {
		return "INSPECT"
	}
	return "CMD"
}

type wbHistoryEntry struct {
	Mode      string `json:"mode"`
	Command   string `json:"command"`
	Timestamp string `json:"ts,omitempty"`
}

func resolveHistoryPath(cfgPath, explicitPath string) string {
	if strings.TrimSpace(explicitPath) != "" {
		return strings.TrimSpace(explicitPath)
	}
	p, err := config.HistoryPath(cfgPath)
	if err != nil {
		return ""
	}
	return p
}

func loadWorkbenchHistory(path string) []wbHistoryEntry {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var entries []wbHistoryEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e wbHistoryEntry
		if json.Unmarshal([]byte(line), &e) == nil && strings.TrimSpace(e.Command) != "" {
			entries = append(entries, e)
		}
	}
	if len(entries) > maxWorkbenchHistory {
		entries = entries[len(entries)-maxWorkbenchHistory:]
	}
	return entries
}

func saveWorkbenchHistory(path string, entries []wbHistoryEntry) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if len(entries) > maxWorkbenchHistory {
		entries = entries[len(entries)-maxWorkbenchHistory:]
	}

	var buf bytes.Buffer
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			continue
		}
		buf.Write(redact.EscapeJSONControls(line))
		buf.WriteByte('\n')
	}
	return config.WriteAtomic0600(path, buf.Bytes())
}

func (m *Model) appendWorkbenchHistory(mode WorkbenchMode, redactedCmd string) {
	cmd := strings.TrimSpace(redact.SanitizeInline(redactedCmd))
	if cmd == "" {
		return
	}
	entry := wbHistoryEntry{
		Mode:      mode.String(),
		Command:   cmd,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	if n := len(m.wbHistory); n > 0 && m.wbHistory[n-1].Command == entry.Command && m.wbHistory[n-1].Mode == entry.Mode {
		m.wbHistory[n-1].Timestamp = entry.Timestamp
	} else {
		m.wbHistory = append(m.wbHistory, entry)
		if len(m.wbHistory) > maxWorkbenchHistory {
			m.wbHistory = m.wbHistory[len(m.wbHistory)-maxWorkbenchHistory:]
		}
	}
	m.wbHistoryIdx = -1
	_ = saveWorkbenchHistory(m.historyPath, m.wbHistory)
}

func (m *Model) setWorkbenchMode(target WorkbenchMode) {
	if m.wbMode == target {
		return
	}
	if m.wbMode == WorkbenchCMD {
		m.wbSavedCMD = m.wbInput.Text()
		m.wbMode = WorkbenchInspect
		m.wbInput.SetText(m.wbSavedInspect)
	} else {
		m.wbSavedInspect = m.wbInput.Text()
		m.wbMode = WorkbenchCMD
		m.wbInput.SetText(m.wbSavedCMD)
	}
	m.wbHistoryIdx = -1
}

func (m Model) wbVisibleHeight() int {
	bodyH := max(1, m.height-3)
	return max(1, bodyH-3)
}

func (m Model) wbMaxScroll() int {
	total := renderedLineCount(m.wbOutputLines, max(1, m.width), m.wrapLines)
	return max(0, total-m.wbVisibleHeight())
}

func (m Model) submitWorkbenchInput() (Model, tea.Cmd) {
	raw := strings.TrimSpace(m.wbInput.Text())
	if raw == "" {
		m.wbLastErr = "Enter a command or key name first"
		m.wbLastRESP = nil
		m.wbLastInspect = nil
		m.restyleWorkbenchForTheme()
		return m, nil
	}

	if m.wbMode == WorkbenchInspect {
		key := raw
		redactedKey := redact.SanitizeInline(redact.RedactString(key))
		m.appendWorkbenchHistory(WorkbenchInspect, redactedKey)
		m.wbLoading = true
		m.wbLastErr = ""
		m.wbLastHeader = "INSPECT " + redactedKey
		m.wbScroll = 0
		return m, m.execWorkbenchInspectCmd(key)
	}

	args, err := parseCommandArgs(raw)
	if err != nil {
		m.wbLastErr = err.Error()
		m.wbLastRESP = nil
		m.wbLastInspect = nil
		m.restyleWorkbenchForTheme()
		return m, nil
	}
	if len(args) == 0 {
		return m, nil
	}

	redactedCmd := render.FormatRedactedCommand(args, 0)
	roErr := client.CheckCommand(args, false)
	if m.readOnly {
		if roErr != nil {
			m.wbLastErr = "blocked in [RO] mode; restart with --allow-write to permit writes or blocking commands"
			m.wbLastRESP = nil
			m.wbLastInspect = nil
			m.wbLastHeader = "BLOCKED [RO] · " + redactedCmd
			m.wbScroll = 0
			m.restyleWorkbenchForTheme()
			return m, nil
		}
	} else if roErr != nil {
		// In [RW] mode, require explicit confirmation before executing mutating or blocking commands.
		m.pendingWriteArgs = args
		m.pendingWriteRedacted = redactedCmd
		m.overlay = OverlayConfirmWrite
		m.wbEditing = false
		return m, nil
	}

	m.appendWorkbenchHistory(WorkbenchCMD, redactedCmd)
	m.wbLoading = true
	m.wbLastErr = ""
	m.wbLastHeader = "CMD · " + redactedCmd
	m.wbScroll = 0
	return m, m.execWorkbenchCmd(args, redactedCmd, false)
}

func (m Model) confirmPendingWrite() (Model, tea.Cmd) {
	args := m.pendingWriteArgs
	redactedCmd := m.pendingWriteRedacted
	m.pendingWriteArgs = nil
	m.pendingWriteRedacted = ""
	m.overlay = OverlayNone
	m.statusMsg = ""
	m.statusExpiresAt = time.Time{}
	if len(args) == 0 {
		return m, nil
	}
	m.appendWorkbenchHistory(WorkbenchCMD, redactedCmd)
	m.wbLoading = true
	m.wbLastErr = ""
	m.wbLastHeader = "CMD [RW] · " + redactedCmd
	m.wbScroll = 0
	return m, m.execWorkbenchCmd(args, redactedCmd, true)
}

func (m *Model) applyWorkbenchResult(msg workbenchResultMsg) {
	m.wbLoading = false
	m.wbScroll = 0
	cmdLabel := redact.SanitizeInline(redact.RedactString(msg.command))
	if msg.err != nil {
		m.wbLastErr = redact.SanitizeInline(msg.err.Error())
		m.wbLastRESP = nil
		m.wbLastInspect = nil
		m.wbLastHeader = fmt.Sprintf("%s ERROR (%dms) · %s", msg.mode.String(), msg.durationMs, cmdLabel)
		m.restyleWorkbenchForTheme()
		return
	}
	m.wbLastErr = ""
	m.wbLastRESP = msg.respVal
	m.wbLastInspect = msg.inspectVal
	m.wbLastHeader = fmt.Sprintf("%s OK (%dms) · %s", msg.mode.String(), msg.durationMs, cmdLabel)
	m.restyleWorkbenchForTheme()
}

func (m *Model) restyleWorkbenchForTheme() {
	st := m.styles
	if m.wbLastErr != "" {
		m.wbRawJSON = marshalPrettySafe(map[string]string{"error": m.wbLastErr})
		m.wbOutputLines = []string{" " + st.Fail.Render("Error: "+redact.SanitizeInline(m.wbLastErr))}
		return
	}
	if m.wbLastInspect != nil {
		raw := marshalPrettySafe(m.wbLastInspect)
		m.wbRawJSON = raw
		var txt string
		if m.wbJSONView {
			txt = render.ColorizeJSON(raw, st)
		} else {
			txt = render.InspectText(m.wbLastInspect, st)
		}
		m.wbOutputLines = splitPrefixedLines(txt)
		return
	}
	if m.wbLastRESP != nil {
		raw := marshalPrettySafe(m.wbLastRESP.ToJSONValue())
		m.wbRawJSON = raw
		var txt string
		if m.wbJSONView {
			txt = render.ColorizeJSON(raw, st)
		} else {
			txt = render.RESPText(*m.wbLastRESP, st)
		}
		m.wbOutputLines = splitPrefixedLines(txt)
		return
	}
	m.wbOutputLines = nil
	m.wbRawJSON = ""
}

func splitPrefixedLines(text string) []string {
	trimmed := strings.TrimRight(text, "\n")
	if trimmed == "" {
		return nil
	}
	raw := strings.Split(trimmed, "\n")
	out := make([]string, len(raw))
	for i, l := range raw {
		if l != "" {
			out[i] = " " + l
		}
	}
	return out
}

func (m Model) modeHistoryCommands() []string {
	wantMode := m.wbMode.String()
	out := make([]string, 0, len(m.wbHistory))
	for _, e := range m.wbHistory {
		entryMode := strings.ToUpper(strings.TrimSpace(e.Mode))
		if entryMode == "" {
			entryMode = WorkbenchCMD.String()
		}
		if entryMode == wantMode {
			out = append(out, e.Command)
		}
	}
	return out
}

func (m Model) handleWorkbenchEditingKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.Key()
	ks := msg.String()

	switch {
	case k.Code == tea.KeyEscape:
		m.wbEditing = false
		return m, nil
	case k.Code == tea.KeyEnter, ks == "ctrl+r":
		m.wbEditing = false
		return m.submitWorkbenchInput()
	case k.Code == tea.KeyUp:
		hist := m.modeHistoryCommands()
		if len(hist) > 0 {
			if m.wbHistoryIdx < 0 || m.wbHistoryIdx >= len(hist) {
				m.wbHistoryIdx = len(hist) - 1
			} else if m.wbHistoryIdx > 0 {
				m.wbHistoryIdx--
			}
			m.wbInput.SetText(hist[m.wbHistoryIdx])
		}
		return m, nil
	case k.Code == tea.KeyDown:
		hist := m.modeHistoryCommands()
		if len(hist) > 0 && m.wbHistoryIdx >= 0 {
			if m.wbHistoryIdx < len(hist)-1 {
				m.wbHistoryIdx++
				m.wbInput.SetText(hist[m.wbHistoryIdx])
			} else {
				m.wbHistoryIdx = -1
				m.wbInput.Clear()
			}
		}
		return m, nil
	default:
		m.wbInput.HandleKey(msg)
		return m, nil
	}
}

func (m Model) renderWorkbenchView(width, height int) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	st := m.styles
	modeTag := st.Accent.Render("[" + m.wbMode.String() + "]")
	if !st.Color {
		modeTag = "[" + m.wbMode.String() + "]"
	}
	editBadge := ""
	if m.wbEditing {
		if st.Color {
			editBadge = " " + st.BadgeYellow.Render("[EDIT]")
		} else {
			editBadge = " [EDIT]"
		}
	}
	fmtTag := "RESP"
	if m.wbMode == WorkbenchInspect {
		fmtTag = "INSPECT"
	}
	if m.wbJSONView {
		fmtTag = "JSON"
	}
	hdr := composeBarRightPriority(" "+st.Title.Render("WORKBENCH")+" "+modeTag+editBadge, st.Dim.Render(fmtTag)+" ", width, st.BandHeader, st.Color)

	prompt := " cmd> "
	if m.wbMode == WorkbenchInspect {
		prompt = " key> "
	}
	promptStyled := st.Key.Render(prompt)
	inputW := max(8, width-lipgloss.Width(prompt)-1)
	inputLine := promptStyled + m.wbInput.Render(inputW, st, m.wbEditing)
	if m.wbEditing {
		inputLine = renderSurfaceLine(inputLine, width, st.Masthead2, st.Color)
	} else {
		inputLine = render.Truncate(inputLine, width)
	}

	outTitle := "OUTPUT"
	if m.wbLastHeader != "" {
		outTitle = m.wbLastHeader
	}
	if m.wbLoading {
		outTitle += " [running...]"
	}
	wrapBadge := "w wrap:off"
	if m.wrapLines {
		wrapBadge = "w wrap:on"
	}
	rightMeta := wrapBadge + " · " + fmtTag
	if height > 3 {
		contentH := height - 3
		totalOut := renderedLineCount(m.wbOutputLines, width, m.wrapLines)
		if totalOut > contentH {
			off := min(max(0, m.wbScroll), max(0, totalOut-contentH))
			rightMeta = fmt.Sprintf("%d-%d/%d · %s", off+1, min(totalOut, off+contentH), totalOut, rightMeta)
		}
	}
	outBand := composeBarRightPriority(" "+st.Section.Render(redact.SanitizeInline(outTitle)), st.Dim.Render(rightMeta)+" ", width, st.BandHeader, st.Color)

	out := make([]string, 0, height)
	out = append(out, hdr)
	if height >= 2 {
		out = append(out, inputLine)
	}
	if height >= 3 {
		out = append(out, outBand)
	}
	if height <= 3 {
		return padLinesToHeight(out, height)
	}

	contentH := height - 3
	if len(m.wbOutputLines) == 0 {
		var placeholder []string
		if m.wbLoading {
			placeholder = []string{" " + st.Dim.Render("Executing request...")}
		} else if m.wbMode == WorkbenchInspect {
			placeholder = []string{
				" " + st.Dim.Render("Press i or Enter to type a key name, then Enter to inspect metadata & preview."),
			}
		} else if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(m.wbInput.Text())), "SCAN ") {
			placeholder = []string{
				" " + st.Dim.Render("Press Enter or Ctrl+R to run preloaded SCAN"),
			}
		} else {
			placeholder = []string{
				" " + st.Dim.Render("Press i or Enter to type a read-only command (e.g. PING, INFO memory, SCAN 0 MATCH * COUNT 20)."),
			}
		}
		out = append(out, sliceAndClampLines(placeholder, 0, contentH, width, m.wrapLines)...)
		return padLinesToHeight(out, height)
	}

	out = append(out, sliceAndClampLines(m.wbOutputLines, m.wbScroll, contentH, width, m.wrapLines)...)
	return padLinesToHeight(out, height)
}
