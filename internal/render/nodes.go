package render

import (
	"fmt"
	"strings"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/ui"
)

const shortMaxNodes = 6

// NodesText renders topology metadata and a full per-node health and metrics table.
func NodesText(topo *client.Topology, st ui.Styles) string {
	if topo == nil {
		return st.Dim.Render("No topology data.") + "\n"
	}

	var b strings.Builder
	b.WriteString(renderTopologyHeader(topo, st))
	b.WriteByte('\n')

	if len(topo.Nodes) == 0 {
		b.WriteString(st.Dim.Render("No nodes discovered.") + "\n")
		return b.String()
	}

	b.WriteString(renderNodesTable(topo.Nodes, hasClusterSlots(topo), st))
	writeNodeErrors(&b, topo.Nodes, st)
	return b.String()
}

// NodesShort renders a compact multi-line summary of topology state and node metrics.
func NodesShort(topo *client.Topology, st ui.Styles) string {
	if topo == nil {
		return st.Dim.Render("No topology data.") + "\n"
	}

	var b strings.Builder
	mode := topologyModeLabel(topo)
	parts := []string{
		st.Section.Render("mode:") + " " + st.Value.Render(mode),
		st.Section.Render("nodes:") + " " + st.Value.Render(fmt.Sprintf("%d", len(topo.Nodes))),
	}
	if state := redact.SanitizeInline(strings.TrimSpace(topo.ClusterState)); state != "" {
		parts = append(parts, st.Section.Render("state:")+" "+st.HealthBadge(state))
	}
	if hasClusterSlots(topo) {
		slotStr := fmt.Sprintf("%d assigned", topo.SlotsAssigned)
		if topo.UnassignedSlots > 0 {
			slotStr += " / " + st.Fail.Render(fmt.Sprintf("%d unassigned", topo.UnassignedSlots))
		}
		parts = append(parts, st.Section.Render("slots:")+" "+slotStr)
	}
	b.WriteString(strings.Join(parts, "  ") + "\n")

	if len(topo.Nodes) == 0 {
		b.WriteString(st.Dim.Render("No nodes discovered.") + "\n")
		return b.String()
	}

	limit := min(len(topo.Nodes), shortMaxNodes)
	for i := range limit {
		n := topo.Nodes[i]
		addr := redact.SanitizeInline(n.Addr)
		role := nodeRoleLabel(n)
		keys := nodeTotalKeys(n)
		state := formatNodeStateCell(n, st, nodeStateRaw(n))
		fmt.Fprintf(&b, "  %s (%s)  keys=%s  mem=%s  ops=%s/s  rtt=%s  %s\n",
			st.Key.Render(addr),
			st.Dim.Render(role),
			FormatCount(keys),
			FormatBytes(n.Info.UsedMemory),
			FormatCount(n.Info.InstantaneousOpsPerSec),
			formatNodeRTT(n),
			state,
		)
	}
	writeMoreLine(&b, len(topo.Nodes), limit, st)
	return b.String()
}

func renderTopologyHeader(topo *client.Topology, st ui.Styles) string {
	parts := []string{
		st.Title.Render("TOPOLOGY"),
		st.Dim.Render("mode:") + " " + st.Value.Render(topologyModeLabel(topo)),
	}
	if state := redact.SanitizeInline(strings.TrimSpace(topo.ClusterState)); state != "" {
		parts = append(parts, st.Dim.Render("cluster:")+" "+st.HealthBadge(state))
	}
	if hasClusterSlots(topo) {
		parts = append(parts, st.Dim.Render("slots:")+" "+st.Value.Render(fmt.Sprintf("%d assigned", topo.SlotsAssigned)))
		unassigned := fmt.Sprintf("%d", topo.UnassignedSlots)
		if topo.UnassignedSlots > 0 {
			unassigned = st.Fail.Render(unassigned)
		} else {
			unassigned = st.Pass.Render(unassigned)
		}
		parts = append(parts, st.Dim.Render("unassigned:")+" "+unassigned)
		if topo.MigratingSlots > 0 || topo.ImportingSlots > 0 {
			parts = append(parts, st.Warn.Render(fmt.Sprintf("migrating:%d importing:%d", topo.MigratingSlots, topo.ImportingSlots)))
		}
	}
	return strings.Join(parts, "  ") + "\n"
}

func renderNodesTable(nodes []client.NodeSnapshot, isCluster bool, st ui.Styles) string {
	cols := []tableCol{
		{header: "ADDR", maxWidth: 32},
		{header: "ROLE", maxWidth: 10},
		{header: "SHARD/SLOTS", maxWidth: 22},
		{header: "KEYS", alignRight: true},
		{header: "MEM/MAX", alignRight: true},
		{header: "FRAG", alignRight: true},
		{header: "OPS/S", alignRight: true},
		{header: "HIT%", alignRight: true},
		{header: "RTT", alignRight: true},
		{header: "STATE", maxWidth: 24},
	}

	rows := make([][]string, len(nodes))
	for i, n := range nodes {
		rows[i] = []string{
			n.Addr,
			nodeRoleLabel(n),
			formatNodeShardSlots(n, isCluster),
			FormatCount(nodeTotalKeys(n)),
			formatNodeMemMax(n),
			formatNodeFrag(n),
			FormatCount(n.Info.InstantaneousOpsPerSec),
			formatNodeHitRate(n),
			formatNodeRTT(n),
			nodeStateRaw(n),
		}
	}

	return renderTable(cols, rows, st, "", func(row, col int, raw, padded string) string {
		n := nodes[row]
		switch col {
		case 0:
			return st.Key.Render(padded)
		case 1, 2:
			return st.Dim.Render(padded)
		case 5:
			if n.Info.MemFragmentationRatio >= 1.5 || (n.Info.MemFragmentationRatio > 0 && n.Info.MemFragmentationRatio < 1.0 && n.Info.UsedMemory >= 10<<20) {
				return st.Warn.Render(padded)
			}
			return st.Value.Render(padded)
		case 9:
			return formatNodeStateCell(n, st, padded)
		default:
			if raw == "-" {
				return st.Dim.Render(padded)
			}
			return st.Value.Render(padded)
		}
	})
}

func writeNodeErrors(b *strings.Builder, nodes []client.NodeSnapshot, st ui.Styles) {
	var errBuf strings.Builder
	for _, n := range nodes {
		if clean := redact.SanitizeInline(strings.TrimSpace(n.Err)); clean != "" {
			fmt.Fprintf(&errBuf, "  %s %s: %s\n",
				st.Fail.Render("!"),
				st.Key.Render(redact.SanitizeInline(n.Addr)),
				clean,
			)
		}
	}
	if errBuf.Len() == 0 {
		return
	}
	b.WriteByte('\n')
	b.WriteString(st.Fail.Render("Node Errors") + "\n")
	b.WriteString(errBuf.String())
}

func topologyModeLabel(topo *client.Topology) string {
	m := redact.SanitizeInline(strings.TrimSpace(topo.Mode))
	if m == "" {
		return "standalone"
	}
	return m
}

func hasClusterSlots(topo *client.Topology) bool {
	return strings.EqualFold(topo.Mode, "cluster") ||
		topo.SlotsAssigned > 0 ||
		topo.UnassignedSlots > 0 ||
		topo.MigratingSlots > 0 ||
		topo.ImportingSlots > 0
}

func nodeRoleLabel(n client.NodeSnapshot) string {
	if r := redact.SanitizeInline(strings.TrimSpace(n.Role)); r != "" {
		return r
	}
	if r := redact.SanitizeInline(strings.TrimSpace(n.Info.Role)); r != "" {
		return r
	}
	return "-"
}

func nodeTotalKeys(n client.NodeSnapshot) int64 {
	if n.TotalKeys > 0 {
		return n.TotalKeys
	}
	return n.Info.TotalKeys()
}

func formatNodeShardSlots(n client.NodeSnapshot, isCluster bool) string {
	if len(n.Slots) == 0 && n.SlotCount == 0 {
		if isCluster || n.ShardIndex > 0 {
			return fmt.Sprintf("s%d", n.ShardIndex)
		}
		return "-"
	}
	if len(n.Slots) == 0 {
		return fmt.Sprintf("s%d (%d)", n.ShardIndex, n.SlotCount)
	}
	ranges := make([]string, 0, min(len(n.Slots), 2))
	for i := 0; i < len(n.Slots) && i < 2; i++ {
		sr := n.Slots[i]
		if sr.Start == sr.End {
			ranges = append(ranges, fmt.Sprintf("%d", sr.Start))
		} else {
			ranges = append(ranges, fmt.Sprintf("%d-%d", sr.Start, sr.End))
		}
	}
	label := fmt.Sprintf("s%d %s", n.ShardIndex, strings.Join(ranges, ","))
	if len(n.Slots) > 2 {
		label += fmt.Sprintf(" +%d", len(n.Slots)-2)
	}
	return label
}

func formatNodeMemMax(n client.NodeSnapshot) string {
	used := FormatBytes(n.Info.UsedMemory)
	if n.Info.MaxMemory > 0 {
		return used + "/" + FormatBytes(n.Info.MaxMemory)
	}
	return used
}

func formatNodeFrag(n client.NodeSnapshot) string {
	if n.Info.MemFragmentationRatio <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f", n.Info.MemFragmentationRatio)
}

func formatNodeHitRate(n client.NodeSnapshot) string {
	if n.Info.KeyspaceHits+n.Info.KeyspaceMisses == 0 && n.Info.HitRatePct == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f%%", n.Info.HitRatePct)
}

func formatNodeRTT(n client.NodeSnapshot) string {
	if n.PingRTTMillis <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1fms", n.PingRTTMillis)
}

func nodeStateRaw(n client.NodeSnapshot) string {
	if errMsg := redact.SanitizeInline(strings.TrimSpace(n.Err)); errMsg != "" {
		return "ERR: " + errMsg
	}
	if link := redact.SanitizeInline(strings.TrimSpace(n.LinkState)); link != "" {
		return link
	}
	return "ok"
}

func formatNodeStateCell(n client.NodeSnapshot, st ui.Styles, text string) string {
	if strings.TrimSpace(n.Err) != "" {
		return st.Fail.Render(text)
	}
	switch strings.ToLower(strings.TrimSpace(n.LinkState)) {
	case "", "connected", "ok", "up":
		return st.Pass.Render(text)
	case "disconnected", "fail", "down":
		return st.Fail.Render(text)
	default:
		return st.Warn.Render(text)
	}
}
