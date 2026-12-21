package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
)

// viewCache memoizes filtered/sorted prefix and client lists and O(1) key-index maps so
// navigating 50,000+ prefixes or 10,000+ clients renders in <1ms per keypress.
type viewCache struct {
	prefixFirstPtr *model.PrefixStat
	prefixSrcLen   int
	prefixFilter   string
	prefixSortCol  int
	prefixSortDesc bool
	prefixes       []model.PrefixStat
	prefixIndex    map[string]int

	clientFirstPtr *client.ClientConn
	clientSrcLen   int
	clientFilter   string
	clientSortCol  int
	clientSortDesc bool
	clients        []client.ClientConn
	clientIndex    map[string]int
}

func (m Model) getFilteredPrefixes() ([]model.PrefixStat, map[string]int) {
	if m.prefixRep == nil || len(m.prefixRep.Prefixes) == 0 {
		return nil, nil
	}
	src := m.prefixRep.Prefixes
	filter := m.filters[ViewPrefixes]
	ts := m.tableStates[ViewPrefixes]
	firstPtr := &src[0]

	if m.cache != nil &&
		m.cache.prefixFirstPtr == firstPtr &&
		m.cache.prefixSrcLen == len(src) &&
		m.cache.prefixFilter == filter &&
		m.cache.prefixSortCol == ts.SortCol &&
		m.cache.prefixSortDesc == ts.SortDesc {
		return m.cache.prefixes, m.cache.prefixIndex
	}

	cf := compileFilter(filter)
	out := make([]model.PrefixStat, 0, len(src))
	if cf.empty {
		out = append(out, src...)
	} else {
		for _, p := range src {
			if cf.matches(p.Pattern, p.TopPrefix, p.DominantType, p.ExampleKey) {
				out = append(out, p)
			}
		}
	}

	sortPrefixes(out, ts.SortCol, ts.SortDesc)
	idxMap := make(map[string]int, len(out))
	for i := range out {
		idxMap[out[i].Pattern] = i
	}

	if m.cache != nil {
		m.cache.prefixFirstPtr = firstPtr
		m.cache.prefixSrcLen = len(src)
		m.cache.prefixFilter = filter
		m.cache.prefixSortCol = ts.SortCol
		m.cache.prefixSortDesc = ts.SortDesc
		m.cache.prefixes = out
		m.cache.prefixIndex = idxMap
	}
	return out, idxMap
}

func (m Model) isHotKeysLFU() bool {
	return m.hotKeysRep != nil && strings.EqualFold(strings.TrimSpace(m.hotKeysRep.RankingMode), "lfu")
}

func compareHotKeys(a, b client.HotKeyEntry, sortCol int, isLFU bool) int {
	switch sortCol {
	case 0:
		return cmp.Compare(a.Key, b.Key)
	case 1:
		return cmp.Compare(a.Type, b.Type)
	case 2:
		if isLFU {
			return cmp.Compare(a.Freq, b.Freq)
		}
		return cmp.Compare(a.IdleSeconds, b.IdleSeconds)
	case 3:
		return cmp.Compare(a.MemoryBytes, b.MemoryBytes)
	case 4:
		return cmp.Compare(a.PTTLMs, b.PTTLMs)
	case 5:
		return cmp.Compare(a.Pattern, b.Pattern)
	default:
		if isLFU {
			return cmp.Compare(a.Freq, b.Freq)
		}
		return cmp.Compare(a.IdleSeconds, b.IdleSeconds)
	}
}

func (m Model) filteredHotKeys() []client.HotKeyEntry {
	if m.hotKeysRep == nil || len(m.hotKeysRep.Keys) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewPrefixes])
	out := make([]client.HotKeyEntry, 0, len(m.hotKeysRep.Keys))
	for _, k := range m.hotKeysRep.Keys {
		if cf.matches(k.Key, k.Pattern, k.Type, k.Node) {
			out = append(out, k)
		}
	}
	ts := m.tableStates[tableKeyHotKeys]
	isLFU := m.isHotKeysLFU()
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b client.HotKeyEntry) int {
			c := compareHotKeys(a, b, ts.SortCol, isLFU)
			if c == 0 {
				c = cmp.Compare(a.Key, b.Key)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func sortPrefixes(rows []model.PrefixStat, sortCol int, desc bool) {
	if len(rows) <= 1 || sortCol < 0 {
		return
	}
	slices.SortFunc(rows, func(a, b model.PrefixStat) int {
		var c int
		switch sortCol {
		case 0:
			c = cmp.Compare(a.Pattern, b.Pattern)
		case 1:
			c = cmp.Compare(a.DominantType, b.DominantType)
		case 2:
			c = cmp.Compare(a.EstBytes, b.EstBytes)
		case 3:
			c = cmp.Compare(a.MemorySharePct, b.MemorySharePct)
		case 4:
			c = cmp.Compare(a.EstKeys, b.EstKeys)
		case 5:
			c = cmp.Compare(a.NoTTLPct, b.NoTTLPct)
		case 6:
			c = cmp.Compare(a.IdleP50Seconds, b.IdleP50Seconds)
		default:
			c = cmp.Compare(a.EstBytes, b.EstBytes)
		}
		if c == 0 {
			c = cmp.Compare(a.Pattern, b.Pattern)
		}
		if desc {
			return -c
		}
		return c
	})
}

func findingSeverityRank(s doctor.Severity) int {
	switch s {
	case doctor.SeverityCritical:
		return 0
	case doctor.SeverityWarning:
		return 1
	default:
		return 2
	}
}

func (m Model) activeFindings() []doctor.Finding {
	if m.doctorRep == nil || len(m.doctorRep.Findings) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewTriage])
	out := make([]doctor.Finding, 0, len(m.doctorRep.Findings))
	for _, f := range m.doctorRep.Findings {
		target := formatFindingTarget(f)
		if cf.matches(string(f.Severity), f.Code, f.Title, f.Explanation, target) {
			out = append(out, f)
		}
	}
	ts := m.tableStates[ViewTriage]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b doctor.Finding) int {
			var c int
			switch ts.SortCol {
			case 0:
				c = cmp.Compare(findingSeverityRank(a.Severity), findingSeverityRank(b.Severity))
			case 1:
				c = cmp.Compare(a.Code, b.Code)
			case 2:
				c = cmp.Compare(a.Title, b.Title)
			default:
				c = cmp.Compare(findingSeverityRank(a.Severity), findingSeverityRank(b.Severity))
			}
			if c == 0 {
				c = cmp.Compare(a.Code, b.Code)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) filteredNodes() []client.NodeSnapshot {
	if m.topo == nil || len(m.topo.Nodes) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewNodes])
	out := make([]client.NodeSnapshot, 0, len(m.topo.Nodes))
	for _, n := range m.topo.Nodes {
		state := nodeStateLabel(n)
		if cf.matches(n.Role, n.Addr, fmt.Sprintf("shard%d", n.ShardIndex), fmt.Sprintf("s%d", n.ShardIndex), state, n.Info.Engine, n.Info.Version) {
			out = append(out, n)
		}
	}
	ts := m.tableStates[ViewNodes]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b client.NodeSnapshot) int {
			var c int
			switch ts.SortCol {
			case 0:
				c = cmp.Compare(a.Role, b.Role)
			case 1:
				c = cmp.Compare(a.ShardIndex, b.ShardIndex)
			case 2:
				c = cmp.Compare(a.Addr, b.Addr)
			case 3:
				c = cmp.Compare(a.SlotCount, b.SlotCount)
			case 4:
				c = cmp.Compare(a.TotalKeys, b.TotalKeys)
			case 5:
				c = cmp.Compare(a.Info.UsedMemory, b.Info.UsedMemory)
			case 7:
				c = cmp.Compare(a.Info.InstantaneousOpsPerSec, b.Info.InstantaneousOpsPerSec)
			case 9:
				c = cmp.Compare(a.PingRTTMillis, b.PingRTTMillis)
			default:
				c = cmp.Compare(a.ShardIndex, b.ShardIndex)
			}
			if c == 0 {
				c = cmp.Compare(a.Addr, b.Addr)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) filteredStreams() []client.StreamInfo {
	if len(m.streams) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewStreams])
	out := make([]client.StreamInfo, 0, len(m.streams))
	for _, s := range m.streams {
		if cf.matches(s.Key, s.Node, s.LastGeneratedID) {
			out = append(out, s)
		}
	}
	ts := m.tableStates[ViewStreams]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b client.StreamInfo) int {
			var c int
			switch ts.SortCol {
			case 0:
				c = cmp.Compare(a.Key, b.Key)
			case 2:
				c = cmp.Compare(a.Length, b.Length)
			case 3:
				c = cmp.Compare(a.GroupsCount, b.GroupsCount)
			case 4:
				c = cmp.Compare(a.TotalPending, b.TotalPending)
			case 5:
				c = cmp.Compare(a.MaxLag, b.MaxLag)
			default:
				c = cmp.Compare(a.TotalPending, b.TotalPending)
			}
			if c == 0 {
				c = cmp.Compare(a.Key, b.Key)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) filteredSlowlog() []client.SlowlogEntry {
	if len(m.slowlog) == 0 {
		return nil
	}
	cf := compileFilter(m.filters[ViewSlowlog])
	out := make([]client.SlowlogEntry, 0, len(m.slowlog))
	for _, e := range m.slowlog {
		cmdStr := render.FormatRedactedCommand(e.Args, 0)
		if cf.matches(strconv.FormatInt(e.ID, 10), e.Node, e.ClientAddr, e.ClientName, cmdStr) {
			out = append(out, e)
		}
	}
	ts := m.tableStates[ViewSlowlog]
	if ts.SortCol >= 0 {
		slices.SortFunc(out, func(a, b client.SlowlogEntry) int {
			var c int
			switch ts.SortCol {
			case 0:
				c = cmp.Compare(a.ID, b.ID)
			case 1:
				c = cmp.Compare(a.Timestamp.UnixNano(), b.Timestamp.UnixNano())
			case 2:
				c = cmp.Compare(a.DurationUs, b.DurationUs)
			case 3:
				c = cmp.Compare(a.Node, b.Node)
			case 5:
				c = cmp.Compare(render.FormatRedactedCommand(a.Args, 0), render.FormatRedactedCommand(b.Args, 0))
			default:
				c = cmp.Compare(a.Timestamp.UnixNano(), b.Timestamp.UnixNano())
			}
			if c == 0 {
				c = cmp.Compare(a.ID, b.ID)
			}
			if ts.SortDesc {
				return -c
			}
			return c
		})
	}
	return out
}

func (m Model) getFilteredClients() ([]client.ClientConn, map[string]int) {
	if len(m.clients) == 0 {
		return nil, nil
	}
	src := m.clients
	filter := m.filters[ViewClients]
	ts := m.tableStates[ViewClients]
	firstPtr := &src[0]

	if m.cache != nil &&
		m.cache.clientFirstPtr == firstPtr &&
		m.cache.clientSrcLen == len(src) &&
		m.cache.clientFilter == filter &&
		m.cache.clientSortCol == ts.SortCol &&
		m.cache.clientSortDesc == ts.SortDesc {
		return m.cache.clients, m.cache.clientIndex
	}

	cf := compileFilter(filter)
	out := make([]client.ClientConn, 0, len(src))
	if cf.empty {
		out = append(out, src...)
	} else {
		for _, c := range src {
			if cf.matches(c.ID, c.Addr, c.Name, c.User, c.Cmd, c.Flags, c.Node) {
				out = append(out, c)
			}
		}
	}
	sortClients(out, ts.SortCol, ts.SortDesc)
	idxMap := make(map[string]int, len(out))
	for i := range out {
		idxMap[clientEntityKey(out[i])] = i
	}

	if m.cache != nil {
		m.cache.clientFirstPtr = firstPtr
		m.cache.clientSrcLen = len(src)
		m.cache.clientFilter = filter
		m.cache.clientSortCol = ts.SortCol
		m.cache.clientSortDesc = ts.SortDesc
		m.cache.clients = out
		m.cache.clientIndex = idxMap
	}
	return out, idxMap
}

func (m Model) filteredClients() []client.ClientConn {
	rows, _ := m.getFilteredClients()
	return rows
}

func sortClients(rows []client.ClientConn, sortCol int, desc bool) {
	if len(rows) <= 1 || sortCol < 0 {
		return
	}
	slices.SortFunc(rows, func(a, b client.ClientConn) int {
		var c int
		switch sortCol {
		case 1:
			c = cmp.Compare(a.Addr, b.Addr)
		case 6:
			c = cmp.Compare(a.IdleSec, b.IdleSec)
		case 7:
			c = cmp.Compare(a.AgeSec, b.AgeSec)
		case 8:
			c = cmp.Compare(a.QBufBytes, b.QBufBytes)
		case 9:
			c = cmp.Compare(a.OMemBytes, b.OMemBytes)
		default:
			c = cmp.Compare(a.OMemBytes, b.OMemBytes)
		}
		if c == 0 {
			c = cmp.Compare(a.Addr, b.Addr)
		}
		if desc {
			return -c
		}
		return c
	})
}

func findingEntityKey(f doctor.Finding) string {
	return string(f.Severity) + ":" + f.Code + ":" + f.Title
}

func hotKeyEntityKey(k client.HotKeyEntry) string {
	return k.Node + ":" + k.Key
}

func nodeEntityKey(n client.NodeSnapshot) string {
	if n.ID != "" {
		return n.ID
	}
	return n.Addr
}

func streamEntityKey(s client.StreamInfo) string {
	return s.Node + ":" + s.Key
}

func slowlogEntityKey(e client.SlowlogEntry) string {
	return fmt.Sprintf("%s#%d", e.Node, e.ID)
}

func clientEntityKey(c client.ClientConn) string {
	return c.Node + "#" + c.ID + "@" + c.Addr
}

func findingSeverityCell(sev doctor.Severity) (string, CellTone) {
	switch sev {
	case doctor.SeverityCritical:
		return "CRIT", ToneFail
	case doctor.SeverityWarning:
		return "WARN", ToneWarn
	default:
		return "INFO", ToneDim
	}
}

func formatFindingTarget(f doctor.Finding) string {
	s := redact.SanitizeInline
	if len(f.Nodes) > 0 {
		if len(f.Nodes) == 1 {
			return s(f.Nodes[0])
		}
		return fmt.Sprintf("%s (+%d)", s(f.Nodes[0]), len(f.Nodes)-1)
	}
	if len(f.Prefixes) > 0 {
		if len(f.Prefixes) == 1 {
			return s(f.Prefixes[0])
		}
		return fmt.Sprintf("%s (+%d)", s(f.Prefixes[0]), len(f.Prefixes)-1)
	}
	return "cluster"
}

func nodeStateLabel(n client.NodeSnapshot) string {
	if n.Err != "" {
		return "error"
	}
	if strings.TrimSpace(n.LinkState) != "" {
		return redact.SanitizeInline(n.LinkState)
	}
	return "ok"
}
