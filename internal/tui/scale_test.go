package tui

import (
	"fmt"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/ui"
)

func build50kPrefixes() []model.PrefixStat {
	const n = 50_000
	rows := make([]model.PrefixStat, n)
	for i := range n {
		rows[i] = model.PrefixStat{
			Pattern:        fmt.Sprintf("svc%02d:tenant%03d:entity:%05d:<uuid>", i%25, i%200, i),
			TopPrefix:      fmt.Sprintf("svc%02d:tenant%03d:*", i%25, i%200),
			DominantType:   "string",
			SampledKeys:    10,
			EstKeys:        int64(1000 + i),
			SampledBytes:   10240,
			EstBytes:       int64((n - i) * 1024),
			MemorySharePct: 0.002,
			NoTTLPct:       50.0,
			IdleP50Seconds: 120,
		}
	}
	return rows
}

func TestScale50kPrefixesCursorLockAndRenderLatency(t *testing.T) {
	rows := build50kPrefixes()
	m := NewModel(nil, ui.NewStyles(true), Options{DisableOSClipboard: true})
	m.width = 132
	m.height = 38
	m.activeView = ViewPrefixes
	m.prefixRep = &model.PrefixReport{
		Source:        "live",
		UsedReplica:   true,
		TotalDBKeys:   5_000_000,
		SampledKeys:   50_000,
		EstTotalBytes: 64 << 30,
		Prefixes:      rows,
	}
	m.syncTableSelection(ViewPrefixes)

	// Warm initial cache once (representing initial load).
	_ = m.View()

	// Move down 5 rows, then verify entity-key cursor locking across a re-ordered refresh.
	for range 5 {
		m, _ = sendKey(m, keyRune('j'))
	}
	lockedKey := m.tableStates[ViewPrefixes].SelectedKey
	if lockedKey == "" {
		t.Fatal("expected non-empty SelectedKey after navigation")
	}

	// Simulate a background refresh where the locked entity shifts to index 1200 via higher memory.
	reordered := make([]model.PrefixStat, len(rows))
	copy(reordered, rows)
	reordered[5], reordered[1200] = reordered[1200], reordered[5]
	// Keep EstBytes strictly matching the new order so default memory-desc sort places lockedKey at 1200.
	reordered[5].EstBytes, reordered[1200].EstBytes = reordered[1200].EstBytes, reordered[5].EstBytes
	m.prefixRep = &model.PrefixReport{
		Source:        "live",
		UsedReplica:   true,
		TotalDBKeys:   5_000_000,
		SampledKeys:   50_000,
		EstTotalBytes: 64 << 30,
		Prefixes:      reordered,
	}
	m.syncTableSelection(ViewPrefixes)
	if m.tableStates[ViewPrefixes].SelectedKey != lockedKey {
		t.Fatalf("cursor lock lost: got key %q, want %q", m.tableStates[ViewPrefixes].SelectedKey, lockedKey)
	}
	if m.tableStates[ViewPrefixes].Selected != 1200 {
		t.Fatalf("expected cursor to track moved entity to row 1200, got %d", m.tableStates[ViewPrefixes].Selected)
	}

	// Warm cache for the updated slice, then benchmark 60 navigation keypress + View() cycles.
	_ = m.View()
	const iters = 60
	keys := []tea.KeyPressMsg{
		keyRune('j'),
		keyRune('j'),
		keyRune('k'),
		keyCode(tea.KeyPgDown),
		keyCode(tea.KeyPgUp),
		keyRune('j'),
	}

	start := time.Now()
	for i := range iters {
		m, _ = sendKey(m, keys[i%len(keys)])
		v := m.View()
		if len(v.Content) == 0 {
			t.Fatal("empty View() output")
		}
	}
	elapsed := time.Since(start)
	avg := elapsed / iters
	t.Logf("50k prefixes: %d keypress+View() iterations took %v (avg %v/op)", iters, elapsed, avg)
	if avg > 15*time.Millisecond {
		t.Fatalf("average keypress+View() on 50k rows took %v, exceeds 15ms budget", avg)
	}
}
