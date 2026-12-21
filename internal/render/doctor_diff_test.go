package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/GBerghoff/keystat/internal/diff"
	"github.com/GBerghoff/keystat/internal/doctor"
)

func assertNoDashes(t *testing.T, rendered string) {
	t.Helper()
	stripped := ansi.Strip(rendered)
	for _, bad := range []string{"\u2014", "\u2013"} {
		if strings.Contains(stripped, bad) {
			t.Fatalf("rendered output contains typographic dash %q in:\n%s", bad, stripped)
		}
	}
}

func TestDoctorTextAndShortNilAndHealthy(t *testing.T) {
	for _, tc := range allStyles() {
		t.Run(tc.name, func(t *testing.T) {
			if got := ansi.Strip(DoctorText(nil, tc.st)); !strings.Contains(got, "No doctor report data.") {
				t.Fatalf("DoctorText(nil) = %q", got)
			}
			if got := ansi.Strip(DoctorShort(nil, tc.st)); !strings.Contains(got, "No doctor report data.") {
				t.Fatalf("DoctorShort(nil) = %q", got)
			}

			healthy := &doctor.Report{
				Target: "rediss://prod.cache:6379",
				Summary: doctor.Summary{
					Engine:              "valkey",
					Version:             "8.0.2",
					Mode:                "standalone",
					Status:              "ok",
					Nodes:               2,
					Primaries:           1,
					Replicas:            1,
					TotalKeys:           48200,
					UsedMemory:          10 << 20,
					MaxMemory:           0,
					MaxFragRatio:        1.12,
					OpsPerSec:           3400,
					HitRatePct:          98.5,
					EvictedKeys:         0,
					ConnectedClients:    42,
					BlockedClients:      0,
					RejectedConnections: 0,
				},
			}

			txt := DoctorText(healthy, tc.st)
			assertNoUnsafeTerminalSequences(t, txt)
			assertNoDashes(t, txt)
			strippedTxt := ansi.Strip(txt)
			for _, want := range []string{
				"DOCTOR",
				"rediss://prod.cache:6379",
				"OK",
				"valkey 8.0.2 (standalone)",
				"1 primaries / 1 replicas (2 nodes)",
				"48.2K",
				"10.0 MB (unbounded)",
				"1.12x",
				"3.4K/s",
				"98.5%",
				"42 connected, 0 blocked, 0 rejected",
				"No issues detected.",
			} {
				if !strings.Contains(strippedTxt, want) {
					t.Fatalf("DoctorText missing %q in:\n%s", want, strippedTxt)
				}
			}

			short := DoctorShort(healthy, tc.st)
			assertNoUnsafeTerminalSequences(t, short)
			assertNoDashes(t, short)
			strippedShort := ansi.Strip(short)
			for _, want := range []string{
				"OK",
				"rediss://prod.cache:6379",
				"valkey 8.0.2",
				"mem=10.0 MB",
				"ops=3.4K/s",
				"hit=98.5%",
				"findings=0",
				"No issues detected.",
			} {
				if !strings.Contains(strippedShort, want) {
					t.Fatalf("DoctorShort missing %q in:\n%s", want, strippedShort)
				}
			}
		})
	}
}

func TestDoctorTextAndShortFindingsSanitizationAndEdgeCases(t *testing.T) {
	rep := &doctor.Report{
		Target: "redis://10.0.0.1:6379\x1b[31m\u202e",
		Summary: doctor.Summary{
			Engine:              "redis",
			Version:             "7.2.4",
			Mode:                "cluster",
			Status:              "fail",
			Nodes:               6,
			Primaries:           3,
			Replicas:            3,
			TotalKeys:           1_400_000,
			UsedMemory:          950 << 20,
			MaxMemory:           1000 << 20,
			MaxMemPct:           95.0,
			MaxFragRatio:        1.85,
			OpsPerSec:           25000,
			HitRatePct:          72.3,
			EvictedKeys:         1200,
			ConnectedClients:    500,
			BlockedClients:      12,
			RejectedConnections: 7,
		},
		Findings: []doctor.Finding{
			{
				Code:        "OOM_RISK",
				Severity:    doctor.SeverityCritical,
				Title:       "Memory near maxmemory\x1b]0;pwn\x07",
				Explanation: "Primary nodes are above 90% memory ceiling\u2066.",
				Fix:         "Increase maxmemory or enable volatile-lru eviction.",
				Nodes:       []string{"10.0.0.1:6379", "10.0.0.2:6379\x1b[31m", "   "},
				Prefixes:    []string{"sess:<uuid>", "cache:<int>"},
			},
			{
				Code:        "HIGH_FRAG",
				Severity:    doctor.SeverityWarning,
				Title:       "Elevated memory fragmentation",
				Explanation: "Allocator RSS exceeds used memory by 1.85x.",
				Fix:         "Enable activedefrag yes.",
			},
			{
				Code:        "IDLE_KEYS",
				Severity:    doctor.SeverityInfo,
				Title:       "Cold key prefixes observed",
				Explanation: "Some prefixes have high p50 idle time.",
			},
			{
				Severity: doctor.Severity("custom"),
				Title:    "Custom severity without code",
			},
			{
				Severity: "",
				Title:    "Empty severity fallback",
			},
		},
		Warnings: []string{
			"ACL LIST unavailable: NOPERM\x1b[31m",
			"   ",
		},
	}

	for _, tc := range allStyles() {
		t.Run(tc.name, func(t *testing.T) {
			txt := DoctorText(rep, tc.st)
			assertNoUnsafeTerminalSequences(t, txt)
			assertNoDashes(t, txt)
			stripped := ansi.Strip(txt)
			for _, want := range []string{
				"FAIL",
				"redis://10.0.0.1:6379",
				"950.0 MB / 1000.0 MB (95.0%)",
				"1.85x",
				"1.2K",
				"7 rejected",
				"Findings (5)",
				"[CRITICAL] OOM_RISK: Memory near maxmemory",
				"Nodes: 10.0.0.1:6379, 10.0.0.2:6379",
				"Prefixes: sess:<uuid>, cache:<int>",
				"Fix: Increase maxmemory or enable volatile-lru eviction.",
				"[WARNING] HIGH_FRAG: Elevated memory fragmentation",
				"[INFO] IDLE_KEYS: Cold key prefixes observed",
				"[CUSTOM] Custom severity without code",
				"[INFO] Empty severity fallback",
				"Warnings",
				"ACL LIST unavailable: NOPERM",
			} {
				if !strings.Contains(stripped, want) {
					t.Fatalf("DoctorText missing %q in:\n%s", want, stripped)
				}
			}

			short := DoctorShort(rep, tc.st)
			assertNoUnsafeTerminalSequences(t, short)
			assertNoDashes(t, short)
			strippedShort := ansi.Strip(short)
			for _, want := range []string{
				"FAIL",
				"mem=950.0 MB/1000.0 MB (95%)",
				"findings=5",
				"[CRITICAL] OOM_RISK: Memory near maxmemory -> Increase maxmemory or enable volatile-lru eviction.",
				"[WARNING] HIGH_FRAG: Elevated memory fragmentation -> Enable activedefrag yes.",
				"[INFO] IDLE_KEYS: Cold key prefixes observed",
				"[CUSTOM] Custom severity without code",
			} {
				if !strings.Contains(strippedShort, want) {
					t.Fatalf("DoctorShort missing %q in:\n%s", want, strippedShort)
				}
			}
		})
	}

	// Cover warn-threshold memory (80-89%), low frag (< 1.0 and 0), and partial engine/version/mode combos.
	warnRep := &doctor.Report{
		Summary: doctor.Summary{
			Engine:       "valkey",
			Status:       "warn",
			UsedMemory:   85 << 20,
			MaxMemory:    100 << 20,
			MaxMemPct:    85.0,
			MaxFragRatio: 0.85,
		},
		Findings: []doctor.Finding{{Code: "MEM_WARN", Severity: doctor.SeverityWarning, Title: "High memory"}},
	}
	for _, tc := range allStyles() {
		got := ansi.Strip(DoctorText(warnRep, tc.st))
		if !strings.Contains(got, "85.0%") || !strings.Contains(got, "0.85x") {
			t.Fatalf("unexpected warn DoctorText:\n%s", got)
		}
		gotShort := ansi.Strip(DoctorShort(warnRep, tc.st))
		if !strings.Contains(gotShort, "85%") || !strings.Contains(gotShort, "findings=1") {
			t.Fatalf("unexpected warn DoctorShort:\n%s", gotShort)
		}
	}

	// Cover version-only, mode-only, 0 frag, and neutral finding count status.
	minRep := &doctor.Report{
		Summary: doctor.Summary{
			Version: "8.0.0",
			Status:  "info",
		},
		Findings: []doctor.Finding{{Code: "NOTE", Severity: doctor.SeverityInfo, Title: "Note"}},
	}
	gotMin := ansi.Strip(DoctorText(minRep, allStyles()[1].st))
	if !strings.Contains(gotMin, "8.0.0") || !strings.Contains(gotMin, "frag: -") {
		t.Fatalf("unexpected minimal DoctorText:\n%s", gotMin)
	}
	gotMinShort := ansi.Strip(DoctorShort(minRep, allStyles()[1].st))
	if !strings.Contains(gotMinShort, "findings=1") {
		t.Fatalf("unexpected minimal DoctorShort:\n%s", gotMinShort)
	}

	modeOnly := &doctor.Report{
		Summary: doctor.Summary{
			Mode:   "sentinel",
			Status: "ok",
		},
	}
	if got := ansi.Strip(DoctorText(modeOnly, allStyles()[0].st)); !strings.Contains(got, "sentinel") {
		t.Fatalf("expected mode-only header in:\n%s", got)
	}

	// Small DB (<64 MiB) with high frag ratio must NOT be styled as warning.
	smallFragRep := &doctor.Report{
		Summary: doctor.Summary{
			Status:       "ok",
			UsedMemory:   2 << 20,
			MaxFragRatio: 4.39,
		},
	}
	dark := allStyles()[1].st
	smallOut := DoctorText(smallFragRep, dark)
	if strings.Contains(smallOut, dark.Warn.Render("4.39x")) {
		t.Fatalf("DoctorText should not paint frag yellow when UsedMemory < 64 MiB")
	}
}

func TestDiffTextAndShortNilAndIdentical(t *testing.T) {
	for _, tc := range allStyles() {
		t.Run(tc.name, func(t *testing.T) {
			if got := ansi.Strip(DiffText(nil, tc.st)); !strings.Contains(got, "No diff report data.") {
				t.Fatalf("DiffText(nil) = %q", got)
			}
			if got := ansi.Strip(DiffShort(nil, tc.st)); !strings.Contains(got, "No diff report data.") {
				t.Fatalf("DiffShort(nil) = %q", got)
			}

			identical := &diff.Report{
				Left: diff.EndpointSummary{
					Label:     "staging",
					Engine:    "valkey",
					Version:   "8.0.2",
					Mode:      "cluster",
					Primaries: 3,
					Replicas:  3,
					TotalKeys: 12500,
				},
				Right: diff.EndpointSummary{
					Label:     "prod",
					Engine:    "valkey",
					Version:   "8.0.2",
					Mode:      "cluster",
					Primaries: 3,
					Replicas:  3,
					TotalKeys: 12500,
				},
				Identical:        true,
				UnchangedConfigs: 64,
			}

			txt := DiffText(identical, tc.st)
			assertNoUnsafeTerminalSequences(t, txt)
			assertNoDashes(t, txt)
			strippedTxt := ansi.Strip(txt)
			for _, want := range []string{
				"DIFF",
				"staging vs prod",
				"valkey 8.0.2",
				"mode=cluster",
				"nodes=3p/3r",
				"keys=12.5K",
				"IDENTICAL",
				"(unchanged_configs: 64)",
			} {
				if !strings.Contains(strippedTxt, want) {
					t.Fatalf("DiffText missing %q in:\n%s", want, strippedTxt)
				}
			}

			short := DiffShort(identical, tc.st)
			assertNoUnsafeTerminalSequences(t, short)
			assertNoDashes(t, short)
			strippedShort := ansi.Strip(short)
			for _, want := range []string{
				"staging vs prod",
				"identical=true",
				"breaking=0 warning=0 info=0",
			} {
				if !strings.Contains(strippedShort, want) {
					t.Fatalf("DiffShort missing %q in:\n%s", want, strippedShort)
				}
			}
		})
	}
}

func TestDiffTextAndShortDriftTruncationAndSanitization(t *testing.T) {
	diffs := make([]diff.ItemDiff, 0, 13)
	diffs = append(diffs,
		diff.ItemDiff{
			Category: "config",
			Key:      "maxmemory-policy",
			Left:     "allkeys-lru",
			Right:    "noeviction\x1b[31m",
			Severity: diff.SeverityBreaking,
			Note:     "one side uses noeviction\u202e",
		},
		diff.ItemDiff{
			Category: "topology",
			Key:      "replicas",
			Left:     "1",
			Right:    "0",
			Severity: diff.SeverityWarning,
			Note:     "replica count differs",
		},
		diff.ItemDiff{
			Category: "config",
			Key:      "hz",
			Left:     "10",
			Right:    "20",
			Severity: diff.SeverityInfo,
		},
		diff.ItemDiff{
			Category: "custom",
			Key:      "",
			Left:     "",
			Right:    "enabled",
			Severity: diff.Severity("other"),
		},
		diff.ItemDiff{
			Category: "",
			Key:      "bare-key",
			Left:     "a",
			Right:    "b",
			Severity: "",
		},
	)
	// Add extra diffs to trigger >10 truncation in DiffShort.
	for i := range 8 {
		diffs = append(diffs, diff.ItemDiff{
			Category: "config",
			Key:      fmt.Sprintf("extra-param-%d", i),
			Left:     "1",
			Right:    "2",
			Severity: diff.SeverityInfo,
		})
	}

	rep := &diff.Report{
		Left: diff.EndpointSummary{
			Label:     "left\x1b]0;title\x07",
			Engine:    "valkey",
			Primaries: 1,
		},
		Right: diff.EndpointSummary{
			Label:     "",
			Version:   "7.2.0",
			Primaries: 1,
		},
		Identical: false,
		Summary: diff.Summary{
			Breaking: 1,
			Warning:  1,
			Info:     11,
		},
		Diffs:            diffs,
		UnchangedConfigs: 30,
		Warnings:         []string{"right: ACL LIST unavailable\x1b[31m", "  "},
	}

	for _, tc := range allStyles() {
		t.Run(tc.name, func(t *testing.T) {
			txt := DiffText(rep, tc.st)
			assertNoUnsafeTerminalSequences(t, txt)
			assertNoDashes(t, txt)
			stripped := ansi.Strip(txt)
			for _, want := range []string{
				"left vs right",
				"breaking: 1",
				"warning: 1",
				"info: 11",
				"unchanged_configs: 30",
				"SEVERITY",
				"CATEGORY",
				"KEY",
				"LEFT",
				"RIGHT",
				"NOTE",
				"BREAKING",
				"maxmemory-policy",
				"allkeys-lru",
				"noeviction",
				"WARNING",
				"replicas",
				"INFO",
				"OTHER",
				"Warnings",
				"right: ACL LIST unavailable",
			} {
				if !strings.Contains(stripped, want) {
					t.Fatalf("DiffText missing %q in:\n%s", want, stripped)
				}
			}

			short := DiffShort(rep, tc.st)
			assertNoUnsafeTerminalSequences(t, short)
			assertNoDashes(t, short)
			strippedShort := ansi.Strip(short)
			for _, want := range []string{
				"left vs right",
				"identical=false",
				"breaking=1 warning=1 info=11",
				"[BREAKING] config/maxmemory-policy: allkeys-lru -> noeviction (one side uses noeviction)",
				"[WARNING] topology/replicas: 1 -> 0 (replica count differs)",
				"[INFO] config/hz: 10 -> 20",
				"[OTHER] custom: - -> enabled",
				"[INFO] bare-key: a -> b",
				"+3 more",
			} {
				if !strings.Contains(strippedShort, want) {
					t.Fatalf("DiffShort missing %q in:\n%s", want, strippedShort)
				}
			}
		})
	}

	// Cover non-identical report with zero breaking diffs (warning-only).
	warnOnly := &diff.Report{
		Left:      diff.EndpointSummary{Label: "a"},
		Right:     diff.EndpointSummary{Label: "b"},
		Identical: false,
		Summary:   diff.Summary{Warning: 1},
		Diffs: []diff.ItemDiff{
			{Category: "config", Key: "save", Left: "", Right: "900 1", Severity: diff.SeverityWarning},
		},
	}
	gotWarn := ansi.Strip(DiffShort(warnOnly, allStyles()[1].st))
	if !strings.Contains(gotWarn, "identical=false") || !strings.Contains(gotWarn, "breaking=0 warning=1 info=0") {
		t.Fatalf("unexpected warn-only DiffShort:\n%s", gotWarn)
	}
}

func TestDoctorShortWarningsAndConciseLines(t *testing.T) {
	rep := &doctor.Report{
		Target: "valkey://restricted:6379",
		Summary: doctor.Summary{
			Status: "warn",
			Engine: "valkey",
		},
		Findings: []doctor.Finding{
			{
				Code:     "CLIENT_OUTPUT_BUFFER_HOG",
				Severity: doctor.SeverityWarning,
				Title:    "One or more connected clients hold excessive output buffer memory",
				Fix:      "Inspect CLIENT LIST output and tune client-output-buffer-limit for pubsub and replica connections.",
			},
		},
		Warnings: []string{
			"CONFIG GET unavailable: NOPERM this user has no permissions to run 'config|get'",
			"ACL LIST unavailable: NOPERM this user has no permissions to run 'acl|list'",
			"SLOWLOG unavailable: NOPERM",
		},
	}

	for _, tc := range allStyles() {
		short := DoctorShort(rep, tc.st)
		assertNoUnsafeTerminalSequences(t, short)
		assertNoDashes(t, short)
		stripped := ansi.Strip(short)
		for _, want := range []string{
			"warnings=3",
			"  ! CONFIG GET unavailable: NOPERM",
			"  ! ACL LIST unavailable: NOPERM",
			"+1 more",
			"    fix: ",
		} {
			if !strings.Contains(stripped, want) {
				t.Fatalf("%s DoctorShort missing %q in:\n%s", tc.name, want, stripped)
			}
		}
		for _, line := range strings.Split(strings.TrimRight(stripped, "\n"), "\n") {
			if strings.HasPrefix(line, "  [") || strings.HasPrefix(line, "    fix:") {
				if len([]rune(line)) > 110 {
					t.Errorf("%s DoctorShort finding line exceeds 110 chars (%d): %q", tc.name, len([]rune(line)), line)
				}
			}
		}
	}

	// Zero findings + warnings still renders warnings.
	zeroFindingsWarn := &doctor.Report{
		Target:   "valkey://restricted:6379",
		Summary:  doctor.Summary{Status: "ok"},
		Warnings: []string{"INFO unavailable: NOPERM"},
	}
	gotZero := ansi.Strip(DoctorShort(zeroFindingsWarn, allStyles()[0].st))
	if !strings.Contains(gotZero, "warnings=1") || !strings.Contains(gotZero, "  ! INFO unavailable: NOPERM") {
		t.Fatalf("DoctorShort with 0 findings must still show warnings:\n%s", gotZero)
	}
}

func TestDiffTextEmptyQuotesAndSharedLongPrefixMiddleTruncate(t *testing.T) {
	rep := &diff.Report{
		Left:  diff.EndpointSummary{Label: "left"},
		Right: diff.EndpointSummary{Label: "right"},
		Summary: diff.Summary{
			Warning: 2,
		},
		Diffs: []diff.ItemDiff{
			{
				Category: "config",
				Key:      "save",
				Left:     "<absent>",
				Right:    "",
				Severity: diff.SeverityWarning,
			},
			{
				Category: "config",
				Key:      "client-output-buffer-limit",
				Left:     "normal 0 0 0 slave 268435456 67108864 60 pubsub 33554432 8388608 60",
				Right:    "normal 0 0 0 slave 268435456 67108864 60 pubsub 67108864 16777216 60",
				Severity: diff.SeverityWarning,
			},
		},
	}

	out := ansi.Strip(DiffText(rep, allStyles()[0].st))
	if !strings.Contains(out, "<absent>") || !strings.Contains(out, `""`) {
		t.Fatalf("DiffText should render empty string as \"\" when compared to <absent>:\n%s", out)
	}
	if !strings.Contains(out, "8388608 60") || !strings.Contains(out, "16777216 60") {
		t.Fatalf("DiffText should middle-truncate long shared-prefix values so differing tails stay visible:\n%s", out)
	}
}

func TestDiffTextAndShortPartialComparison(t *testing.T) {
	for _, ident := range []bool{true, false} {
		rep := &diff.Report{
			Left:             diff.EndpointSummary{Label: "staging", Primaries: 1},
			Right:            diff.EndpointSummary{Label: "prod", Primaries: 1},
			Identical:        ident,
			Partial:          true,
			UnchangedConfigs: 4,
			Warnings:         []string{"right: CONFIG GET unavailable: NOPERM"},
		}
		for _, tc := range allStyles() {
			txt := ansi.Strip(DiffText(rep, tc.st))
			if !strings.Contains(txt, "IDENTICAL (PARTIAL)") {
				t.Fatalf("%s (identical=%v): expected IDENTICAL (PARTIAL) in DiffText:\n%s", tc.name, ident, txt)
			}
			if strings.Contains(txt, "IDENTICAL  ") {
				t.Fatalf("%s (identical=%v): must not render unqualified IDENTICAL when Partial is true:\n%s", tc.name, ident, txt)
			}

			short := ansi.Strip(DiffShort(rep, tc.st))
			if !strings.Contains(short, "identical=partial") || !strings.Contains(short, "[PARTIAL]") {
				t.Fatalf("%s (identical=%v): expected identical=partial and [PARTIAL] in DiffShort:\n%s", tc.name, ident, short)
			}
		}
	}

	partialWithDiff := &diff.Report{
		Left:      diff.EndpointSummary{Label: "staging"},
		Right:     diff.EndpointSummary{Label: "prod"},
		Identical: false,
		Partial:   true,
		Summary:   diff.Summary{Warning: 1},
		Diffs: []diff.ItemDiff{
			{Category: "config", Key: "maxmemory", Left: "100", Right: "200", Severity: diff.SeverityWarning},
		},
	}
	if got := ansi.Strip(DiffText(partialWithDiff, allStyles()[0].st)); !strings.Contains(got, "[PARTIAL]") {
		t.Fatalf("expected [PARTIAL] marker on DiffText with diffs:\n%s", got)
	}
	if got := ansi.Strip(DiffShort(partialWithDiff, allStyles()[0].st)); !strings.Contains(got, "[PARTIAL]") {
		t.Fatalf("expected [PARTIAL] marker on DiffShort with diffs:\n%s", got)
	}
}
