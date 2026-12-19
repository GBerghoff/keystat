package ui

import (
	"strings"
	"testing"
)

func TestNewStylesModes(t *testing.T) {
	plain := NewStyles(false)
	if plain.Color {
		t.Fatal("expected plain.Color = false")
	}
	if got := plain.HealthBadge("ok"); got != "OK" {
		t.Fatalf("plain HealthBadge(ok) = %q, want OK", got)
	}
	if got := plain.HealthBadge("warn"); got != "WARN" {
		t.Fatalf("plain HealthBadge(warn) = %q, want WARN", got)
	}
	if got := plain.HealthBadge("fail"); got != "FAIL" {
		t.Fatalf("plain HealthBadge(fail) = %q, want FAIL", got)
	}

	dark := NewStylesWithBg(true, true)
	if !dark.Color || !dark.DarkBg {
		t.Fatal("expected dark styles flags")
	}
	if !strings.Contains(dark.HealthBadge("ok"), "OK") {
		t.Fatal("expected dark OK badge")
	}

	light := NewStylesWithBg(true, false)
	if !light.Color || light.DarkBg {
		t.Fatal("expected light styles flags")
	}
	if !strings.Contains(light.HealthBadge("crit"), "FAIL") {
		t.Fatal("expected light FAIL badge")
	}
	if !strings.Contains(light.HealthBadge(""), "UNKNOWN") {
		t.Fatal("expected UNKNOWN fallback badge")
	}
}
