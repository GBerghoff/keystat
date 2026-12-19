package ui

import (
	"image/color"
	"math"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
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

func linearizeChannel(c uint32) float64 {
	s := float64(c>>8) / 255.0
	if s <= 0.04045 {
		return s / 12.92
	}
	return math.Pow((s+0.055)/1.055, 2.4)
}

func relativeLuminance(c color.Color) float64 {
	r, g, b, _ := c.RGBA()
	return 0.2126*linearizeChannel(r) +
		0.7152*linearizeChannel(g) +
		0.0722*linearizeChannel(b)
}

func wcagContrastRatio(a, b color.Color) float64 {
	l1 := relativeLuminance(a)
	l2 := relativeLuminance(b)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func TestWCAGAAContrastDarkAndLight(t *testing.T) {
	const minAA = 4.5

	type namedColor struct {
		name string
		col  color.Color
	}
	type namedStyle struct {
		name string
		st   lipgloss.Style
	}

	darkSurfaces := []namedColor{
		{"#1b1e1f", color.RGBA{R: 0x1b, G: 0x1e, B: 0x1f, A: 0xff}},
		{"#002b36", color.RGBA{R: 0x00, G: 0x2b, B: 0x36, A: 0xff}},
		{"bg234", lipgloss.Color("234")},
		{"bg235", lipgloss.Color("235")},
		{"bg236", lipgloss.Color("236")},
	}
	lightSurfaces := []namedColor{
		{"#ffffff", color.RGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}},
		{"#fdf6e3", color.RGBA{R: 0xfd, G: 0xf6, B: 0xe3, A: 0xff}},
		{"bg253", lipgloss.Color("253")},
		{"bg254", lipgloss.Color("254")},
		{"bg255", lipgloss.Color("255")},
		{"bg224", lipgloss.Color("224")},
	}

	checkTheme := func(themeName string, s Styles, surfaces []namedColor) {
		t.Helper()
		fgOnly := []namedStyle{
			{"Title", s.Title},
			{"Section", s.Section},
			{"Key", s.Key},
			{"Value", s.Value},
			{"Dim", s.Dim},
			{"Pass", s.Pass},
			{"Warn", s.Warn},
			{"Fail", s.Fail},
			{"Accent", s.Accent},
			{"Bool", s.Bool},
			{"BadgeGreen", s.BadgeGreen},
			{"TabInactive", s.TabInactive},
		}
		for _, item := range fgOnly {
			fg := item.st.GetForeground()
			if fg == nil {
				t.Fatalf("%s/%s has nil foreground", themeName, item.name)
			}
			for _, surf := range surfaces {
				ratio := wcagContrastRatio(fg, surf.col)
				if ratio < minAA {
					t.Errorf("%s/%s on %s: contrast %.2f:1 < %.1f:1", themeName, item.name, surf.name, ratio, minAA)
				}
			}
		}

		paired := []namedStyle{
			{"BadgeYellow", s.BadgeYellow},
			{"BadgeRed", s.BadgeRed},
			{"BadgeRO", s.BadgeRO},
			{"BadgeRW", s.BadgeRW},
			{"SelectedRow", s.SelectedRow},
			{"TabActive", s.TabActive},
			{"Masthead1", s.Masthead1},
			{"Masthead1RW", s.Masthead1RW},
			{"Masthead2", s.Masthead2},
			{"BandHeader", s.BandHeader},
			{"FooterBar", s.FooterBar},
		}
		for _, item := range paired {
			fg := item.st.GetForeground()
			bg := item.st.GetBackground()
			if fg == nil || bg == nil {
				t.Fatalf("%s/%s must set both foreground and background", themeName, item.name)
			}
			ratio := wcagContrastRatio(fg, bg)
			if ratio < minAA {
				t.Errorf("%s/%s fg/bg contrast %.2f:1 < %.1f:1", themeName, item.name, ratio, minAA)
			}
		}
	}

	checkTheme("dark", NewStylesWithBg(true, true), darkSurfaces)
	checkTheme("light", NewStylesWithBg(true, false), lightSurfaces)
}
