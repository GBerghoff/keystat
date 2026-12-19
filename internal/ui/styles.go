// Package ui defines Lipgloss v2 terminal palettes for dark, light, and plain-ASCII modes.
package ui

import (
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/keystat/internal/redact"
)

// ANSI 256 color tokens tuned for dark slate chrome and WCAG AA contrast.
const (
	ColorSecondary = "246"
	ColorPass      = "42"
	ColorFail      = "203"
	ColorWarn      = "214"
	ColorValue     = "252"
	ColorDivider   = "237"
	ColorAccent    = "117"
	ColorBool      = "173"

	ColorBgMast1   = "235"
	ColorBgMast1RW = "52"
	ColorBgMast2   = "234"
	ColorBgBand    = "236"
	ColorBgSelect  = "237"
)

// Styles holds themed Lipgloss v2 styles for CLI and TUI rendering.
type Styles struct {
	Color       bool
	DarkBg      bool
	Title       lipgloss.Style
	Section     lipgloss.Style
	Key         lipgloss.Style
	Value       lipgloss.Style
	Dim         lipgloss.Style
	Divider     lipgloss.Style
	Pass        lipgloss.Style
	Warn        lipgloss.Style
	Fail        lipgloss.Style
	Accent      lipgloss.Style
	Bool        lipgloss.Style
	BadgeGreen  lipgloss.Style
	BadgeYellow lipgloss.Style
	BadgeRed    lipgloss.Style
	BadgeRO     lipgloss.Style
	BadgeRW     lipgloss.Style
	SelectedRow lipgloss.Style
	TabActive   lipgloss.Style
	TabInactive lipgloss.Style

	Masthead1   lipgloss.Style
	Masthead1RW lipgloss.Style
	Masthead2   lipgloss.Style
	BandHeader  lipgloss.Style
	FooterBar   lipgloss.Style
}

// NewStyles constructs a dark-background Styles palette.
func NewStyles(color bool) Styles {
	return NewStylesWithBg(color, true)
}

// NewStylesWithBg constructs a dark or light Styles palette, or plain styles when color is false.
func NewStylesWithBg(color, darkBg bool) Styles {
	if !color {
		plain := lipgloss.NewStyle()
		return Styles{
			Color:       false,
			DarkBg:      darkBg,
			Title:       plain,
			Section:     plain,
			Key:         plain,
			Value:       plain,
			Dim:         plain,
			Divider:     plain,
			Pass:        plain,
			Warn:        plain,
			Fail:        plain,
			Accent:      plain,
			Bool:        plain,
			BadgeGreen:  plain,
			BadgeYellow: plain,
			BadgeRed:    plain,
			BadgeRO:     plain,
			BadgeRW:     plain,
			SelectedRow: plain,
			TabActive:   plain,
			TabInactive: plain,
			Masthead1:   plain,
			Masthead1RW: plain,
			Masthead2:   plain,
			BandHeader:  plain,
			FooterBar:   plain,
		}
	}

	if !darkBg {
		return Styles{
			Color:   true,
			DarkBg:  false,
			Title:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("233")),
			Section: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("240")),
			Key:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("25")),
			Value:   lipgloss.NewStyle().Foreground(lipgloss.Color("235")),
			Dim:     lipgloss.NewStyle().Foreground(lipgloss.Color("240")),
			Divider: lipgloss.NewStyle().Foreground(lipgloss.Color("251")),
			Pass:    lipgloss.NewStyle().Foreground(lipgloss.Color("28")),
			Warn:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("130")),
			Fail:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("160")),
			Accent:  lipgloss.NewStyle().Foreground(lipgloss.Color("25")),
			Bool:    lipgloss.NewStyle().Foreground(lipgloss.Color("130")),

			BadgeGreen:  lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("28")),
			BadgeYellow: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("16")).Background(lipgloss.Color("214")).Padding(0, 1),
			BadgeRed:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("231")).Background(lipgloss.Color("160")).Padding(0, 1),
			BadgeRO:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("25")).Background(lipgloss.Color("189")).Padding(0, 1),
			BadgeRW:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("16")).Background(lipgloss.Color("214")).Padding(0, 1),

			SelectedRow: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("233")).Background(lipgloss.Color("189")),
			TabActive:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("233")).Background(lipgloss.Color("189")).Padding(0, 1),
			TabInactive: lipgloss.NewStyle().Foreground(lipgloss.Color("240")),

			Masthead1:   lipgloss.NewStyle().Background(lipgloss.Color("254")).Foreground(lipgloss.Color("235")),
			Masthead1RW: lipgloss.NewStyle().Background(lipgloss.Color("224")).Foreground(lipgloss.Color("52")),
			Masthead2:   lipgloss.NewStyle().Background(lipgloss.Color("255")).Foreground(lipgloss.Color("235")),
			BandHeader:  lipgloss.NewStyle().Bold(true).Background(lipgloss.Color("253")).Foreground(lipgloss.Color("235")),
			FooterBar:   lipgloss.NewStyle().Background(lipgloss.Color("254")).Foreground(lipgloss.Color("235")),
		}
	}

	return Styles{
		Color:   true,
		DarkBg:  true,
		Title:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")),
		Section: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorSecondary)),
		Key:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorAccent)),
		Value:   lipgloss.NewStyle().Foreground(lipgloss.Color(ColorValue)),
		Dim:     lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSecondary)),
		Divider: lipgloss.NewStyle().Foreground(lipgloss.Color(ColorDivider)),
		Pass:    lipgloss.NewStyle().Foreground(lipgloss.Color(ColorPass)),
		Warn:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorWarn)),
		Fail:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorFail)),
		Accent:  lipgloss.NewStyle().Foreground(lipgloss.Color(ColorAccent)),
		Bool:    lipgloss.NewStyle().Foreground(lipgloss.Color(ColorBool)),

		BadgeGreen:  lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorPass)),
		BadgeYellow: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("16")).Background(lipgloss.Color(ColorWarn)).Padding(0, 1),
		BadgeRed:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("231")).Background(lipgloss.Color("160")).Padding(0, 1),
		BadgeRO:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorAccent)).Background(lipgloss.Color(ColorBgSelect)).Padding(0, 1),
		BadgeRW:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("16")).Background(lipgloss.Color(ColorWarn)).Padding(0, 1),

		SelectedRow: lipgloss.NewStyle().Bold(true).Background(lipgloss.Color(ColorBgSelect)).Foreground(lipgloss.Color("255")),
		TabActive:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color(ColorBgSelect)).Padding(0, 1),
		TabInactive: lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSecondary)),

		Masthead1:   lipgloss.NewStyle().Background(lipgloss.Color(ColorBgMast1)).Foreground(lipgloss.Color(ColorValue)),
		Masthead1RW: lipgloss.NewStyle().Background(lipgloss.Color(ColorBgMast1RW)).Foreground(lipgloss.Color("255")),
		Masthead2:   lipgloss.NewStyle().Background(lipgloss.Color(ColorBgMast2)).Foreground(lipgloss.Color(ColorValue)),
		BandHeader:  lipgloss.NewStyle().Bold(true).Background(lipgloss.Color(ColorBgBand)).Foreground(lipgloss.Color("248")),
		FooterBar:   lipgloss.NewStyle().Background(lipgloss.Color(ColorBgMast1)).Foreground(lipgloss.Color(ColorValue)),
	}
}

// HealthBadge formats a health state (`ok`/`green`, `warn`/`yellow`, `fail`/`crit`/`red`) with shape and color.
func (s Styles) HealthBadge(status string) string {
	upper := strings.ToUpper(strings.TrimSpace(redact.SanitizeInline(status)))
	if upper == "" {
		upper = "UNKNOWN"
	}
	switch strings.ToLower(upper) {
	case "ok", "green", "healthy":
		if !s.Color {
			return "OK"
		}
		return s.BadgeGreen.Render("● OK")
	case "warn", "warning", "yellow", "degraded":
		if !s.Color {
			return "WARN"
		}
		return s.BadgeYellow.Render("▲ WARN")
	case "fail", "crit", "critical", "red", "down":
		if !s.Color {
			return "FAIL"
		}
		return s.BadgeRed.Render("✖ FAIL")
	default:
		return s.Dim.Render(upper)
	}
}
