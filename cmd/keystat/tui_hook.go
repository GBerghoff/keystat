package main

import (
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/tui"
	"github.com/GBerghoff/keystat/internal/ui"
)

var launchTUI = func(c *client.Client, st ui.Styles, cfgPath, profileName string) error {
	var progOpts []tea.ProgramOption
	if !st.Color {
		progOpts = append(progOpts, tea.WithColorProfile(colorprofile.Ascii))
	}
	prog := tea.NewProgram(tui.NewModel(c, st, tui.Options{
		ConfigPath:  cfgPath,
		ProfileName: profileName,
	}), progOpts...)
	_, err := prog.Run()
	return err
}
