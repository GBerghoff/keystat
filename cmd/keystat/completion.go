package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/GBerghoff/keystat/internal/exitcode"
)

func newCompletionCmd(_ *cliApp) *cobra.Command {
	cmd := &cobra.Command{
		Use:       "completion <bash|zsh|fish|powershell>",
		Short:     "Generate shell completion scripts",
		Args:      exactOneArg(),
		ValidArgs: []string{"bash", "zsh", "fish", "powershell"},
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			shell := strings.ToLower(strings.TrimSpace(args[0]))
			switch shell {
			case "bash":
				return cmd.Root().GenBashCompletionV2(out, true)
			case "zsh":
				return cmd.Root().GenZshCompletion(out)
			case "fish":
				return cmd.Root().GenFishCompletion(out, true)
			case "powershell":
				return cmd.Root().GenPowerShellCompletionWithDesc(out)
			default:
				return exitcode.New(exitcode.BadRequest, fmt.Sprintf("unsupported shell %q (expected bash, zsh, fish, or powershell)", args[0]), nil)
			}
		},
	}
	hideInheritedFlagsInHelp(cmd, map[string]bool{
		"db":       true,
		"json":     true,
		"compact":  true,
		"short":    true,
		"text":     true,
		"no-color": true,
	})
	return cmd
}

func (a *cliApp) completeProfileNames(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg, _, err := a.loadConfig()
	if err != nil || cfg == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	names := cfg.SortedNames()
	matches := make([]string, 0, len(names))
	for _, n := range names {
		if strings.HasPrefix(n, toComplete) {
			matches = append(matches, n)
		}
	}
	return matches, cobra.ShellCompDirectiveNoFileComp
}

func (a *cliApp) completeSingleProfileArg(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return a.completeProfileNames(cmd, args, toComplete)
}

func (a *cliApp) completeDiffArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) >= 2 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return a.completeProfileNames(cmd, args, toComplete)
}
