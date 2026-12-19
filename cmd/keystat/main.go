// Command keystat inspects and diagnoses Valkey and Redis instances, clusters, and RDB snapshots.
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/GBerghoff/keystat/internal/exitcode"
)

var version = "dev"

func main() {
	root := &cobra.Command{
		Use:           "keystat",
		Short:         "Terminal UI and CLI for Valkey and Redis diagnostics",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitcode.CodeOf(err))
	}
}
