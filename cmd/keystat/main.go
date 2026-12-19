// Command keystat inspects and diagnoses Valkey and Redis instances, clusters, and RDB snapshots.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
)

var version = "dev"

func resolveVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info != nil {
		if v := strings.TrimSpace(info.Main.Version); v != "" && v != "(devel)" {
			return v
		}
	}
	if version == "" {
		return "dev"
	}
	return version
}

// normalizeCmdSubcommandArgs hoists recognized global keystat flags placed after
// `cmd <COMMAND> ...` (and before any literal `--`) so invocations like
// `keystat cmd ZRANGE myz 0 -1 --text` and `keystat cmd SET k v --allow-write`
// parse flags as expected while preserving negative Redis arguments like `-1`.
func normalizeCmdSubcommandArgs(root *cobra.Command, args []string) []string {
	pflags := root.PersistentFlags()
	cmdIdx := findCmdSubcommandIndex(pflags, args)
	if cmdIdx < 0 {
		return args
	}

	out := make([]string, 0, len(args))
	out = append(out, args[:cmdIdx+1]...)
	var hoisted, rest []string
	sawDoubleDash := false

	for i := cmdIdx + 1; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			sawDoubleDash = true
			rest = append(rest, args[i+1:]...)
			break
		}
		if tok == "--help" || tok == "-h" {
			hoisted = append(hoisted, tok)
			continue
		}
		if next, ok := matchGlobalFlag(pflags, args, i); ok {
			hoisted = append(hoisted, args[i:next+1]...)
			i = next
			continue
		}
		rest = append(rest, tok)
	}

	out = append(out, hoisted...)
	if sawDoubleDash {
		out = append(out, "--")
	}
	out = append(out, rest...)
	return out
}

func findCmdSubcommandIndex(pflags *pflag.FlagSet, args []string) int {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return -1
		}
		if next, ok := matchGlobalFlag(pflags, args, i); ok {
			i = next
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			continue
		}
		if tok == "cmd" {
			return i
		}
		return -1
	}
	return -1
}

func matchGlobalFlag(pflags *pflag.FlagSet, args []string, i int) (endIdx int, recognized bool) {
	tok := args[i]
	var (
		f     *pflag.Flag
		hasEq bool
	)
	switch {
	case strings.HasPrefix(tok, "--"):
		var name string
		name, _, hasEq = strings.Cut(tok[2:], "=")
		f = pflags.Lookup(name)
	case len(tok) == 2 && tok[0] == '-':
		f = pflags.ShorthandLookup(tok[1:])
	default:
		return i, false
	}
	if f == nil {
		return i, false
	}
	if !hasEq && isValueFlag(f) && i+1 < len(args) {
		return i + 1, true
	}
	return i, true
}

func isValueFlag(f *pflag.Flag) bool {
	return f != nil && f.Value != nil && f.Value.Type() != "bool"
}

func run(args []string, rt *cliRuntime) int {
	rt = normalizeRuntime(rt)
	root := newRootCmd(rt)
	root.SetArgs(normalizeCmdSubcommandArgs(root, args))

	if err := root.Execute(); err != nil {
		var silent silentExitError
		if errors.As(err, &silent) {
			return silent.code
		}
		code := exitcode.CodeOf(err)
		var ce *exitcode.CodedError
		if !errors.As(err, &ce) && isCobraUsageError(err) {
			code = exitcode.BadRequest
		}
		msg := redact.SanitizeInline(redact.RedactString(err.Error()))
		_, _ = fmt.Fprintf(rt.stderr, "Error: %s\n", msg)
		return code
	}
	return exitcode.OK
}

func isCobraUsageError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "unknown command") ||
		strings.Contains(lower, "unknown flag") ||
		strings.Contains(lower, "unknown shorthand flag") ||
		strings.Contains(lower, "flag needs an argument")
}

func main() {
	os.Exit(run(os.Args[1:], nil))
}
