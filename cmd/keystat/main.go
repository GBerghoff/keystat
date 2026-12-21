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

// normalizeCmdSubcommandArgs hoists recognized long (--*) global keystat flags placed
// after `cmd <COMMAND> ...` (and before any literal `--`) so invocations like
// `keystat cmd ZRANGE myz 0 -1 --text` and `keystat cmd SET k v --allow-write`
// parse flags as expected while preserving negative Redis arguments (`-1`) and
// short flags (`-k`, `-c`, `-s`, `-n`, `-p`, `-u`, `-P`) passed as Redis arguments.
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
		if tok == "--help" {
			hoisted = append(hoisted, tok)
			continue
		}
		if next, ok := matchLongGlobalFlag(pflags, args, i); ok {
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

func matchLongGlobalFlag(pflags *pflag.FlagSet, args []string, i int) (endIdx int, recognized bool) {
	tok := args[i]
	if !strings.HasPrefix(tok, "--") || len(tok) <= 2 {
		return i, false
	}
	name, _, hasEq := strings.Cut(tok[2:], "=")
	f := pflags.Lookup(name)
	if f == nil {
		return i, false
	}
	if !hasEq && isValueFlag(f) && i+1 < len(args) {
		return i + 1, true
	}
	return i, true
}

func isEndpointURLArg(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "redis://") ||
		strings.HasPrefix(lower, "rediss://") ||
		strings.HasPrefix(lower, "valkey://") ||
		strings.HasPrefix(lower, "valkeys://") ||
		strings.HasPrefix(lower, "redis-sentinel://") ||
		strings.HasPrefix(lower, "rediss-sentinel://") ||
		strings.HasPrefix(lower, "valkey-sentinel://") ||
		strings.HasPrefix(lower, "valkeys-sentinel://") ||
		strings.HasPrefix(lower, "unix://")
}

func isTargetURLArg(s string) bool {
	return isEndpointURLArg(s)
}

// normalizePositionalURLArgs rewrites a positional endpoint URL argument into `--url <url>`
// for the root TUI command (`keystat valkey://host:6379`) and zero-arg target subcommands
// (`doctor`, `stat`, `nodes`, `slowlog`, `clients`) when `-u`/`--url` was not already passed.
func normalizePositionalURLArgs(root *cobra.Command, args []string) []string {
	pflags := root.PersistentFlags()
	if hasExplicitURLFlag(pflags, args) {
		return args
	}

	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return args
		}
		if next, ok := matchGlobalFlag(pflags, args, i); ok {
			i = next
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			continue
		}
		if isEndpointURLArg(tok) {
			return insertURLFlagAt(args, i)
		}
		sub := findDirectSubcommand(root, tok)
		if sub == nil || !acceptsPositionalURLSubcommand(sub.Name()) {
			return args
		}
		return rewriteSubcommandPositionalURL(pflags, sub.Flags(), args, i+1)
	}
	return args
}

func hasExplicitURLFlag(pflags *pflag.FlagSet, args []string) bool {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return false
		}
		if tok == "-u" || tok == "--url" || strings.HasPrefix(tok, "--url=") {
			return true
		}
		if len(tok) > 2 && strings.HasPrefix(tok, "-u") {
			return true
		}
		if next, ok := matchGlobalFlag(pflags, args, i); ok {
			i = next
		}
	}
	return false
}

func acceptsPositionalURLSubcommand(name string) bool {
	switch name {
	case "doctor", "stat", "nodes", "slowlog", "clients":
		return true
	default:
		return false
	}
}

func findDirectSubcommand(root *cobra.Command, tok string) *cobra.Command {
	for _, sub := range root.Commands() {
		if sub.Name() == tok {
			return sub
		}
		for _, alias := range sub.Aliases {
			if alias == tok {
				return sub
			}
		}
	}
	return nil
}

func rewriteSubcommandPositionalURL(pflags, subFlags *pflag.FlagSet, args []string, start int) []string {
	for i := start; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return args
		}
		if next, ok := matchGlobalFlag(pflags, args, i); ok {
			i = next
			continue
		}
		if next, ok := matchGlobalFlag(subFlags, args, i); ok {
			i = next
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			continue
		}
		if isEndpointURLArg(tok) {
			return insertURLFlagAt(args, i)
		}
		return args
	}
	return args
}

func insertURLFlagAt(args []string, idx int) []string {
	out := make([]string, 0, len(args)+1)
	out = append(out, args[:idx]...)
	out = append(out, "--url", args[idx])
	out = append(out, args[idx+1:]...)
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
	if err := detectRedisCLIFlags(root, args); err != nil {
		msg := redact.SanitizeInline(redact.RedactString(err.Error()))
		_, _ = fmt.Fprintf(rt.stderr, "Error: %s\n", msg)
		return exitcode.CodeOf(err)
	}
	normalized := normalizeCmdSubcommandArgs(root, args)
	normalized = normalizePositionalURLArgs(root, normalized)
	root.SetArgs(normalized)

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

// detectRedisCLIFlags guards against redis-cli muscle memory (`-h <host>` and `-a <pass>`)
// where Cobra would otherwise treat `-h` as `--help` or emit an unhelpful unknown shorthand error for `-a`.
func detectRedisCLIFlags(root *cobra.Command, args []string) error {
	pflags := root.PersistentFlags()
	cmdIdx := findCmdSubcommandIndex(pflags, args)
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return nil
		}
		if cmdIdx >= 0 && i > cmdIdx {
			return nil
		}
		if tok == "-a" || (len(tok) > 2 && strings.HasPrefix(tok, "-a")) {
			return exitcode.New(exitcode.BadRequest, "-a is not supported (avoids leaking passwords in shell history); use --password-stdin, REDISCLI_AUTH, or -u", nil)
		}
		if tok == "-h" {
			if i+1 < len(args) && looksLikeRedisCLIHost(root, args, args[i+1]) {
				return exitcode.New(exitcode.BadRequest, "-h is --help; use --host <host> or -u redis://<host>:<port>", nil)
			}
			continue
		}
		if next, ok := matchGlobalFlag(pflags, args, i); ok {
			i = next
		}
	}
	return nil
}

func looksLikeRedisCLIHost(root *cobra.Command, args []string, next string) bool {
	if next == "" || strings.HasPrefix(next, "-") || isRootSubcommand(root, next) {
		return false
	}
	if strings.ContainsAny(next, ".:") || strings.EqualFold(next, "localhost") {
		return true
	}
	return hasPortFlag(args)
}

func isRootSubcommand(root *cobra.Command, tok string) bool {
	switch tok {
	case "help", "__complete", "__completeNoDesc":
		return true
	}
	for _, sub := range root.Commands() {
		if sub.Name() == tok {
			return true
		}
		for _, alias := range sub.Aliases {
			if alias == tok {
				return true
			}
		}
	}
	return false
}

func hasPortFlag(args []string) bool {
	for _, tok := range args {
		if tok == "--" {
			return false
		}
		if tok == "-p" || tok == "--port" || strings.HasPrefix(tok, "--port=") {
			return true
		}
		if len(tok) > 2 && strings.HasPrefix(tok, "-p") && tok[2] >= '0' && tok[2] <= '9' {
			return true
		}
	}
	return false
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
