package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/diff"
	"github.com/GBerghoff/keystat/internal/doctor"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/rdb"
	"github.com/GBerghoff/keystat/internal/render"
	"github.com/GBerghoff/keystat/internal/scan"
	"github.com/GBerghoff/keystat/internal/ui"
)

func newRootCmd(rt *cliRuntime) *cobra.Command {
	rt = normalizeRuntime(rt)
	app := &cliApp{rt: rt}

	root := &cobra.Command{
		Use:   "keystat",
		Short: "Diagnostic CLI and TUI for Valkey and Redis",
		Long: strings.Join([]string{
			"keystat inspects and diagnoses Valkey and Redis standalone, sentinel, and cluster deployments as well as offline RDB snapshots.",
			"Mutating and blocking commands (KEYS, MONITOR, DEBUG, EVAL_RO, FCALL_RO, PFCOUNT, LCS, DUMP) are blocked unless --allow-write is set.",
			"",
			"Running keystat with no subcommand in a terminal launches the 7-view interactive TUI.",
			"Piped stdout automatically emits JSON unless --text or -s/--short is passed.",
			"Exit codes: 0 OK, 1 warning/drift, 2 critical/server error, 3 connection/TLS, 4 auth/ACL, 5 bad request or [RO] blocked.",
		}, "\n"),
		Example: strings.Join([]string{
			"  keystat valkey://localhost:6379                     # launch the 7-view interactive TUI",
			"  keystat doctor redis://localhost:6379 -s            # compact health check",
			"  keystat stat                                        # live throughput, hit delta, and PING RTT",
			"  keystat hotkeys                                     # hot keys via LFU or IDLETIME",
			"  keystat prefixes                                    # live prefix memory/TTL profile",
			"  keystat rdb ./dump.rdb                              # offline RDB snapshot analysis",
			"  keystat diff staging prod --prefixes                # compare two profiles or URLs",
		}, "\n"),
		Version:       resolveVersion(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          noArgs(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if app.hasFormatFlags() {
				return exitcode.New(exitcode.BadRequest, "output format flags require a subcommand (for example: keystat doctor --json)", nil)
			}
			if !app.rt.isTTY(app.rt.stdin) || !app.rt.isTTY(app.rt.stdout) || strings.EqualFold(app.rt.env("TERM"), "dumb") {
				return exitcode.New(exitcode.BadRequest, "interactive TUI requires a TTY; run a subcommand such as 'keystat doctor --short' or 'keystat --help'", nil)
			}
			c, target, cfgPath, err := app.newClient()
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			return launchTUI(c, app.styles(), cfgPath, target.ProfileName)
		},
	}
	app.root = root
	root.SetIn(rt.stdin)
	root.SetOut(rt.stdout)
	root.SetErr(rt.stderr)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return exitcode.New(exitcode.BadRequest, err.Error(), nil)
	})

	pf := root.PersistentFlags()
	pf.StringVarP(&app.flags.profile, "profile", "P", "", "Saved connection profile name")
	pf.StringVarP(&app.flags.url, "url", "u", "", "Valkey/Redis URL (valkey://, valkeys://, redis://, rediss://, unix://, or host:port)")
	pf.StringVar(&app.flags.host, "host", "", "Server hostname")
	pf.IntVarP(&app.flags.port, "port", "p", 0, "Server port")
	pf.IntVarP(&app.flags.db, "db", "n", 0, "Logical database number")
	pf.StringVar(&app.flags.user, "user", "", "ACL username")
	pf.StringVar(&app.flags.password, "password", "", "Authentication password")
	pf.BoolVar(&app.flags.passwordStdin, "password-stdin", false, "Read authentication password from stdin")
	pf.BoolVar(&app.flags.tls, "tls", false, "Enable TLS connection")
	pf.StringVar(&app.flags.cacert, "cacert", "", "Path to CA certificate PEM file")
	pf.StringVar(&app.flags.cert, "cert", "", "Path to client TLS certificate PEM file")
	pf.StringVar(&app.flags.key, "key", "", "Path to client TLS private key PEM file")
	pf.StringVar(&app.flags.sni, "sni", "", "TLS Server Name Indication (SNI) override")
	pf.BoolVarP(&app.flags.insecure, "insecure", "k", false, "Skip TLS certificate verification")
	pf.BoolVar(&app.flags.cluster, "cluster", false, "Force cluster mode discovery")
	pf.StringVar(&app.flags.sentinelMaster, "sentinel-master", "", "Redis/Valkey Sentinel master name")
	pf.BoolVar(&app.flags.awsIAM, "aws-iam", false, "Enable AWS ElastiCache/MemoryDB IAM authentication")
	pf.StringVar(&app.flags.awsRegion, "aws-region", "", "AWS region for IAM authentication")
	pf.StringVar(&app.flags.awsCacheName, "aws-cache-name", "", "ElastiCache or MemoryDB cluster/cache ID")
	pf.StringVar(&app.flags.awsUser, "aws-user", "", "AWS IAM RBAC username")
	pf.StringVar(&app.flags.awsProfile, "aws-profile", "", "AWS shared credentials profile name")
	pf.StringVar(&app.flags.awsService, "aws-service", "", "AWS IAM service name (elasticache or memorydb; auto-detected from endpoint)")
	pf.DurationVar(&app.flags.timeout, "timeout", 5*time.Second, "Command and connection timeout")
	pf.StringVar(&app.flags.configPath, "config", "", "Path to keystat config.yaml")
	pf.BoolVar(&app.flags.allowWrite, "allow-write", false, "Allow mutating and blocking commands (KEYS, MONITOR, DEBUG, LCS, DUMP)")
	pf.BoolVar(&app.flags.jsonOut, "json", false, "Emit indented JSON output")
	pf.BoolVarP(&app.flags.compact, "compact", "c", false, "Emit compact single-line JSON output")
	pf.BoolVarP(&app.flags.short, "short", "s", false, "Emit compact plain-text summary")
	pf.BoolVar(&app.flags.text, "text", false, "Emit human-readable table/text output even when piped")
	pf.BoolVar(&app.flags.noColor, "no-color", false, "Disable ANSI color output")

	diffCmd := newDiffCmd(app)
	root.AddCommand(
		newDoctorCmd(app),
		newStatCmd(app),
		newHotKeysCmd(app),
		newPrefixesCmd(app),
		newRDBCmd(app),
		newInspectCmd(app),
		newNodesCmd(app),
		newStreamsCmd(app),
		newSlowlogCmd(app),
		newClientsCmd(app),
		diffCmd,
		newCmdCmd(app),
		newProfileCmd(app),
		newCompletionCmd(app),
	)

	_ = root.RegisterFlagCompletionFunc("profile", app.completeProfileNames)
	_ = diffCmd.RegisterFlagCompletionFunc("left", app.completeProfileNames)
	_ = diffCmd.RegisterFlagCompletionFunc("right", app.completeProfileNames)

	return root
}

func (a *cliApp) runWithClient(cmd *cobra.Command, fn func(ctx context.Context, c *client.Client, mode outputMode) error) error {
	mode, err := a.outputMode()
	if err != nil {
		return err
	}
	c, _, _, err := a.newClient()
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	return fn(ctx, c, mode)
}

var offlineHiddenFlags = map[string]bool{
	"profile":         true,
	"url":             true,
	"host":            true,
	"port":            true,
	"user":            true,
	"password":        true,
	"password-stdin":  true,
	"tls":             true,
	"cacert":          true,
	"cert":            true,
	"key":             true,
	"sni":             true,
	"insecure":        true,
	"cluster":         true,
	"sentinel-master": true,
	"aws-iam":         true,
	"aws-region":      true,
	"aws-cache-name":  true,
	"aws-user":        true,
	"aws-profile":     true,
	"aws-service":     true,
	"timeout":         true,
	"config":          true,
	"allow-write":     true,
}

func hideInheritedFlagsInHelp(cmd *cobra.Command, extra map[string]bool) {
	origHelp := cmd.HelpFunc()
	cmd.SetHelpFunc(func(c *cobra.Command, args []string) {
		saved := make(map[*pflag.Flag]bool)
		c.InheritedFlags().VisitAll(func(f *pflag.Flag) {
			if offlineHiddenFlags[f.Name] || extra[f.Name] {
				saved[f] = f.Hidden
				f.Hidden = true
			}
		})
		defer func() {
			for f, wasHidden := range saved {
				f.Hidden = wasHidden
			}
		}()
		origHelp(c, args)
	})
}

func newDoctorCmd(app *cliApp) *cobra.Command {
	var (
		sample     int
		skipSample bool
		exitZero   bool
	)
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run health diagnostics across memory, fragmentation, persistence, replication, and config",
		Args:  noArgs(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				rep, err := doctor.Run(ctx, c, doctor.Options{
					SampleKeys: sample,
					SkipSample: skipSample,
				})
				if err != nil {
					return err
				}
				if err := app.writeOutput(
					mode,
					rep,
					func(st ui.Styles) string { return render.DoctorShort(rep, st) },
					func(st ui.Styles) string { return render.DoctorText(rep, st) },
				); err != nil {
					return err
				}
				if !exitZero && rep.ExitCode != 0 {
					return silentExitError{code: rep.ExitCode}
				}
				return nil
			})
		},
	}
	cmd.Flags().IntVar(&sample, "sample", 400, "Number of keys to sample for TTL/prefix checks")
	cmd.Flags().BoolVar(&skipSample, "skip-sample", false, "Skip live keyspace prefix sampling")
	cmd.Flags().BoolVar(&exitZero, "exit-zero", false, "Return exit code 0 even when warnings or critical findings are reported")
	return cmd
}

var runPrefixScan = scan.Run

func resolveTopKeysN(topKeys int) (int, error) {
	if topKeys < 0 {
		return 0, exitcode.New(exitcode.BadRequest, "--top-keys must be >= 0", nil)
	}
	if topKeys == 0 {
		return -1, nil
	}
	return topKeys, nil
}

func newStatCmd(app *cliApp) *cobra.Command {
	var (
		samples  int
		interval time.Duration
	)
	cmd := &cobra.Command{
		Use:   "stat",
		Short: "Sample real-time throughput, cache hit-rate delta, and per-node PING latency",
		Args:  noArgs(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if samples < 2 {
				return exitcode.New(exitcode.BadRequest, "--samples must be >= 2", nil)
			}
			if interval <= 0 {
				return exitcode.New(exitcode.BadRequest, "--interval must be > 0", nil)
			}
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				rep, err := c.CollectLiveStats(ctx, client.StatOptions{
					Samples:  samples,
					Interval: interval,
				})
				if err != nil {
					return err
				}
				return app.writeOutput(
					mode,
					rep,
					func(st ui.Styles) string { return render.StatShort(rep, st) },
					func(st ui.Styles) string { return render.StatText(rep, st) },
				)
			})
		},
	}
	cmd.Flags().IntVar(&samples, "samples", 5, "Number of measurement ticks (minimum 2)")
	cmd.Flags().DurationVar(&interval, "interval", 200*time.Millisecond, "Sampling interval between ticks")
	return cmd
}

func newHotKeysCmd(app *cliApp) *cobra.Command {
	var (
		pattern       string
		sample        int
		top           int
		preferReplica bool
	)
	cmd := &cobra.Command{
		Use:   "hotkeys [pattern]",
		Short: "Find hot keys and prefixes via LFU frequency or active IDLETIME fallback",
		Args:  maxArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pat, err := mergePatternArg(args, pattern)
			if err != nil {
				return err
			}
			if sample < 0 {
				return exitcode.New(exitcode.BadRequest, "--sample must be >= 0", nil)
			}
			if top < 0 {
				return exitcode.New(exitcode.BadRequest, "--top must be >= 0", nil)
			}
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				rep, err := c.ProfileHotKeys(ctx, client.HotKeysOptions{
					Pattern:       pat,
					SampleSize:    sample,
					TopN:          top,
					PreferReplica: preferReplica,
				})
				if err != nil {
					return err
				}
				return app.writeOutput(
					mode,
					rep,
					func(st ui.Styles) string { return render.HotKeysShort(rep, st) },
					func(st ui.Styles) string { return render.HotKeysText(rep, st) },
				)
			})
		},
	}
	cmd.Flags().StringVar(&pattern, "pattern", "", "Glob key filter (may also be passed as positional [pattern])")
	cmd.Flags().IntVar(&sample, "sample", 5000, "Target keys to sample across shards")
	cmd.Flags().IntVar(&top, "top", 20, "Maximum hot keys and prefixes to return")
	cmd.Flags().BoolVar(&preferReplica, "prefer-replica", false, "Prefer scanning read replicas (enable only when read traffic is routed to replicas)")
	return cmd
}

func newPrefixesCmd(app *cliApp) *cobra.Command {
	var (
		pattern       string
		sample        int
		full          bool
		sortBy        string
		top           int
		topKeys       int
		batch         int
		preferReplica bool
	)
	cmd := &cobra.Command{
		Use:   "prefixes [pattern]",
		Short: "Sample keyspace prefixes for counts, types, memory usage, and TTL coverage",
		Args:  maxArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateSortBy(sortBy); err != nil {
				return err
			}
			topKeysN, err := resolveTopKeysN(topKeys)
			if err != nil {
				return err
			}
			pat, err := mergePatternArg(args, pattern)
			if err != nil {
				return err
			}
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				rep, err := runPrefixScan(ctx, c, scan.Options{
					Pattern:       pat,
					SampleSize:    sample,
					Full:          full,
					SortBy:        strings.ToLower(strings.TrimSpace(sortBy)),
					TopN:          top,
					TopKeysN:      topKeysN,
					BatchSize:     batch,
					PreferReplica: preferReplica,
				})
				if err != nil {
					return err
				}
				return app.writeOutput(
					mode,
					rep,
					func(st ui.Styles) string { return render.PrefixesShort(rep, st) },
					func(st ui.Styles) string { return render.PrefixesText(rep, st) },
				)
			})
		},
	}
	cmd.Flags().StringVar(&pattern, "pattern", "", "Glob pattern to filter keys (may also be passed as positional [pattern])")
	cmd.Flags().IntVar(&sample, "sample", 5000, "Target number of keys to sample")
	cmd.Flags().BoolVar(&full, "full", false, "Scan the full keyspace (capped at 5M keys)")
	cmd.Flags().StringVar(&sortBy, "sort", "mem", "Sort prefixes by: mem, keys, nottl, idle")
	cmd.Flags().IntVar(&top, "top", 50, "Maximum number of prefixes to return")
	cmd.Flags().IntVar(&topKeys, "top-keys", 15, "Maximum largest individual keys to report (0 to disable)")
	cmd.Flags().IntVar(&batch, "batch", 64, "Initial SCAN/pipeline batch size")
	cmd.Flags().BoolVar(&preferReplica, "prefer-replica", true, "Prefer scanning replicas when available")
	return cmd
}

var (
	analyzeRDBFile   = rdb.AnalyzeFile
	analyzeRDBReader = rdb.Analyze
)

func newRDBCmd(app *cliApp) *cobra.Command {
	var (
		pattern        string
		dbIdx          int
		sortBy         string
		top            int
		topKeys        int
		includeExpired bool
	)
	cmd := &cobra.Command{
		Use:   "rdb <file|->",
		Short: "Analyze an offline .rdb, .rdb.gz, or stdin ('-') RDB snapshot without connecting to a live server",
		Long:  "Stream and analyze an offline Redis or Valkey RDB snapshot from a .rdb file, gzip-compressed .rdb.gz file, or '-' (stdin) without connecting to a live server.",
		Args:  exactOneArg(),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode, err := app.outputMode()
			if err != nil {
				return err
			}
			if isTargetURLArg(args[0]) {
				return exitcode.New(exitcode.BadRequest, "rdb analyzes an offline .rdb/.rdb.gz file or '-' for stdin; use 'keystat prefixes -u <url>' to profile a live server", nil)
			}
			if err := validateSortBy(sortBy); err != nil {
				return err
			}
			topKeysN, err := resolveTopKeysN(topKeys)
			if err != nil {
				return err
			}
			effectiveDB := dbIdx
			if !cmd.Flags().Changed("db") && app.root.PersistentFlags().Changed("db") {
				effectiveDB = app.flags.db
			}
			opts := rdb.Options{
				Pattern:        strings.TrimSpace(pattern),
				DB:             effectiveDB,
				SortBy:         strings.ToLower(strings.TrimSpace(sortBy)),
				TopN:           top,
				TopKeysN:       topKeysN,
				IncludeExpired: includeExpired,
			}
			var rep *model.PrefixReport
			if args[0] == "-" {
				rep, err = analyzeRDBReader(app.rt.stdin, "stdin", opts)
			} else {
				rep, err = analyzeRDBFile(args[0], opts)
			}
			if err != nil {
				return err
			}
			return app.writeOutput(
				mode,
				rep,
				func(st ui.Styles) string { return render.PrefixesShort(rep, st) },
				func(st ui.Styles) string { return render.PrefixesText(rep, st) },
			)
		},
	}
	cmd.Flags().StringVar(&pattern, "pattern", "", "Glob pattern to filter keys or collapsed prefixes")
	cmd.Flags().IntVarP(&dbIdx, "db", "n", -1, "Logical database index to analyze (-1 for all databases)")
	cmd.Flags().StringVar(&sortBy, "sort", "mem", "Sort prefixes by: mem, keys, nottl, idle")
	cmd.Flags().IntVar(&top, "top", 50, "Maximum number of prefixes to return")
	cmd.Flags().IntVar(&topKeys, "top-keys", 15, "Maximum largest individual keys to report (0 to disable)")
	cmd.Flags().BoolVar(&includeExpired, "include-expired", false, "Include keys whose expiration timestamp has already passed")
	hideInheritedFlagsInHelp(cmd, nil)
	return cmd
}

func newInspectCmd(app *cliApp) *cobra.Command {
	var (
		count         int
		failIfMissing bool
	)
	cmd := &cobra.Command{
		Use:   "inspect <key>",
		Short: "Inspect key type, encoding, memory usage, TTL, and redacted value preview",
		Args:  exactOneArg(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				ins, err := c.InspectKey(ctx, args[0], count)
				if err != nil {
					return err
				}
				if err := app.writeOutput(
					mode,
					ins,
					func(st ui.Styles) string { return render.InspectShort(ins, st) },
					func(st ui.Styles) string { return render.InspectText(ins, st) },
				); err != nil {
					return err
				}
				if failIfMissing && !ins.Exists {
					return silentExitError{code: exitcode.Warning}
				}
				return nil
			})
		},
	}
	cmd.Flags().IntVar(&count, "count", 20, "Maximum elements or fields to preview for collection keys")
	cmd.Flags().BoolVar(&failIfMissing, "fail-if-missing", false, "Exit with code 1 when the inspected key does not exist")
	return cmd
}

func newNodesCmd(app *cliApp) *cobra.Command {
	return &cobra.Command{
		Use:   "nodes",
		Short: "Show standalone, sentinel, or cluster topology, roles, slots, memory, and RTT",
		Args:  noArgs(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				topo, err := c.DiscoverTopology(ctx)
				if err != nil {
					return err
				}
				return app.writeOutput(
					mode,
					topo,
					func(st ui.Styles) string { return render.NodesShort(topo, st) },
					func(st ui.Styles) string { return render.NodesText(topo, st) },
				)
			})
		},
	}
}

func newStreamsCmd(app *cliApp) *cobra.Command {
	var (
		pattern string
		limit   int
	)
	cmd := &cobra.Command{
		Use:   "streams [pattern]",
		Short: "Inspect stream lengths, consumer groups, pending entries, and lag",
		Args:  maxArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pat, err := mergePatternArg(args, pattern)
			if err != nil {
				return err
			}
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				streams, err := c.Streams(ctx, pat, limit)
				if err != nil {
					return err
				}
				if streams == nil {
					streams = []client.StreamInfo{}
				}
				return app.writeOutput(
					mode,
					streams,
					func(st ui.Styles) string { return render.StreamsShort(streams, st) },
					func(st ui.Styles) string { return render.StreamsText(streams, st) },
				)
			})
		},
	}
	cmd.Flags().StringVar(&pattern, "pattern", "", "Glob pattern to match stream keys (may also be passed as positional [pattern])")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of streams to inspect")
	return cmd
}

type slowlogOutput struct {
	Slowlog []client.SlowlogEntry `json:"slowlog"`
	Latency []client.LatencyEvent `json:"latency_events,omitempty"`
}

func newSlowlogCmd(app *cliApp) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "slowlog",
		Short: "Show recent slowlog entries and latency events with redacted command args",
		Args:  noArgs(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				topo, err := c.DiscoverTopology(ctx)
				if err != nil {
					return err
				}
				entries, err := c.SlowlogWithTopology(ctx, topo, limit)
				if err != nil {
					return err
				}
				if entries == nil {
					entries = []client.SlowlogEntry{}
				}
				latency, latErr := c.LatencyEventsWithTopology(ctx, topo)
				if latErr != nil {
					if exitcode.CodeOf(latErr) == exitcode.Connection {
						return latErr
					}
					latency = nil
				}
				payload := slowlogOutput{
					Slowlog: entries,
					Latency: latency,
				}
				return app.writeOutput(
					mode,
					payload,
					func(st ui.Styles) string { return render.SlowlogShort(entries, latency, st) },
					func(st ui.Styles) string { return render.SlowlogText(entries, latency, st) },
				)
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 32, "Maximum number of slowlog entries to fetch")
	return cmd
}

func newClientsCmd(app *cliApp) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "clients",
		Short: "List active client connections sorted by output buffer usage",
		Args:  noArgs(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				conns, err := c.Clients(ctx, limit)
				if err != nil {
					return err
				}
				if conns == nil {
					conns = []client.ClientConn{}
				}
				return app.writeOutput(
					mode,
					conns,
					func(st ui.Styles) string { return render.ClientsShort(conns, st) },
					func(st ui.Styles) string { return render.ClientsText(conns, st) },
				)
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of client connections to display")
	return cmd
}

func newDiffCmd(app *cliApp) *cobra.Command {
	var (
		leftFlag        string
		rightFlag       string
		configsOnly     bool
		aclsOnly        bool
		includePrefixes bool
		sample          int
		exitZero        bool
	)
	cmd := &cobra.Command{
		Use:               "diff [left] [right]",
		Short:             "Compare topology, configs, ACLs, modules, and optional prefixes across two targets",
		Args:              maxArgs(2),
		ValidArgsFunction: app.completeDiffArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			mode, err := app.outputMode()
			if err != nil {
				return err
			}
			if configsOnly && aclsOnly {
				return exitcode.New(exitcode.BadRequest, "--configs-only and --acls-only cannot be used together", nil)
			}

			leftSpec, rightSpec, err := resolveDiffSpecs(args, leftFlag, rightFlag)
			if err != nil {
				return err
			}

			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			baseOv, err := app.buildOverrides()
			if err != nil {
				return err
			}

			leftClient, leftLabel, leftBare, err := app.openDiffClient(cfg, baseOv, leftSpec)
			if err != nil {
				return wrapDiffProfileHint(err, leftBare)
			}
			defer func() { _ = leftClient.Close() }()

			rightClient, rightLabel, rightBare, err := app.openDiffClient(cfg, baseOv, rightSpec)
			if err != nil {
				return wrapDiffProfileHint(err, rightBare)
			}
			defer func() { _ = rightClient.Close() }()

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			rep, err := diff.Compare(ctx, leftClient, rightClient, leftLabel, rightLabel, diff.Options{
				ConfigsOnly:     configsOnly,
				ACLsOnly:        aclsOnly,
				IncludePrefixes: includePrefixes,
				SampleSize:      sample,
				ExitZero:        exitZero,
			})
			if err != nil {
				return wrapDiffProfileHint(err, leftBare, rightBare)
			}
			if err := app.writeOutput(
				mode,
				rep,
				func(st ui.Styles) string { return render.DiffShort(rep, st) },
				func(st ui.Styles) string { return render.DiffText(rep, st) },
			); err != nil {
				return err
			}
			if rep.ExitCode != 0 {
				return silentExitError{code: rep.ExitCode}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&leftFlag, "left", "", "Left profile name or URL")
	cmd.Flags().StringVar(&rightFlag, "right", "", "Right profile name or URL")
	cmd.Flags().BoolVar(&configsOnly, "configs-only", false, "Compare only CONFIG GET parameters")
	cmd.Flags().BoolVar(&aclsOnly, "acls-only", false, "Compare only ACL rules")
	cmd.Flags().BoolVar(&includePrefixes, "prefixes", false, "Also sample and compare keyspace prefixes")
	cmd.Flags().IntVar(&sample, "sample", 1000, "Sample size per side when --prefixes is enabled")
	cmd.Flags().BoolVar(&exitZero, "exit-zero", false, "Exit with code 0 even when differences are found")
	return cmd
}

func resolveDiffSpecs(args []string, leftFlag, rightFlag string) (string, string, error) {
	leftSpec := strings.TrimSpace(leftFlag)
	rightSpec := strings.TrimSpace(rightFlag)

	if len(args) >= 1 {
		posLeft := strings.TrimSpace(args[0])
		if leftSpec != "" && posLeft != "" && leftSpec != posLeft {
			return "", "", exitcode.New(exitcode.BadRequest, "conflicting left argument and --left flag", nil)
		}
		if posLeft != "" {
			leftSpec = posLeft
		}
	}
	if len(args) >= 2 {
		posRight := strings.TrimSpace(args[1])
		if rightSpec != "" && posRight != "" && rightSpec != posRight {
			return "", "", exitcode.New(exitcode.BadRequest, "conflicting right argument and --right flag", nil)
		}
		if posRight != "" {
			rightSpec = posRight
		}
	}
	if leftSpec == "" || rightSpec == "" {
		return "", "", exitcode.New(exitcode.BadRequest, "diff requires both left and right targets (positional <left> <right> or --left and --right)", nil)
	}
	return leftSpec, rightSpec, nil
}

var diffAdHocStrippedEnv = map[string]bool{
	"KEYSTAT_PROFILE":  true,
	"KEYSTAT_URL":      true,
	"VALKEY_URL":       true,
	"REDIS_URL":        true,
	"KEYSTAT_PASSWORD": true,
	"VALKEY_PASSWORD":  true,
	"REDIS_PASSWORD":   true,
	"REDISCLI_AUTH":    true,
	"KEYSTAT_USER":     true,
	"VALKEY_USER":      true,
	"REDIS_USER":       true,
	"KEYSTAT_INSECURE": true,
	"REDIS_INSECURE":   true,
	"VALKEY_INSECURE":  true,
	"KEYSTAT_TLS":      true,
	"REDIS_TLS":        true,
	"VALKEY_TLS":       true,
	"KEYSTAT_CACERT":   true,
	"REDIS_CACERT":     true,
	"VALKEY_CACERT":    true,
	"KEYSTAT_CERT":     true,
	"REDIS_CERT":       true,
	"VALKEY_CERT":      true,
	"KEYSTAT_KEY":      true,
	"REDIS_KEY":        true,
	"VALKEY_KEY":       true,
	"KEYSTAT_SNI":      true,
	"REDIS_SNI":        true,
	"VALKEY_SNI":       true,
}

func (a *cliApp) openDiffClient(cfg *config.File, baseOv config.Overrides, spec string) (*client.Client, string, string, error) {
	ov := baseOv
	ov.ProfileName = ""
	ov.URL = ""
	ov.Host = ""
	ov.Port = 0

	var (
		label    string
		bareMiss string
		lookup   = a.rt.lookupEnv
	)
	if !strings.Contains(spec, "://") && cfg != nil {
		if _, ok := cfg.Profiles[spec]; ok {
			ov.ProfileName = spec
			label = spec
		}
	}
	if ov.ProfileName == "" {
		if isBareProfileCandidate(spec) {
			bareMiss = spec
		}
		ov.URL = spec
		lookup = func(key string) (string, bool) {
			if diffAdHocStrippedEnv[key] {
				return "", false
			}
			return a.rt.lookupEnv(key)
		}
	}

	target, err := config.ResolveWithLookup(cfg, ov, lookup)
	if err != nil {
		return nil, "", bareMiss, err
	}
	c, err := client.New(target)
	if err != nil {
		return nil, "", bareMiss, err
	}
	if label == "" {
		label = target.DisplayURL
	}
	return c, label, bareMiss, nil
}

func isBareProfileCandidate(spec string) bool {
	if spec == "" || strings.EqualFold(spec, "localhost") {
		return false
	}
	return !strings.ContainsAny(spec, ":./\\ \t\r\n")
}

func isDNSLookupError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr != nil {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "no such host")
}

func wrapDiffProfileHint(err error, candidates ...string) error {
	if err == nil || !isDNSLookupError(err) {
		return err
	}
	msg := err.Error()
	chosen := ""
	for _, c := range candidates {
		if c != "" && strings.Contains(msg, c) {
			chosen = c
			break
		}
	}
	if chosen == "" {
		for _, c := range candidates {
			if c != "" {
				chosen = c
				break
			}
		}
	}
	if chosen == "" {
		return err
	}
	return exitcode.New(exitcode.CodeOf(err), fmt.Sprintf("%s (note: %q is not a saved profile in config.yaml)", msg, chosen), nil)
}

func newCmdCmd(app *cliApp) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cmd <COMMAND> [args...]",
		Short: "Run a read-safe Valkey/Redis command (blocks writes, KEYS, MONITOR, DEBUG, LCS, DUMP)",
		Args:  minArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return app.runWithClient(cmd, func(ctx context.Context, c *client.Client, mode outputMode) error {
				val, err := c.Do(ctx, args...)
				if err != nil {
					return err
				}
				val = client.RedactReply(args, val)
				return app.writeOutput(
					mode,
					val.ToJSONValue(),
					func(st ui.Styles) string { return render.RESPText(val, st) },
					func(st ui.Styles) string { return render.RESPText(val, st) },
				)
			})
		},
	}
	cmd.Flags().SetInterspersed(false)
	return cmd
}
