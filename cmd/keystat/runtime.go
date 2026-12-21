package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
	"github.com/GBerghoff/keystat/internal/ui"
)

type outputMode int

const (
	outputText outputMode = iota
	outputShort
	outputJSON
	outputJSONCompact
)

type cliRuntime struct {
	stdin     io.Reader
	stdout    io.Writer
	stderr    io.Writer
	lookupEnv func(string) (string, bool)
	isTTY     func(any) bool
	hasDarkBg func(in, out any) bool
}

func defaultRuntime() *cliRuntime {
	return &cliRuntime{
		stdin:     os.Stdin,
		stdout:    os.Stdout,
		stderr:    os.Stderr,
		lookupEnv: os.LookupEnv,
		isTTY:     defaultIsTTY,
		hasDarkBg: defaultHasDarkBg,
	}
}

func normalizeRuntime(rt *cliRuntime) *cliRuntime {
	def := defaultRuntime()
	if rt == nil {
		return def
	}
	cp := *rt
	if cp.stdin == nil {
		cp.stdin = def.stdin
	}
	if cp.stdout == nil {
		cp.stdout = def.stdout
	}
	if cp.stderr == nil {
		cp.stderr = def.stderr
	}
	if cp.lookupEnv == nil {
		cp.lookupEnv = def.lookupEnv
	}
	if cp.isTTY == nil {
		cp.isTTY = def.isTTY
	}
	if cp.hasDarkBg == nil {
		cp.hasDarkBg = def.hasDarkBg
	}
	return &cp
}

func (rt *cliRuntime) env(key string) string {
	v, ok := rt.lookupEnv(key)
	if !ok {
		return ""
	}
	return v
}

func defaultIsTTY(v any) bool {
	f, ok := v.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(f.Fd())
}

func defaultHasDarkBg(in, out any) bool {
	inFile, okIn := in.(*os.File)
	outFile, okOut := out.(*os.File)
	if !okIn || !okOut || !defaultIsTTY(inFile) || !defaultIsTTY(outFile) {
		return true
	}
	return lipgloss.HasDarkBackground(inFile, outFile)
}

type silentExitError struct {
	code int
}

func (e silentExitError) Error() string { return "" }

type globalFlags struct {
	profile        string
	url            string
	host           string
	port           int
	db             int
	user           string
	password       string
	passwordStdin  bool
	tls            bool
	cacert         string
	cert           string
	key            string
	sni            string
	insecure       bool
	cluster        bool
	sentinelMaster string
	awsIAM         bool
	awsRegion      string
	awsCacheName   string
	awsUser        string
	awsProfile     string
	awsService     string
	timeout        time.Duration
	configPath     string
	allowWrite     bool
	jsonOut        bool
	compact        bool
	short          bool
	text           bool
	noColor        bool
}

type cliApp struct {
	rt            *cliRuntime
	root          *cobra.Command
	flags         globalFlags
	stdinPassRead bool
	stdinPass     string
}

func (a *cliApp) hasFormatFlags() bool {
	return a.flags.jsonOut || a.flags.compact || a.flags.short || a.flags.text
}

func (a *cliApp) outputMode() (outputMode, error) {
	wantsJSON := a.flags.jsonOut || a.flags.compact
	groups := 0
	if wantsJSON {
		groups++
	}
	if a.flags.short {
		groups++
	}
	if a.flags.text {
		groups++
	}
	if groups > 1 {
		return outputText, exitcode.New(exitcode.BadRequest, "output flags --json/--compact, --short, and --text are mutually exclusive", nil)
	}
	if a.flags.compact {
		return outputJSONCompact, nil
	}
	if a.flags.jsonOut {
		return outputJSON, nil
	}
	if a.flags.short {
		return outputShort, nil
	}
	if a.flags.text {
		return outputText, nil
	}
	if !a.rt.isTTY(a.rt.stdout) {
		return outputJSON, nil
	}
	return outputText, nil
}

func (a *cliApp) styles() ui.Styles {
	color := !a.flags.noColor &&
		a.rt.isTTY(a.rt.stdout) &&
		a.rt.env("NO_COLOR") == "" &&
		!strings.EqualFold(a.rt.env("TERM"), "dumb")
	if !color {
		return ui.NewStylesWithBg(false, true)
	}
	darkBg := a.rt.hasDarkBg(a.rt.stdin, a.rt.stdout)
	return ui.NewStylesWithBg(true, darkBg)
}

func (a *cliApp) writeOutput(mode outputMode, jsonVal any, shortFn, textFn func(ui.Styles) string) error {
	switch mode {
	case outputJSONCompact:
		return render.WriteJSONCompact(a.rt.stdout, jsonVal)
	case outputJSON:
		return render.WriteJSON(a.rt.stdout, jsonVal)
	case outputShort:
		_, err := io.WriteString(a.rt.stdout, shortFn(a.styles()))
		return err
	default:
		_, err := io.WriteString(a.rt.stdout, textFn(a.styles()))
		return err
	}
}

func (a *cliApp) resolveConfigPath() (string, error) {
	if custom := strings.TrimSpace(a.flags.configPath); custom != "" {
		return expandUserPath(custom)
	}
	if envCfg := strings.TrimSpace(a.rt.env("KEYSTAT_CONFIG")); envCfg != "" {
		return expandUserPath(envCfg)
	}
	if xdg := strings.TrimSpace(a.rt.env("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "keystat", "config.yaml"), nil
	}
	return config.DefaultPath()
}

func expandUserPath(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", exitcode.New(exitcode.BadRequest, "cannot expand '~' without HOME", err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func (a *cliApp) loadConfig() (*config.File, string, error) {
	cfgPath, err := a.resolveConfigPath()
	if err != nil {
		return nil, "", err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, "", err
	}
	return cfg, cfgPath, nil
}

func (a *cliApp) readPasswordFromStdin() (string, error) {
	if a.stdinPassRead {
		return a.stdinPass, nil
	}
	if a.rt.stdin == nil {
		return "", exitcode.New(exitcode.BadRequest, "stdin unavailable for --password-stdin", nil)
	}
	line, err := bufio.NewReader(a.rt.stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", exitcode.New(exitcode.BadRequest, "read password from stdin", err)
	}
	pass := strings.TrimRight(line, "\r\n")
	if pass == "" {
		return "", exitcode.New(exitcode.BadRequest, "no password provided on stdin", nil)
	}
	a.stdinPassRead = true
	a.stdinPass = pass
	return pass, nil
}

func (a *cliApp) buildOverrides() (config.Overrides, error) {
	pf := a.root.PersistentFlags()
	passChanged := pf.Changed("password")
	if passChanged && a.flags.passwordStdin {
		return config.Overrides{}, exitcode.New(exitcode.BadRequest, "--password and --password-stdin cannot be used together", nil)
	}

	password := a.flags.password
	hasPassword := passChanged
	if a.flags.passwordStdin {
		p, err := a.readPasswordFromStdin()
		if err != nil {
			return config.Overrides{}, err
		}
		password = p
		hasPassword = true
	}

	return config.Overrides{
		ProfileName:    a.flags.profile,
		URL:            a.flags.url,
		Host:           a.flags.host,
		Port:           a.flags.port,
		User:           a.flags.user,
		Password:       password,
		HasPassword:    hasPassword,
		DB:             a.flags.db,
		HasDB:          pf.Changed("db"),
		TLS:            a.flags.tls,
		HasTLS:         pf.Changed("tls"),
		CACert:         a.flags.cacert,
		Cert:           a.flags.cert,
		Key:            a.flags.key,
		ServerName:     a.flags.sni,
		Insecure:       a.flags.insecure,
		HasInsecure:    pf.Changed("insecure"),
		Cluster:        a.flags.cluster,
		HasCluster:     pf.Changed("cluster"),
		SentinelMaster: a.flags.sentinelMaster,
		AWSIAM:         a.flags.awsIAM,
		HasAWSIAM:      pf.Changed("aws-iam"),
		AWSRegion:      a.flags.awsRegion,
		AWSCacheName:   a.flags.awsCacheName,
		AWSUser:        a.flags.awsUser,
		AWSProfile:     a.flags.awsProfile,
		AWSService:     a.flags.awsService,
		Timeout:        a.flags.timeout,
		AllowWrite:     a.flags.allowWrite,
	}, nil
}

func (a *cliApp) newClient() (*client.Client, *config.ResolvedTarget, string, error) {
	cfg, cfgPath, err := a.loadConfig()
	if err != nil {
		return nil, nil, "", err
	}
	ov, err := a.buildOverrides()
	if err != nil {
		return nil, nil, "", err
	}
	target, err := config.ResolveWithLookup(cfg, ov, a.rt.lookupEnv)
	if err != nil {
		return nil, nil, "", err
	}
	c, err := client.New(target)
	if err != nil {
		return nil, nil, "", err
	}
	return c, target, cfgPath, nil
}

func wrapArgs(fn cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := fn(cmd, args); err != nil {
			return exitcode.New(exitcode.BadRequest, err.Error(), nil)
		}
		return nil
	}
}

func noArgs() cobra.PositionalArgs       { return wrapArgs(cobra.NoArgs) }
func exactOneArg() cobra.PositionalArgs  { return wrapArgs(cobra.ExactArgs(1)) }
func maxArgs(n int) cobra.PositionalArgs { return wrapArgs(cobra.MaximumNArgs(n)) }
func minArgs(n int) cobra.PositionalArgs { return wrapArgs(cobra.MinimumNArgs(n)) }
func rangeArgs(lo, hi int) cobra.PositionalArgs {
	return wrapArgs(cobra.RangeArgs(lo, hi))
}

func validateSortBy(sortBy string) error {
	switch strings.ToLower(strings.TrimSpace(sortBy)) {
	case "mem", "keys", "nottl", "idle":
		return nil
	default:
		return exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid --sort value %q (expected mem, keys, nottl, or idle)", sortBy), nil)
	}
}

func mergePatternArg(args []string, flagPattern string) (string, error) {
	flagPattern = strings.TrimSpace(flagPattern)
	if len(args) == 0 {
		return flagPattern, nil
	}
	pos := strings.TrimSpace(args[0])
	if len(args) == 1 && isTargetURLArg(pos) {
		safeRedactedURL := redact.SanitizeInline(redact.RedactURL(pos))
		return "", exitcode.New(
			exitcode.BadRequest,
			fmt.Sprintf("positional argument %q looks like a connection URL; pass -u %s to set the target (or --pattern %q to filter keys)", safeRedactedURL, safeRedactedURL, safeRedactedURL),
			nil,
		)
	}
	if flagPattern != "" && pos != "" && flagPattern != pos {
		return "", exitcode.New(exitcode.BadRequest, "conflicting positional pattern and --pattern flag", nil)
	}
	if pos != "" {
		return pos, nil
	}
	return flagPattern, nil
}
