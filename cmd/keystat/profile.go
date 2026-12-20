package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/render"
	"github.com/GBerghoff/keystat/internal/ui"
)

func newProfileCmd(app *cliApp) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "List, inspect, add, switch, or remove saved connection profiles",
		Args:  noArgs(),
		RunE: func(_ *cobra.Command, _ []string) error {
			return runProfileList(app)
		},
	}

	cmd.AddCommand(
		newProfileListCmd(app),
		newProfileShowCmd(app),
		newProfileAddCmd(app),
		newProfileUseCmd(app),
		newProfileRmCmd(app),
	)
	return cmd
}

func newProfileListCmd(app *cliApp) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List saved connection profiles",
		Args:  noArgs(),
		RunE: func(_ *cobra.Command, _ []string) error {
			return runProfileList(app)
		},
	}
}

func runProfileList(app *cliApp) error {
	mode, err := app.outputMode()
	if err != nil {
		return err
	}
	cfg, _, err := app.loadConfig()
	if err != nil {
		return err
	}
	redacted := redactedConfigFile(cfg)
	return app.writeOutput(
		mode,
		redacted,
		func(st ui.Styles) string { return render.ProfilesText(cfg, st) },
		func(st ui.Styles) string { return render.ProfilesText(cfg, st) },
	)
}

func redactedConfigFile(cfg *config.File) *config.File {
	out := &config.File{
		Profiles: make(map[string]config.Profile),
	}
	if cfg == nil {
		return out
	}
	out.ActiveProfile = cfg.ActiveProfile
	for name, p := range cfg.Profiles {
		out.Profiles[name] = p.Redacted()
	}
	return out
}

type profileShowOutput struct {
	Name    string         `json:"name"`
	Active  bool           `json:"active"`
	Profile config.Profile `json:"profile"`
}

func newProfileShowCmd(app *cliApp) *cobra.Command {
	return &cobra.Command{
		Use:               "show [name]",
		Short:             "Show details for a saved profile (defaults to active profile)",
		Args:              maxArgs(1),
		ValidArgsFunction: app.completeSingleProfileArg,
		RunE: func(_ *cobra.Command, args []string) error {
			mode, err := app.outputMode()
			if err != nil {
				return err
			}
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			name := ""
			if len(args) == 1 {
				name = strings.TrimSpace(args[0])
			} else {
				name = strings.TrimSpace(cfg.ActiveProfile)
			}
			if name == "" {
				return exitcode.New(exitcode.BadRequest, "no profile name specified and no active profile set", nil)
			}
			prof, ok := cfg.Profiles[name]
			if !ok {
				return exitcode.New(exitcode.BadRequest, fmt.Sprintf("profile %q not found", name), nil)
			}
			displayProf := prof.Redacted()
			if displayProf.DB == 0 {
				displayProf.DB = prof.EffectiveDB()
			}
			out := profileShowOutput{
				Name:    name,
				Active:  name == cfg.ActiveProfile,
				Profile: displayProf,
			}
			return app.writeOutput(
				mode,
				out,
				func(st ui.Styles) string { return formatProfileShowText(out, st) },
				func(st ui.Styles) string { return formatProfileShowText(out, st) },
			)
		},
	}
}

func formatProfileShowText(out profileShowOutput, st ui.Styles) string {
	p := out.Profile
	var b strings.Builder

	writeRow := func(label, val string) {
		fmt.Fprintf(&b, "%s %s\n", st.Section.Render(render.PadRight(label+":", 16)), val)
	}

	nameVal := st.Key.Render(redact.SanitizeInline(out.Name))
	if out.Active {
		nameVal += " " + st.Pass.Render("[active]")
	}
	writeRow("Name", nameVal)
	writeRow("URL", st.Value.Render(redact.SanitizeInline(p.URL)))
	writeRow("DB", st.Value.Render(strconv.Itoa(p.DB)))
	if p.User != "" {
		writeRow("User", st.Value.Render(redact.SanitizeInline(p.User)))
	}
	if p.Password != "" {
		writeRow("Password", st.Dim.Render(p.Password))
	}
	if p.PasswordEnv != "" {
		writeRow("PasswordEnv", st.Value.Render(redact.SanitizeInline(p.PasswordEnv)))
	}
	if p.Cluster {
		writeRow("Cluster", st.Bool.Render("true"))
	}
	if p.SentinelMaster != "" {
		writeRow("SentinelMaster", st.Value.Render(redact.SanitizeInline(p.SentinelMaster)))
	}
	if p.TLS {
		writeRow("TLS", st.Bool.Render("true"))
	}
	if p.CACert != "" {
		writeRow("CACert", st.Value.Render(redact.SanitizeInline(p.CACert)))
	}
	if p.Cert != "" {
		writeRow("Cert", st.Value.Render(redact.SanitizeInline(p.Cert)))
	}
	if p.Key != "" {
		writeRow("Key", st.Value.Render(redact.SanitizeInline(p.Key)))
	}
	if p.ServerName != "" {
		writeRow("SNI", st.Value.Render(redact.SanitizeInline(p.ServerName)))
	}
	if p.Insecure {
		writeRow("Insecure", st.Warn.Render("true"))
	}
	if p.AWSIAM {
		writeRow("AWSIAM", st.Bool.Render("true"))
	}
	if p.AWSRegion != "" {
		writeRow("AWSRegion", st.Value.Render(redact.SanitizeInline(p.AWSRegion)))
	}
	if p.AWSCacheName != "" {
		writeRow("AWSCacheName", st.Value.Render(redact.SanitizeInline(p.AWSCacheName)))
	}
	if p.AWSUser != "" {
		writeRow("AWSUser", st.Value.Render(redact.SanitizeInline(p.AWSUser)))
	}
	if p.AWSProfile != "" {
		writeRow("AWSProfile", st.Value.Render(redact.SanitizeInline(p.AWSProfile)))
	}
	if p.AWSService != "" {
		writeRow("AWSService", st.Value.Render(redact.SanitizeInline(p.AWSService)))
	}
	return b.String()
}

type profileActionOutput struct {
	Action        string `json:"action"`
	Name          string `json:"name"`
	ActiveProfile string `json:"active_profile,omitempty"`
}

func newProfileAddCmd(app *cliApp) *cobra.Command {
	var (
		passwordEnv string
		useFlag     bool
	)

	cmd := &cobra.Command{
		Use:   "add <name> [url]",
		Short: "Save or update a connection profile",
		Args:  rangeArgs(1, 2),
		RunE: func(_ *cobra.Command, args []string) error {
			mode, err := app.outputMode()
			if err != nil {
				return err
			}
			pf := app.root.PersistentFlags()
			if app.flags.password != "" || app.flags.passwordStdin || pf.Changed("password") {
				return exitcode.New(exitcode.BadRequest, "refusing to store plaintext --password in config.yaml; pass --password-env <ENV_VAR> instead", nil)
			}
			name := strings.TrimSpace(args[0])
			if app.flags.db < 0 {
				return exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid database index %d", app.flags.db), nil)
			}
			rawURL, err := resolveProfileAddURL(app, args, app.flags.tls, app.flags.db)
			if err != nil {
				return err
			}

			prof := config.Profile{
				URL:            rawURL,
				User:           strings.TrimSpace(app.flags.user),
				PasswordEnv:    strings.TrimSpace(passwordEnv),
				DB:             app.flags.db,
				TLS:            app.flags.tls,
				CACert:         strings.TrimSpace(app.flags.cacert),
				Cert:           strings.TrimSpace(app.flags.cert),
				Key:            strings.TrimSpace(app.flags.key),
				ServerName:     strings.TrimSpace(app.flags.sni),
				Insecure:       app.flags.insecure,
				Cluster:        app.flags.cluster,
				SentinelMaster: strings.TrimSpace(app.flags.sentinelMaster),
				AWSIAM:         app.flags.awsIAM,
				AWSRegion:      strings.TrimSpace(app.flags.awsRegion),
				AWSCacheName:   strings.TrimSpace(app.flags.awsCacheName),
				AWSUser:        strings.TrimSpace(app.flags.awsUser),
				AWSProfile:     strings.TrimSpace(app.flags.awsProfile),
				AWSService:     strings.TrimSpace(app.flags.awsService),
			}
			if err := config.ValidateNewProfile(name, prof); err != nil {
				return err
			}

			cfg, cfgPath, err := app.loadConfig()
			if err != nil {
				return err
			}
			if cfg.Profiles == nil {
				cfg.Profiles = map[string]config.Profile{}
			}
			cfg.Profiles[name] = prof
			if useFlag || (cfg.ActiveProfile == "" && len(cfg.Profiles) == 1) {
				cfg.ActiveProfile = name
			}
			if err := config.Save(cfgPath, cfg); err != nil {
				return err
			}

			out := profileActionOutput{
				Action:        "saved",
				Name:          name,
				ActiveProfile: cfg.ActiveProfile,
			}
			return app.writeOutput(
				mode,
				out,
				func(st ui.Styles) string { return formatProfileActionText(out, st) },
				func(st ui.Styles) string { return formatProfileActionText(out, st) },
			)
		},
	}

	f := cmd.Flags()
	f.StringVar(&passwordEnv, "password-env", "", "Environment variable name storing the password")
	f.BoolVar(&useFlag, "use", false, "Set this profile as the active profile")
	return cmd
}

func resolveProfileAddURL(app *cliApp, args []string, useTLS bool, db int) (string, error) {
	rawURL := strings.TrimSpace(app.flags.url)
	if len(args) == 2 {
		posURL := strings.TrimSpace(args[1])
		if rawURL != "" && posURL != "" && rawURL != posURL {
			return "", exitcode.New(exitcode.BadRequest, "conflicting positional url and --url flag", nil)
		}
		if posURL != "" {
			rawURL = posURL
		}
	}
	if rawURL != "" {
		return rawURL, nil
	}
	pf := app.root.PersistentFlags()
	host := strings.TrimSpace(app.flags.host)
	hasHostPort := host != "" || app.flags.port != 0 || pf.Changed("host") || pf.Changed("port")
	if !hasHostPort {
		return "", exitcode.New(exitcode.BadRequest, "profile URL is required (pass positional [url], --url, or --host/--port)", nil)
	}
	if pf.Changed("port") && (app.flags.port <= 0 || app.flags.port > 65535) {
		return "", exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid port %d", app.flags.port), nil)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	port := app.flags.port
	if port == 0 {
		port = 6379
	}
	scheme := "redis"
	if useTLS {
		scheme = "rediss"
	}
	hostPort := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	if db > 0 {
		return fmt.Sprintf("%s://%s/%d", scheme, hostPort, db), nil
	}
	return fmt.Sprintf("%s://%s", scheme, hostPort), nil
}

func newProfileUseCmd(app *cliApp) *cobra.Command {
	return &cobra.Command{
		Use:               "use <name>",
		Short:             "Set the active connection profile",
		Args:              exactOneArg(),
		ValidArgsFunction: app.completeSingleProfileArg,
		RunE: func(_ *cobra.Command, args []string) error {
			mode, err := app.outputMode()
			if err != nil {
				return err
			}
			name := strings.TrimSpace(args[0])
			cfg, cfgPath, err := app.loadConfig()
			if err != nil {
				return err
			}
			if _, ok := cfg.Profiles[name]; !ok {
				return exitcode.New(exitcode.BadRequest, fmt.Sprintf("profile %q not found", name), nil)
			}
			cfg.ActiveProfile = name
			if err := config.Save(cfgPath, cfg); err != nil {
				return err
			}
			out := profileActionOutput{
				Action:        "active",
				Name:          name,
				ActiveProfile: cfg.ActiveProfile,
			}
			return app.writeOutput(
				mode,
				out,
				func(st ui.Styles) string { return formatProfileActionText(out, st) },
				func(st ui.Styles) string { return formatProfileActionText(out, st) },
			)
		},
	}
}

func newProfileRmCmd(app *cliApp) *cobra.Command {
	return &cobra.Command{
		Use:               "rm <name>",
		Aliases:           []string{"remove", "delete"},
		Short:             "Remove a saved connection profile",
		Args:              exactOneArg(),
		ValidArgsFunction: app.completeSingleProfileArg,
		RunE: func(_ *cobra.Command, args []string) error {
			mode, err := app.outputMode()
			if err != nil {
				return err
			}
			name := strings.TrimSpace(args[0])
			cfg, cfgPath, err := app.loadConfig()
			if err != nil {
				return err
			}
			if _, ok := cfg.Profiles[name]; !ok {
				return exitcode.New(exitcode.BadRequest, fmt.Sprintf("profile %q not found", name), nil)
			}
			delete(cfg.Profiles, name)
			if cfg.ActiveProfile == name {
				cfg.ActiveProfile = ""
			}
			if err := config.Save(cfgPath, cfg); err != nil {
				return err
			}
			out := profileActionOutput{
				Action:        "removed",
				Name:          name,
				ActiveProfile: cfg.ActiveProfile,
			}
			return app.writeOutput(
				mode,
				out,
				func(st ui.Styles) string { return formatProfileActionText(out, st) },
				func(st ui.Styles) string { return formatProfileActionText(out, st) },
			)
		},
	}
}

func formatProfileActionText(out profileActionOutput, st ui.Styles) string {
	cleanName := redact.SanitizeInline(out.Name)
	switch out.Action {
	case "saved":
		suffix := ""
		if out.ActiveProfile == out.Name {
			suffix = " " + st.Pass.Render("(active)")
		}
		return fmt.Sprintf("Saved profile %s%s\n", st.Key.Render(cleanName), suffix)
	case "active":
		return fmt.Sprintf("Active profile set to %s\n", st.Pass.Render(cleanName))
	case "removed":
		return fmt.Sprintf("Removed profile %s\n", st.Key.Render(cleanName))
	default:
		return fmt.Sprintf("%s %s\n", out.Action, cleanName)
	}
}
