package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/rdb"
	"github.com/GBerghoff/keystat/internal/scan"
	"github.com/GBerghoff/keystat/internal/ui"
)

func TestStatAndHotKeysHelpAndValidation(t *testing.T) {
	env := newTestEnv(t)

	// stat --help
	code, out, errOut := env.run("stat", "--help")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("stat --help failed: code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"--samples", "--interval", "Sample real-time throughput"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stat --help missing %q:\n%s", want, out)
		}
	}

	// hotkeys --help
	code, out, errOut = env.run("hotkeys", "--help")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("hotkeys --help failed: code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"--pattern", "--sample", "--top", "--prefer-replica", "Find hot keys"} {
		if !strings.Contains(out, want) {
			t.Fatalf("hotkeys --help missing %q:\n%s", want, out)
		}
	}

	// Validation & mutual-exclusion errors.
	for _, args := range [][]string{
		{"stat", "--samples", "1"},
		{"stat", "--interval", "0s"},
		{"stat", "--json", "--text"},
		{"stat", "extra-arg"},
		{"hotkeys", "a:*", "--pattern", "b:*"},
		{"hotkeys", "--sample", "-1"},
		{"hotkeys", "--top", "-1"},
		{"hotkeys", "--json", "--short"},
		{"hotkeys", "a:*", "b:*"},
	} {
		code, _, _ = env.run(args...)
		if code != exitcode.BadRequest {
			t.Fatalf("expected BadRequest (%d) for %v, got %d", exitcode.BadRequest, args, code)
		}
	}
}

func TestStatAndHotKeysExecutionModes(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{})

	// stat JSON, compact, short, text.
	code, out, errOut := env.run("--url", srv.url(), "stat", "--samples", "2", "--interval", "10ms")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("stat JSON failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var statRep client.StatReport
	if err := json.Unmarshal([]byte(out), &statRep); err != nil {
		t.Fatalf("invalid stat JSON: %v\n%s", err, out)
	}

	code, out, errOut = env.run("--url", srv.url(), "stat", "--samples", "2", "--interval", "10ms", "--compact")
	if code != exitcode.OK || errOut != "" || strings.Count(out, "\n") != 1 {
		t.Fatalf("stat --compact failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "stat", "--samples", "2", "--interval", "10ms", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "STAT") {
		t.Fatalf("stat --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "stat", "--samples", "2", "--interval", "10ms", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "STAT") {
		t.Fatalf("stat --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}

	// hotkeys JSON, compact, short, text (positional and --pattern).
	code, out, errOut = env.run("--url", srv.url(), "hotkeys", "cache:*", "--sample", "100", "--top", "5")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("hotkeys JSON failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var hotRep client.HotKeysReport
	if err := json.Unmarshal([]byte(out), &hotRep); err != nil {
		t.Fatalf("invalid hotkeys JSON: %v\n%s", err, out)
	}

	code, out, errOut = env.run("--url", srv.url(), "hotkeys", "--pattern", "cache:*", "--compact")
	if code != exitcode.OK || errOut != "" || strings.Count(out, "\n") != 1 {
		t.Fatalf("hotkeys --compact failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "hotkeys", "--short")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "HOTKEYS") {
		t.Fatalf("hotkeys --short failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	code, out, errOut = env.run("--url", srv.url(), "hotkeys", "--text")
	if code != exitcode.OK || errOut != "" || !strings.Contains(out, "HOTKEYS") {
		t.Fatalf("hotkeys --text failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
}

func TestTopKeysFlagOnPrefixesAndRDB(t *testing.T) {
	env := newTestEnv(t)
	srv := startStandardMock(t, mockBehavior{})

	// Hook scan.Run to inspect TopKeysN propagation on prefixes.
	origScan := runPrefixScan
	t.Cleanup(func() { runPrefixScan = origScan })
	var gotScanOpts scan.Options
	runPrefixScan = func(ctx context.Context, c *client.Client, opts scan.Options) (*model.PrefixReport, error) {
		gotScanOpts = opts
		return origScan(ctx, c, opts)
	}

	code, _, errOut := env.run("--url", srv.url(), "prefixes", "--top-keys", "0")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("prefixes --top-keys 0 failed: code=%d stderr=%q", code, errOut)
	}
	if gotScanOpts.TopKeysN != -1 {
		t.Fatalf("prefixes --top-keys 0 passed TopKeysN=%d, want -1", gotScanOpts.TopKeysN)
	}

	code, _, errOut = env.run("--url", srv.url(), "prefixes", "--top-keys", "5")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("prefixes --top-keys 5 failed: code=%d stderr=%q", code, errOut)
	}
	if gotScanOpts.TopKeysN != 5 {
		t.Fatalf("prefixes --top-keys 5 passed TopKeysN=%d, want 5", gotScanOpts.TopKeysN)
	}

	code, _, errOut = env.run("--url", srv.url(), "prefixes", "--top-keys", "-1")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "--top-keys") {
		t.Fatalf("expected BadRequest for prefixes --top-keys -1, got code=%d stderr=%q", code, errOut)
	}

	// Hook analyzeRDBFile to inspect TopKeysN propagation on rdb.
	rdbFile := writeSyntheticRDB(t)
	origRDB := analyzeRDBFile
	t.Cleanup(func() { analyzeRDBFile = origRDB })
	var gotRDBOpts rdb.Options
	analyzeRDBFile = func(path string, opts rdb.Options) (*model.PrefixReport, error) {
		gotRDBOpts = opts
		return origRDB(path, opts)
	}

	code, _, errOut = env.run("rdb", rdbFile, "--top-keys", "5")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("rdb --top-keys 5 failed: code=%d stderr=%q", code, errOut)
	}
	if gotRDBOpts.TopKeysN != 5 {
		t.Fatalf("rdb --top-keys 5 passed TopKeysN=%d, want 5", gotRDBOpts.TopKeysN)
	}

	code, _, errOut = env.run("rdb", rdbFile, "--top-keys", "0")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("rdb --top-keys 0 failed: code=%d stderr=%q", code, errOut)
	}
	if gotRDBOpts.TopKeysN != -1 {
		t.Fatalf("rdb --top-keys 0 passed TopKeysN=%d, want -1", gotRDBOpts.TopKeysN)
	}

	code, _, errOut = env.run("rdb", rdbFile, "--top-keys", "-2")
	if code != exitcode.BadRequest || !strings.Contains(errOut, "--top-keys") {
		t.Fatalf("expected BadRequest for rdb --top-keys -2, got code=%d stderr=%q", code, errOut)
	}
}

func TestPositionalURLsAuthHintsAndProfileFlags(t *testing.T) {
	srv := startStandardMock(t, mockBehavior{})

	t.Run("prefer_replica_defaults", func(t *testing.T) {
		root := newRootCmd(&cliRuntime{})
		hkCmd, _, _ := root.Find([]string{"hotkeys"})
		if def := hkCmd.Flags().Lookup("prefer-replica").DefValue; def != "false" {
			t.Fatalf("hotkeys --prefer-replica default = %q, want \"false\"", def)
		}
		pfxCmd, _, _ := root.Find([]string{"prefixes"})
		if def := pfxCmd.Flags().Lookup("prefer-replica").DefValue; def != "true" {
			t.Fatalf("prefixes --prefer-replica default = %q, want \"true\"", def)
		}
	})

	t.Run("positional_url_args", func(t *testing.T) {
		env := newTestEnv(t)
		for _, args := range [][]string{
			{"doctor", srv.url(), "--short"},
			{"stat", srv.url(), "--samples", "2", "--interval", "10ms", "--short"},
			{"nodes", srv.url(), "--short"},
			{"slowlog", srv.url(), "--short"},
			{"clients", srv.url(), "--short"},
		} {
			code, out, errOut := env.run(args...)
			if code != exitcode.OK || errOut != "" || strings.TrimSpace(out) == "" {
				t.Fatalf("positional URL failed for %v: code=%d stderr=%q out=%q", args, code, errOut, out)
			}
		}

		origHook := launchTUI
		t.Cleanup(func() { launchTUI = origHook })
		var gotTarget string
		launchTUI = func(c *client.Client, _ ui.Styles, _, _ string) error {
			gotTarget = c.DisplayTarget()
			return nil
		}
		env.ttyIn = true
		env.ttyOut = true
		code, _, errOut := env.run(srv.url())
		if code != exitcode.OK || errOut != "" || gotTarget != srv.url() {
			t.Fatalf("root positional URL TUI launch failed: code=%d stderr=%q target=%q want=%q", code, errOut, gotTarget, srv.url())
		}
		env.ttyIn = false
		env.ttyOut = false

		// Passing both -u and a positional URL on doctor fails with BadRequest.
		code, _, _ = env.run("-u", srv.url(), "doctor", srv.url())
		if code != exitcode.BadRequest {
			t.Fatalf("expected BadRequest when passing both -u and positional URL, got %d", code)
		}
	})

	t.Run("redis_cli_auth_flag_hint", func(t *testing.T) {
		env := newTestEnv(t)
		for _, args := range [][]string{
			{"-a", "mysecret", "doctor"},
			{"doctor", "-a", "mysecret"},
			{"-amysecret", "nodes"},
		} {
			code, _, errOut := env.run(args...)
			if code != exitcode.BadRequest || !strings.Contains(errOut, "--password-stdin") || !strings.Contains(errOut, "REDISCLI_AUTH") {
				t.Fatalf("expected -a auth hint for %v, got code=%d stderr=%q", args, code, errOut)
			}
		}
	})

	t.Run("pattern_flag_prefixes_and_streams", func(t *testing.T) {
		env := newTestEnv(t)
		code, _, errOut := env.run("-u", srv.url(), "prefixes", "--pattern", "cache:*", "--short")
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("prefixes --pattern failed: code=%d stderr=%q", code, errOut)
		}
		code, _, errOut = env.run("-u", srv.url(), "streams", "--pattern", "events:*", "--short")
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("streams --pattern failed: code=%d stderr=%q", code, errOut)
		}
	})

	t.Run("profile_add_pre_flags", func(t *testing.T) {
		env := newTestEnv(t)
		code, _, errOut := env.run(
			"--cluster", "--aws-iam", "--aws-region", "us-west-2",
			"--aws-cache-name", "my-memdb", "--aws-user", "iam-user",
			"--aws-profile", "aws-prod", "--aws-service", "memorydb",
			"--user", "acl-user", "--sni", "sni.local",
			"--cacert", "/ca.pem", "--cert", "/c.pem", "--key", "/k.pem",
			"-k", "--tls", "-n", "3",
			"profile", "add", "pre-flags", "valkeys://clustercfg.my-memdb.memorydb.us-west-2.amazonaws.com:6379",
			"--password-env", "MEMDB_PASS",
		)
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("profile add with pre-flags failed: code=%d stderr=%q", code, errOut)
		}
		cfg, err := config.Load(env.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		pf := cfg.Profiles["pre-flags"]
		if !pf.Cluster || !pf.AWSIAM || pf.AWSRegion != "us-west-2" || pf.AWSCacheName != "my-memdb" ||
			pf.AWSUser != "iam-user" || pf.AWSProfile != "aws-prod" || pf.AWSService != "memorydb" ||
			pf.User != "acl-user" || pf.ServerName != "sni.local" || pf.CACert != "/ca.pem" ||
			pf.Cert != "/c.pem" || pf.Key != "/k.pem" || !pf.Insecure || !pf.TLS || pf.DB != 3 {
			t.Fatalf("profile add dropped persistent flags passed before subcommand: %+v", pf)
		}
		code, out, errOut := env.run("profile", "show", "pre-flags", "--text")
		if code != exitcode.OK || errOut != "" || !strings.Contains(out, "AWSService:") || !strings.Contains(out, "memorydb") {
			t.Fatalf("profile show missing AWSService: code=%d stderr=%q out=%q", code, errOut, out)
		}
	})

	t.Run("offline_help_hides_network_flags", func(t *testing.T) {
		env := newTestEnv(t)
		code, rdbHelp, errOut := env.run("rdb", "--help")
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("rdb --help failed: code=%d stderr=%q", code, errOut)
		}
		for _, hidden := range []string{"--aws-iam", "--aws-service", "--sentinel-master", "--cacert", "--allow-write", "--url"} {
			if strings.Contains(rdbHelp, hidden) {
				t.Errorf("rdb --help should hide offline-irrelevant flag %s:\n%s", hidden, rdbHelp)
			}
		}
		for _, kept := range []string{"--pattern", "--top-keys", "--json", "--text", "--short"} {
			if !strings.Contains(rdbHelp, kept) {
				t.Errorf("rdb --help missing expected flag %s:\n%s", kept, rdbHelp)
			}
		}

		code, compHelp, errOut := env.run("completion", "--help")
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("completion --help failed: code=%d stderr=%q", code, errOut)
		}
		for _, hidden := range []string{"--aws-iam", "--tls", "--url", "--host", "--json"} {
			if strings.Contains(compHelp, hidden) {
				t.Errorf("completion --help should hide irrelevant flag %s:\n%s", hidden, compHelp)
			}
		}

		// Confirm doctor --help still shows inherited network/TLS/AWS flags (no persistent mutation).
		code, docHelp, errOut := env.run("doctor", "--help")
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("doctor --help failed: code=%d stderr=%q", code, errOut)
		}
		for _, want := range []string{"--url", "--aws-iam", "--aws-service", "--tls"} {
			if !strings.Contains(docHelp, want) {
				t.Errorf("doctor --help missing inherited flag %s:\n%s", want, docHelp)
			}
		}
	})
}

func TestPositionalURLGuardOnPatternAndRDBCommands(t *testing.T) {
	env := newTestEnv(t)

	for _, args := range [][]string{
		{"prefixes", "valkey://alice:supersecret@127.0.0.1:6380"},
		{"hotkeys", "redis://:topsecret@127.0.0.1:6380"},
		{"streams", "valkeys://bob:pw12345@cache.internal:6379"},
		{"prefixes", "unix:///tmp/valkey.sock"},
	} {
		code, _, errOut := env.run(args...)
		if code != exitcode.BadRequest {
			t.Fatalf("expected BadRequest for %v, got code=%d stderr=%q", args, code, errOut)
		}
		if !strings.Contains(errOut, "looks like a connection URL") || !strings.Contains(errOut, "pass -u ") || !strings.Contains(errOut, "--pattern") {
			t.Fatalf("expected actionable URL hint for %v, got stderr=%q", args, errOut)
		}
		for _, secret := range []string{"supersecret", "topsecret", "pw12345"} {
			if strings.Contains(errOut, secret) {
				t.Fatalf("positional URL error leaked cleartext password %q in %q", secret, errOut)
			}
		}
	}

	// Explicit --pattern allows matching literal URL-like key prefixes when -u sets the target.
	srv := startStandardMock(t, mockBehavior{})
	code, _, errOut := env.run("-u", srv.url(), "prefixes", "--pattern", "redis://*", "--short")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("prefixes --pattern 'redis://*' with -u failed: code=%d stderr=%q", code, errOut)
	}

	// rdb rejects connection URLs with clear offline guidance.
	code, _, errOut = env.run("rdb", "valkey://127.0.0.1:6379")
	if code != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for rdb URL arg, got code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(errOut, "offline .rdb/.rdb.gz file or '-' for stdin") || !strings.Contains(errOut, "keystat prefixes -u <url>") {
		t.Fatalf("unexpected rdb URL error: %q", errOut)
	}

	// rdb --help documents <file|->, .rdb, .rdb.gz, and stdin.
	code, helpOut, errOut := env.run("rdb", "--help")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("rdb --help failed: code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"rdb <file|->", ".rdb", ".rdb.gz", "stdin"} {
		if !strings.Contains(helpOut, want) {
			t.Fatalf("rdb --help missing %q:\n%s", want, helpOut)
		}
	}

	// rdb '-' streams from stdin.
	rdbBytes, err := os.ReadFile(writeSyntheticRDB(t))
	if err != nil {
		t.Fatalf("read synthetic rdb: %v", err)
	}
	env.stdin = string(rdbBytes)
	code, out, errOut := env.run("rdb", "-")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("rdb - from stdin failed: code=%d stderr=%q out=%q", code, errOut, out)
	}
	var rdbRep model.PrefixReport
	if err := json.Unmarshal([]byte(out), &rdbRep); err != nil || rdbRep.TotalDBKeys != 2 || rdbRep.Target != "stdin" {
		t.Fatalf("unexpected rdb stdin report: err=%v rep=%+v", err, rdbRep)
	}
}

func TestSlowlogSinglePassTopologyAndDiffTLSEnvIsolation(t *testing.T) {
	t.Run("slowlog_discovers_topology_once", func(t *testing.T) {
		var infoCalls atomic.Int32
		srv := startMockServer(t, func(args []string, authed *bool) string {
			cmd := strings.ToUpper(args[0])
			switch cmd {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				infoCalls.Add(1)
				return bulk("valkey_version:8.0.2\r\nredis_mode:standalone\r\nrole:master\r\n")
			case "SLOWLOG":
				return arr(arr(":1\r\n", ":1700000000\r\n", ":12000\r\n", strArr("GET", "k1"), bulk("127.0.0.1:44444"), bulk("app")))
			case "LATENCY":
				return arr(arr(bulk("command"), ":1700000000\r\n", ":10\r\n", ":25\r\n"))
			default:
				return "+OK\r\n"
			}
		})

		env := newTestEnv(t)
		code, out, errOut := env.run("-u", srv.url(), "slowlog")
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("slowlog failed: code=%d stderr=%q out=%q", code, errOut, out)
		}
		if got := infoCalls.Load(); got != 1 {
			t.Fatalf("expected single DiscoverTopology INFO probe in slowlog, got %d INFO calls", got)
		}
	})

	t.Run("diff_strips_ambient_tls_and_insecure_env_vars", func(t *testing.T) {
		srv := startStandardMock(t, mockBehavior{})
		env := newTestEnv(t)
		for _, k := range []string{
			"KEYSTAT_TLS", "REDIS_TLS", "VALKEY_TLS",
			"KEYSTAT_INSECURE", "REDIS_INSECURE", "VALKEY_INSECURE",
		} {
			env.envMap[k] = "true"
		}
		for _, k := range []string{
			"KEYSTAT_CACERT", "REDIS_CACERT", "VALKEY_CACERT",
			"KEYSTAT_CERT", "REDIS_CERT", "VALKEY_CERT",
			"KEYSTAT_KEY", "REDIS_KEY", "VALKEY_KEY",
		} {
			env.envMap[k] = "/nonexistent/cert.pem"
		}
		for _, k := range []string{"KEYSTAT_SNI", "REDIS_SNI", "VALKEY_SNI"} {
			env.envMap[k] = "wrong.sni.internal"
		}

		code, out, errOut := env.run("diff", srv.url(), srv.url())
		if code != exitcode.OK || errOut != "" {
			t.Fatalf("diff failed because ambient TLS env leaked onto plaintext ad-hoc URLs: code=%d stderr=%q out=%q", code, errOut, out)
		}
	})
}
