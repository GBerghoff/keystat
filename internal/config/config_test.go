package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseEndpointAndResolveIsolation(t *testing.T) {
	ep, err := ParseEndpoint("valkeys://appuser:topsecret@cache.internal:6380/2")
	if err != nil {
		t.Fatalf("ParseEndpoint error: %v", err)
	}
	if !ep.TLS || ep.Addr != "cache.internal:6380" || ep.User != "appuser" || ep.Password != "topsecret" || ep.DB != 2 {
		t.Fatalf("unexpected ParsedEndpoint: %+v", ep)
	}

	cfg := &File{
		ActiveProfile: "prod",
		Profiles: map[string]Profile{
			"prod": {
				URL:         "rediss://prod.cache.internal:6379",
				User:        "prod-admin",
				PasswordEnv: "PROD_SECRET_ENV",
				Insecure:    true,
			},
		},
	}
	env := map[string]string{
		"PROD_SECRET_ENV": "prod-pass-123",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	// Default resolves active_profile.
	rProd, err := ResolveWithLookup(cfg, Overrides{}, lookup)
	if err != nil {
		t.Fatalf("ResolveWithLookup(prod) error: %v", err)
	}
	if rProd.Password != "prod-pass-123" || !rProd.Insecure || !rProd.TLS {
		t.Fatalf("expected prod profile credentials, got %+v", rProd)
	}

	// Overriding --url to a different origin without -P MUST NOT leak prod password or Insecure.
	rOther, err := ResolveWithLookup(cfg, Overrides{URL: "redis://staging.cache.internal:6379"}, lookup)
	if err != nil {
		t.Fatalf("ResolveWithLookup(other) error: %v", err)
	}
	if rOther.Password != "" || rOther.User != "" || rOther.Insecure || rOther.TLS {
		t.Fatalf("cross-origin leak from active_profile! got %+v", rOther)
	}
}

func TestSaveLoadSymlinkAndValidation(t *testing.T) {
	dir := t.TempDir()
	realCfg := filepath.Join(dir, "real-config.yaml")

	if err := ValidateNewProfile("bad", Profile{URL: "redis://:inlinepass@localhost:6379"}); err == nil {
		t.Fatal("expected ValidateNewProfile to reject inline URL password")
	}
	p := Profile{URL: "valkey://localhost:6379", PasswordEnv: "VALKEY_PASS"}
	if err := ValidateNewProfile("local", p); err != nil {
		t.Fatalf("ValidateNewProfile(local) error: %v", err)
	}

	f := &File{
		ActiveProfile: "local",
		Profiles:      map[string]Profile{"local": p},
	}
	if err := Save(realCfg, f); err != nil {
		t.Fatalf("Save error: %v", err)
	}
	loaded, err := Load(realCfg)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if loaded.ActiveProfile != "local" || loaded.Profiles["local"].PasswordEnv != "VALKEY_PASS" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	linkCfg := filepath.Join(dir, "symlink-config.yaml")
	if err := os.Symlink(realCfg, linkCfg); err == nil {
		loaded.ActiveProfile = "local"
		if err := Save(linkCfg, loaded); err != nil {
			t.Fatalf("Save via symlink error: %v", err)
		}
		fi, lErr := os.Lstat(linkCfg)
		if lErr != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected symlink preserved on Save, mode=%v err=%v", fi.Mode(), lErr)
		}
	}
}

func TestCrossOriginIsolationHardening(t *testing.T) {
	cfg := &File{
		ActiveProfile: "prod",
		Profiles: map[string]Profile{
			"prod": {
				URL:          "rediss://prod.cache.internal:6379",
				User:         "prod-admin",
				Password:     "inline-pw",
				PasswordEnv:  "PROD_SECRET_ENV",
				TLS:          true,
				Insecure:     true,
				Cert:         "/tmp/client.crt",
				Key:          "/tmp/client.key",
				AWSIAM:       true,
				AWSRegion:    "us-east-1",
				AWSCacheName: "prod-cache",
			},
			"tlsflag": {
				URL:         "redis://tlsflag.internal:6379",
				TLS:         true,
				PasswordEnv: "PROD_SECRET_ENV",
			},
		},
	}
	env := map[string]string{
		"PROD_SECRET_ENV": "prod-pass-123",
		"KEYSTAT_PROFILE": "prod",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	t.Run("env_profile_cross_origin_isolation", func(t *testing.T) {
		rEnvProf, err := ResolveWithLookup(cfg, Overrides{URL: "redis://other.internal:6379"}, lookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup(KEYSTAT_PROFILE + other --url) error: %v", err)
		}
		if rEnvProf.ProfileName != "" || rEnvProf.Password != "" || rEnvProf.Insecure || rEnvProf.Cert != "" || rEnvProf.Key != "" || rEnvProf.AWSIAM {
			t.Fatalf("KEYSTAT_PROFILE leaked across origin: %+v", rEnvProf)
		}
	})

	t.Run("explicit_profile_foreign_url_isolation", func(t *testing.T) {
		rExplicitOther, err := ResolveWithLookup(cfg, Overrides{
			ProfileName: "prod",
			URL:         "redis://other.internal:6379",
		}, lookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup(-P prod + other --url) error: %v", err)
		}
		if rExplicitOther.Password != "" || rExplicitOther.Insecure || rExplicitOther.Cert != "" || rExplicitOther.Key != "" || rExplicitOther.AWSIAM {
			t.Fatalf("explicit -P leaked credentials/insecure to foreign host: %+v", rExplicitOther)
		}
	})

	t.Run("plaintext_url_overrides_tls_profile", func(t *testing.T) {
		rPlainURL, err := ResolveWithLookup(cfg, Overrides{
			ProfileName: "tlsflag",
			URL:         "redis://tlsflag.internal:6379",
		}, lookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup(tlsflag plaintext --url) error: %v", err)
		}
		if rPlainURL.Password != "" {
			t.Fatalf("expected credentials stripped when plaintext URL overrides tls:true profile, got %+v", rPlainURL)
		}
	})

	t.Run("tls_downgrade_strips_credentials", func(t *testing.T) {
		rDowngrade, err := ResolveWithLookup(cfg, Overrides{
			ProfileName: "prod",
			URL:         "rediss://prod.cache.internal:6379",
			HasTLS:      true,
			TLS:         false,
		}, lookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup(--tls=false downgrade) error: %v", err)
		}
		if rDowngrade.Password != "" || rDowngrade.Insecure || rDowngrade.AWSIAM {
			t.Fatalf("TLS downgrade leaked credentials: %+v", rDowngrade)
		}

		rDowngradeNoURL, err := ResolveWithLookup(cfg, Overrides{
			HasTLS: true,
			TLS:    false,
		}, lookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup(--tls=false without URL) error: %v", err)
		}
		if rDowngradeNoURL.Password != "" || rDowngradeNoURL.Insecure || rDowngradeNoURL.AWSIAM {
			t.Fatalf("TLS downgrade without URL leaked credentials: %+v", rDowngradeNoURL)
		}
	})

	t.Run("same_origin_preserves_credentials", func(t *testing.T) {
		rSame, err := ResolveWithLookup(cfg, Overrides{
			ProfileName: "tlsflag",
			URL:         "redis://tlsflag.internal:6379",
			HasTLS:      true,
			TLS:         true,
		}, lookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup(same-origin tls) error: %v", err)
		}
		if rSame.Password != "prod-pass-123" || !rSame.TLS {
			t.Fatalf("same-origin override unexpectedly dropped credentials: %+v", rSame)
		}
	})
}

func TestDisplayURLSchemePreservationAndMissingPasswordEnv(t *testing.T) {
	emptyLookup := func(string) (string, bool) { return "", false }

	cases := []struct {
		name string
		ov   Overrides
		want string
	}{
		{"valkey_plain", Overrides{URL: "valkey://cache.internal:6379/2"}, "valkey://cache.internal:6379/2"},
		{"valkeys_tls", Overrides{URL: "valkeys://cache.internal:6380"}, "valkeys://cache.internal:6380"},
		{"valkey_upgrade_tls", Overrides{URL: "valkey://cache.internal:6379", HasTLS: true, TLS: true}, "valkeys://cache.internal:6379"},
		{"valkeys_downgrade_tls", Overrides{URL: "valkeys://cache.internal:6380", HasTLS: true, TLS: false}, "valkey://cache.internal:6380"},
		{"redis_plain", Overrides{URL: "redis://cache.internal:6379"}, "redis://cache.internal:6379"},
		{"rediss_tls", Overrides{URL: "rediss://cache.internal:6380"}, "rediss://cache.internal:6380"},
		{"bare_host_defaults_redis", Overrides{Host: "127.0.0.1", Port: 6379}, "redis://127.0.0.1:6379"},
		{"unix_socket", Overrides{URL: "unix:///tmp/valkey.sock"}, "unix:///tmp/valkey.sock"},
	}
	for _, tc := range cases {
		res, err := ResolveWithLookup(nil, tc.ov, emptyLookup)
		if err != nil {
			t.Fatalf("%s: ResolveWithLookup failed: %v", tc.name, err)
		}
		if res.DisplayURL != tc.want {
			t.Errorf("%s: DisplayURL = %q, want %q", tc.name, res.DisplayURL, tc.want)
		}
	}

	cfg := &File{
		ActiveProfile: "valkey-prod",
		Profiles: map[string]Profile{
			"valkey-prod": {
				URL:         "valkeys://prod.valkey.internal:6380",
				PasswordEnv: "VALKEY_PROD_PASS",
			},
		},
	}

	// Unset PasswordEnv populates MissingPasswordEnv.
	rMissing, err := ResolveWithLookup(cfg, Overrides{}, emptyLookup)
	if err != nil {
		t.Fatalf("ResolveWithLookup missing env failed: %v", err)
	}
	if rMissing.MissingPasswordEnv != "VALKEY_PROD_PASS" || rMissing.DisplayURL != "valkeys://prod.valkey.internal:6380" {
		t.Fatalf("unexpected missing PasswordEnv result: %+v", rMissing)
	}

	// Explicit --password clears MissingPasswordEnv.
	rSupplied, err := ResolveWithLookup(cfg, Overrides{HasPassword: true, Password: "manual"}, emptyLookup)
	if err != nil {
		t.Fatalf("ResolveWithLookup supplied password failed: %v", err)
	}
	if rSupplied.MissingPasswordEnv != "" || rSupplied.Password != "manual" {
		t.Fatalf("expected MissingPasswordEnv empty when password supplied, got %+v", rSupplied)
	}
}

func TestExplicitSNITildeExpansionAWSServiceAndWriteAtomic(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no user home directory available")
	}

	emptyLookup := func(string) (string, bool) { return "", false }

	t.Run("url_derived_sni_is_not_explicit", func(t *testing.T) {
		rAuto, err := ResolveWithLookup(nil, Overrides{URL: "rediss://redis-0.headless.svc:6379"}, emptyLookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup auto SNI: %v", err)
		}
		if rAuto.ServerName != "redis-0.headless.svc" || rAuto.ExplicitSNI {
			t.Fatalf("auto-derived SNI should leave ExplicitSNI=false, got ServerName=%q ExplicitSNI=%v", rAuto.ServerName, rAuto.ExplicitSNI)
		}
	})

	t.Run("profile_sni_and_tilde_expansion", func(t *testing.T) {
		cfg := &File{
			ActiveProfile: "cluster",
			Profiles: map[string]Profile{
				"cluster": {
					URL:        "valkeys://redis-0.headless.svc:6379",
					ServerName: "pinned.example.internal",
					CACert:     "~/certs/ca.pem",
					Cert:       "~/certs/client.pem",
					Key:        "~/certs/client.key",
					AWSService: "memorydb",
				},
				"alpha": {URL: "valkey://localhost:6379"},
			},
		}
		names := cfg.SortedNames()
		if len(names) != 2 || names[0] != "alpha" || names[1] != "cluster" {
			t.Fatalf("unexpected SortedNames: %v", names)
		}
		rProf, err := ResolveWithLookup(cfg, Overrides{}, emptyLookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup profile: %v", err)
		}
		if !rProf.ExplicitSNI || rProf.ServerName != "pinned.example.internal" {
			t.Fatalf("expected ExplicitSNI=true from profile, got %+v", rProf)
		}
		wantCA := filepath.Join(home, "certs", "ca.pem")
		wantCert := filepath.Join(home, "certs", "client.pem")
		wantKey := filepath.Join(home, "certs", "client.key")
		if rProf.CACert != wantCA || rProf.Cert != wantCert || rProf.Key != wantKey {
			t.Fatalf("tilde not expanded from profile: ca=%q cert=%q key=%q", rProf.CACert, rProf.Cert, rProf.Key)
		}
		if rProf.AWSService != "memorydb" {
			t.Fatalf("expected AWSService=memorydb from profile, got %q", rProf.AWSService)
		}
	})

	env := map[string]string{
		"KEYSTAT_SNI":         "env.example.internal",
		"KEYSTAT_CACERT":      "~/env/ca.pem",
		"KEYSTAT_AWS_SERVICE": "memorydb",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	t.Run("env_sni_tilde_and_aws_service", func(t *testing.T) {
		rEnv, err := ResolveWithLookup(nil, Overrides{URL: "rediss://10.0.0.5:6379"}, lookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup env: %v", err)
		}
		if !rEnv.ExplicitSNI || rEnv.ServerName != "env.example.internal" {
			t.Fatalf("expected ExplicitSNI=true from KEYSTAT_SNI, got %+v", rEnv)
		}
		if rEnv.CACert != filepath.Join(home, "env", "ca.pem") {
			t.Fatalf("tilde not expanded from KEYSTAT_CACERT: %q", rEnv.CACert)
		}
		if rEnv.AWSService != "memorydb" {
			t.Fatalf("expected AWSService=memorydb from env, got %q", rEnv.AWSService)
		}
	})

	t.Run("cli_override_precedence", func(t *testing.T) {
		rCLI, err := ResolveWithLookup(nil, Overrides{
			URL:        "rediss://10.0.0.5:6379",
			ServerName: "cli.example.internal",
			AWSService: "elasticache",
		}, lookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup cli: %v", err)
		}
		if !rCLI.ExplicitSNI || rCLI.ServerName != "cli.example.internal" || rCLI.AWSService != "elasticache" {
			t.Fatalf("CLI override mismatch: %+v", rCLI)
		}
	})

	t.Run("atomic_0600_file_write", func(t *testing.T) {
		if err := WriteAtomic0600("", []byte("x")); err == nil {
			t.Fatal("expected error for empty path")
		}
		outPath := filepath.Join(t.TempDir(), "sub", "data.txt")
		if err := WriteAtomic0600(outPath, []byte("hello")); err != nil {
			t.Fatalf("WriteAtomic0600: %v", err)
		}
		got, err := os.ReadFile(outPath)
		if err != nil || string(got) != "hello" {
			t.Fatalf("WriteAtomic0600 readback = %q err=%v", string(got), err)
		}
	})

	t.Run("sentinel_url_schemes", func(t *testing.T) {
		rSent, err := ResolveWithLookup(nil, Overrides{URL: "valkey-sentinel://127.0.0.1:45132/mymaster/2"}, emptyLookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup valkey-sentinel: %v", err)
		}
		if rSent.SentinelMaster != "mymaster" || rSent.DB != 2 || rSent.TLS || rSent.DisplayURL != "valkey-sentinel://127.0.0.1:45132/mymaster/2" {
			t.Fatalf("unexpected valkey-sentinel target: %+v", rSent)
		}
		rSentTLS, err := ResolveWithLookup(nil, Overrides{URL: "rediss-sentinel://sentinel.internal/primary"}, emptyLookup)
		if err != nil {
			t.Fatalf("ResolveWithLookup rediss-sentinel: %v", err)
		}
		if rSentTLS.SentinelMaster != "primary" || !rSentTLS.TLS || rSentTLS.Addr != "sentinel.internal:26379" {
			t.Fatalf("unexpected rediss-sentinel target: %+v", rSentTLS)
		}
	})
}

func TestEnvTLSDowngradeProtection(t *testing.T) {
	cfg := &File{
		ActiveProfile: "prod",
		Profiles: map[string]Profile{
			"prod": {
				URL:         "rediss://prod.cache.internal:6379",
				TLS:         true,
				PasswordEnv: "PROD_PASS",
			},
			"tlsflag": {
				URL:      "redis://tlsflag.cache.internal:6379",
				TLS:      true,
				Password: "saved-password",
			},
			"tlsnocreds": {
				URL: "valkeys://public.cache.internal:6380",
				TLS: true,
			},
		},
	}

	for _, envVar := range []string{"KEYSTAT_TLS", "VALKEY_TLS", "REDIS_TLS"} {
		t.Run("blocks_"+envVar+"_downgrade_on_tls_profile_with_creds", func(t *testing.T) {
			env := map[string]string{
				"PROD_PASS": "secret-prod-pass",
				envVar:      "false",
			}
			lookup := func(k string) (string, bool) {
				v, ok := env[k]
				return v, ok
			}
			if _, err := ResolveWithLookup(cfg, Overrides{}, lookup); err == nil {
				t.Fatalf("expected error when %s=false downgrades TLS profile with credentials", envVar)
			}
			if _, err := ResolveWithLookup(cfg, Overrides{ProfileName: "tlsflag"}, lookup); err == nil {
				t.Fatalf("expected error when %s=false downgrades tls:true profile with password", envVar)
			}
		})
	}

	t.Run("allows_explicit_escapes_and_credential_free_profiles", func(t *testing.T) {
		env := map[string]string{
			"PROD_PASS":   "secret-prod-pass",
			"KEYSTAT_TLS": "false",
		}
		lookup := func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		}

		// AllowCleartextAuth explicitly permits the downgrade.
		resAllow, err := ResolveWithLookup(cfg, Overrides{AllowCleartextAuth: true}, lookup)
		if err != nil {
			t.Fatalf("expected AllowCleartextAuth to succeed, got %v", err)
		}
		if resAllow.TLS || resAllow.Password != "secret-prod-pass" {
			t.Fatalf("unexpected AllowCleartextAuth result: %+v", resAllow)
		}

		// Explicit CLI --tls=true overrides ambient KEYSTAT_TLS=false.
		resCLI, err := ResolveWithLookup(cfg, Overrides{HasTLS: true, TLS: true}, lookup)
		if err != nil {
			t.Fatalf("expected CLI --tls=true to override KEYSTAT_TLS=false, got %v", err)
		}
		if !resCLI.TLS || resCLI.Password != "secret-prod-pass" {
			t.Fatalf("unexpected CLI --tls=true result: %+v", resCLI)
		}

		// Explicit non-TLS --url strips profile credentials and succeeds.
		resURL, err := ResolveWithLookup(cfg, Overrides{URL: "redis://prod.cache.internal:6379"}, lookup)
		if err != nil {
			t.Fatalf("expected explicit non-TLS --url to succeed, got %v", err)
		}
		if resURL.TLS || resURL.Password != "" {
			t.Fatalf("expected plaintext URL with stripped credentials, got %+v", resURL)
		}

		// Profile without credentials allows env TLS override.
		resNoCreds, err := ResolveWithLookup(cfg, Overrides{ProfileName: "tlsnocreds"}, lookup)
		if err != nil {
			t.Fatalf("expected credential-free TLS profile to allow KEYSTAT_TLS=false, got %v", err)
		}
		if resNoCreds.TLS {
			t.Fatalf("expected TLS=false for credential-free profile, got %+v", resNoCreds)
		}
	})
}
