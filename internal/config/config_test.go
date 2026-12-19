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

	// 1. KEYSTAT_PROFILE env var MUST NOT bypass cross-origin isolation when --url points elsewhere.
	rEnvProf, err := ResolveWithLookup(cfg, Overrides{URL: "redis://other.internal:6379"}, lookup)
	if err != nil {
		t.Fatalf("ResolveWithLookup(KEYSTAT_PROFILE + other --url) error: %v", err)
	}
	if rEnvProf.ProfileName != "" || rEnvProf.Password != "" || rEnvProf.Insecure || rEnvProf.Cert != "" || rEnvProf.Key != "" || rEnvProf.AWSIAM {
		t.Fatalf("KEYSTAT_PROFILE leaked across origin: %+v", rEnvProf)
	}

	// 2. Explicit CLI -P prod + --url to foreign host MUST strip secrets, Insecure, mTLS cert/key, and AWSIAM.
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

	// 3. Profile with tls:true (redis:// URL + TLS:true) overridden with plaintext --url redis://samehost is cross-origin.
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

	// 4. Downgrading a TLS profile via --tls=false (with or without --url) MUST NOT leak credentials over cleartext.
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

	// 5. Same-origin override keeps credentials.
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
}
