package redact

import (
	"strings"
	"testing"
)

func TestRedactURLAndStrings(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"redis://default:supersecret@10.0.1.5:6379/0", "redis://default:[REDACTED]@10.0.1.5:6379/0"},
		{"valkeys://:mypass@cache.internal:6380", "valkeys://:[REDACTED]@cache.internal:6380"},
		{"rediss://cache.internal:6379?password=abc&tls=true", "rediss://cache.internal:6379?password=[REDACTED]&tls=true"},
	}
	for _, tc := range cases {
		got := RedactURL(tc.in)
		if strings.Contains(got, "supersecret") || strings.Contains(got, "mypass") || strings.Contains(got, "=abc") {
			t.Fatalf("RedactURL(%q) leaked secret: %q", tc.in, got)
		}
	}

	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	if got := RedactString("token=" + jwt + " key=sk-1234567890abcdefghij"); strings.Contains(got, "eyJhbG") || strings.Contains(got, "sk-1234") {
		t.Fatalf("RedactString leaked token: %q", got)
	}
}

func TestRedactACLConfigAndCommandArgs(t *testing.T) {
	if got := RedactConfigValue("requirepass", "hunter2"); got != RedactedPlaceholder {
		t.Fatalf("expected requirepass redacted, got %q", got)
	}
	if got := RedactConfigValue("maxmemory-policy", "allkeys-lru"); got != "allkeys-lru" {
		t.Fatalf("unexpected non-secret config redaction: %q", got)
	}

	acl := "user app on #8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92 >plainsecret ~sess:* +@read"
	gotACL := RedactACLRule(acl)
	if strings.Contains(gotACL, "8d969eef") || strings.Contains(gotACL, "plainsecret") || !strings.Contains(gotACL, "~sess:*") {
		t.Fatalf("unexpected RedactACLRule: %q", gotACL)
	}

	authArgs := RedactCommandArgs([]string{"AUTH", "appuser", "s3cr3t"})
	if authArgs[1] != "appuser" || authArgs[2] != RedactedPlaceholder {
		t.Fatalf("unexpected AUTH redaction: %#v", authArgs)
	}
}

func TestCollapseKeyPatternAndSanitize(t *testing.T) {
	tests := []struct {
		key  string
		want string
	}{
		{"sess:v2:550e8400-e29b-41d4-a716-446655440000", "sess:v2:<uuid>"},
		{"ratelimit:192.168.1.42:1734620400", "ratelimit:<ip>:<int>"},
		{"magic_link:alice@corp.example.com", "magic_link:<email>"},
		{"tenant:{98412}:cart:01ARZ3NDEKTSV4RRFFQ69G5FAV", "tenant:{<int>}:cart:<ulid>"},
		{"oauth:code:9fK3mP8xQ2vL7nR4wZ1bY6cT5jH0dG8s", "oauth:code:<token>"},
		{"queue:webhooks:dead", "queue:webhooks:dead"},
		{"feature_flags:user_checkout_experiment_enabled", "feature_flags:user_checkout_experiment_enabled"},
	}
	for _, tc := range tests {
		got, _ := CollapseKeyPattern(tc.key)
		if got != tc.want {
			t.Errorf("CollapseKeyPattern(%q) = %q, want %q", tc.key, got, tc.want)
		}
	}

	evil := "bad\x1b[31mred\x1b]0;title\x07\u202ekey"
	if clean := SanitizeInline(evil); clean != "badredkey" {
		t.Fatalf("SanitizeInline(%q) = %q, want badredkey", evil, clean)
	}
	escaped := string(EscapeJSONControls([]byte("{\"k\":\"a\u202eb\x7f\"}")))
	if !strings.Contains(escaped, `\u202e`) || !strings.Contains(escaped, `\u007f`) {
		t.Fatalf("EscapeJSONControls failed: %s", escaped)
	}
}

func TestHardenedRedactionRules(t *testing.T) {
	// Empty args returns non-nil slice.
	if got := RedactCommandArgs(nil); got == nil || len(got) != 0 {
		t.Fatalf("RedactCommandArgs(nil) = %#v, want non-nil empty slice", got)
	}

	// Multi-pair CONFIG SET redaction.
	cfgArgs := RedactCommandArgs([]string{
		"CONFIG", "SET",
		"maxmemory", "1gb",
		"requirepass", "s3cr3t1",
		"save", "",
		"masterauth", "s3cr3t2",
		"tls-key-file-pass", "s3cr3t3",
	})
	if cfgArgs[3] != "1gb" || cfgArgs[5] != RedactedPlaceholder || cfgArgs[7] != "" ||
		cfgArgs[9] != RedactedPlaceholder || cfgArgs[11] != RedactedPlaceholder {
		t.Fatalf("unexpected multi-pair CONFIG SET redaction: %#v", cfgArgs)
	}

	// SENTINEL SET redaction (preserves auth-user, redacts auth-pass).
	sentArgs := RedactCommandArgs([]string{
		"SENTINEL", "SET", "mymaster",
		"auth-user", "sentinel-svc",
		"auth-pass", "super-secret-pass",
		"down-after-milliseconds", "5000",
	})
	if sentArgs[4] != "sentinel-svc" || sentArgs[6] != RedactedPlaceholder || sentArgs[8] != "5000" {
		t.Fatalf("unexpected SENTINEL SET redaction: %#v", sentArgs)
	}

	// ACL !<64-hex> password hash removal vs !get / !@all command rules.
	sha := strings.Repeat("a1", 32)
	aclLine := "user app on !" + sha + " !get !@dangerous ~keys:*"
	gotACL := RedactACLRule(aclLine)
	if strings.Contains(gotACL, sha) || !strings.Contains(gotACL, "!"+RedactedPlaceholder) ||
		!strings.Contains(gotACL, "!get") || !strings.Contains(gotACL, "!@dangerous") {
		t.Fatalf("unexpected RedactACLRule with !<sha256>: %q", gotACL)
	}
	aclCmd := RedactCommandArgs([]string{"ACL", "SETUSER", "app", "!" + sha, "!get", ">rawpass"})
	if aclCmd[3] != "!"+RedactedPlaceholder || aclCmd[4] != "!get" || aclCmd[5] != ">"+RedactedPlaceholder {
		t.Fatalf("unexpected ACL SETUSER redaction: %#v", aclCmd)
	}

	// RESTORE and RESTORE-ASKING redact serialized payload at index 3.
	for _, verb := range []string{"RESTORE", "RESTORE-ASKING"} {
		res := RedactCommandArgs([]string{verb, "k:1", "0", "\x00\x05hello", "REPLACE"})
		if res[1] != "k:1" || res[3] != RedactedPlaceholder || res[4] != "REPLACE" {
			t.Fatalf("unexpected %s redaction: %#v", verb, res)
		}
	}

	// Truncated PEM private key vs complete PEM block.
	truncPEM := "prefix -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtruncated"
	gotTrunc := RedactString(truncPEM)
	if gotTrunc != "prefix "+RedactedPlaceholder {
		t.Fatalf("truncated PEM not redacted to end: %q", gotTrunc)
	}
	fullPEM := "before -----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY----- after"
	gotFull := RedactString(fullPEM)
	if gotFull != "before "+RedactedPlaceholder+" after" {
		t.Fatalf("complete PEM did not preserve trailing text: %q", gotFull)
	}

	// AWS STS ASIA key and scheme-less SigV4 query parameters.
	stsText := "id=ASIAIOSFODNN7EXAMPLE cache/?Action=connect&X-Amz-Credential=AKIA123/2025&X-Amz-Security-Token=FwoGZXIv&X-Amz-Signature=deadbeef0123"
	gotSTS := RedactString(stsText)
	for _, leaked := range []string{"ASIAIOSFODNN7EXAMPLE", "AKIA123", "FwoGZXIv", "deadbeef0123"} {
		if strings.Contains(gotSTS, leaked) {
			t.Fatalf("RedactString leaked %q in %q", leaked, gotSTS)
		}
	}

	// Expanded URL schemes.
	schemes := []string{
		"postgres://admin:pw1@db.internal:5432/app",
		"postgresql://admin:pw2@db.internal:5432/app",
		"mysql://root:pw3@mysql.internal:3306/app",
		"mongodb://u:pw4@mongo.internal:27017/app",
		"mongodb+srv://u:pw5@cluster.mongodb.net/app",
		"amqp://guest:pw6@mq.internal:5672/",
		"amqps://guest:pw7@mq.internal:5671/",
		"ftp://u:pw8@ftp.internal/file",
		"ftps://u:pw9@ftp.internal/file",
		"sftp://u:pw10@sftp.internal/file",
		"ldap://cn:pw11@ldap.internal/dc=x",
		"ldaps://cn:pw12@ldap.internal/dc=x",
		"ws://u:pw13@ws.internal/sock",
		"wss://u:pw14@ws.internal/sock",
	}
	for _, raw := range schemes {
		got := RedactString("conn=" + raw)
		if !strings.Contains(got, RedactedPlaceholder) || strings.Contains(got, ":pw") {
			t.Fatalf("RedactString failed to scrub scheme URL %q -> %q", raw, got)
		}
	}

	// sanitizeFallbackURL: LastIndexByte('@') on authority + query param scrubbing.
	malformed := "redis://user:p@ss@host:badport/path@ok?password=secret123&keep=yes#fragsecret"
	gotFallback := RedactURL(malformed)
	if strings.Contains(gotFallback, "p@ss") || strings.Contains(gotFallback, "secret123") || strings.Contains(gotFallback, "fragsecret") {
		t.Fatalf("sanitizeFallbackURL leaked secret: %q", gotFallback)
	}
	if !strings.Contains(gotFallback, "/path@ok") || !strings.Contains(gotFallback, "keep=yes") {
		t.Fatalf("sanitizeFallbackURL mangled safe path/query: %q", gotFallback)
	}

	// Deterministic sorted query params in RedactURL.
	u1 := RedactURL("rediss://cache:6379?z=1&password=abc&a=2&token=xyz")
	wantU1 := "rediss://cache:6379?a=2&password=[REDACTED]&token=[REDACTED]&z=1"
	if u1 != wantU1 {
		t.Fatalf("RedactURL query order = %q, want %q", u1, wantU1)
	}

	// CollapseKeyPattern collapses API key segments.
	for _, k := range []string{
		"aws:AKIAIOSFODNN7EXAMPLE:meta",
		"sts:ASIAIOSFODNN7EXAMPLE:meta",
		"gh:ghp_1234567890abcdefghij1234:meta",
	} {
		pat, collapsed := CollapseKeyPattern(k)
		if !collapsed || !strings.Contains(pat, "<token>") {
			t.Fatalf("CollapseKeyPattern(%q) = (%q, %v), want <token>", k, pat, collapsed)
		}
	}
}
