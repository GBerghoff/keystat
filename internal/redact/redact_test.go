package redact

import (
	"encoding/json"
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
	dummySTSKey := "ASIA" + "IOSFODNN7EXAMPLE"
	stsText := "id=" + dummySTSKey + " cache/?Action=connect&X-Amz-Credential=AKIA123/2025&X-Amz-Security-Token=FwoGZXIv&X-Amz-Signature=deadbeef0123"
	gotSTS := RedactString(stsText)
	for _, leaked := range []string{dummySTSKey, "AKIA123", "FwoGZXIv", "deadbeef0123"} {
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
		"mongodb+srv://" + "u:pw5@" + "cluster.mongodb.net/app",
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
		"aws:AKIA" + "IOSFODNN7EXAMPLE:meta",
		"sts:" + dummySTSKey + ":meta",
		"gh:ghp_" + "1234567890abcdefghij1234:meta",
		"stripe:sk_live_" + "1234567890abcdef:meta",
	} {
		pat, collapsed := CollapseKeyPattern(k)
		if !collapsed || !strings.Contains(pat, "<token>") {
			t.Fatalf("CollapseKeyPattern(%q) = (%q, %v), want <token>", k, pat, collapsed)
		}
	}
}

func TestIsSensitiveFieldName(t *testing.T) {
	sensitive := []string{
		"password", "passwd", "pwd", "secret", "client_secret", "api_secret",
		"app_secret", "webhook_secret", "signing_secret", "jwt_secret",
		"api_key", "apikey", "stripe_key", "private_key", "secret_key",
		"access_key", "token", "access_token", "refresh_token", "auth_token",
		"id_token", "session_token", "bearer_token", "jwt", "jwt_assertion",
		"authorization", "cookie", "set-cookie", "x-api-key",
		"apiKey", "accessToken", "clientSecret", "stripeKey", "X-API-Key",
		"APIKey", "JWTSecret", "dbPassword", "oauth_refresh_token",
		"pass", "db_pass", "redis_pass", "authPass", "user_pwd", "smtp-pwd",
	}
	for _, name := range sensitive {
		if !IsSensitiveFieldName(name) {
			t.Errorf("IsSensitiveFieldName(%q) = false, want true", name)
		}
	}

	benign := []string{
		"", "   ", "username", "email", "status", "name",
		"token_count", "max_tokens", "total_tokens", "prompt_tokens",
		"completion_tokens", "next_page_token_len", "key_count",
		"nextPageTokenLen", "totalTokens", "maxTokens", "keyCount",
		"next_page_token", "cursor_token",
		"bypass", "compass", "passwordless", "passport", "pass_count",
	}
	for _, name := range benign {
		if IsSensitiveFieldName(name) {
			t.Errorf("IsSensitiveFieldName(%q) = true, want false", name)
		}
	}
}

func TestExpandedAPIKeysAuthJSONKVAndScriptArgs(t *testing.T) {
	apiTokens := []string{
		"sk_live_" + "51AbCdEfGhIjKlMnOpQr",
		"sk_test_" + "51AbCdEfGhIjKlMnOpQr",
		"rk_live_" + "51AbCdEfGhIjKlMnOpQr",
		"rk_test_" + "51AbCdEfGhIjKlMnOpQr",
		"pk_live_" + "51AbCdEfGhIjKlMnOpQr",
		"whsec_" + "1234567890abcdef",
		"sec_live_" + "1234567890abcdef",
		"tok_live_" + "1234567890abcdef",
		"sk-proj" + "1234567890abcdefgh",
		"ghp_" + "1234567890abcdef",
		"github_pat_" + "1234567890abcdefghij",
		"xoxb-" + "1234567890-abcdef",
	}
	for _, tok := range apiTokens {
		got := RedactString("val=" + tok)
		if strings.Contains(got, tok) || !strings.Contains(got, RedactedPlaceholder) {
			t.Fatalf("RedactString failed to scrub token %q -> %q", tok, got)
		}
	}

	// JSON sensitive fields and Authorization/Bearer/Basic preserve valid JSON and never eat trailing braces.
	rawJSON := `{"user":"alice","password":"hunter2","apiKey":"raw-key-val","note":"Authorization: Bearer eyTok123","hdr":"Basic dXNlcjpwYXNz","max_tokens":"500"}`
	redactedJSON := RedactString(rawJSON)
	var parsed map[string]string
	if err := json.Unmarshal([]byte(redactedJSON), &parsed); err != nil {
		t.Fatalf("RedactString broke JSON validity: %v\noutput: %s", err, redactedJSON)
	}
	if parsed["user"] != "alice" || parsed["max_tokens"] != "500" {
		t.Fatalf("benign JSON fields altered: %+v", parsed)
	}
	if parsed["password"] != RedactedPlaceholder || parsed["apiKey"] != RedactedPlaceholder {
		t.Fatalf("sensitive JSON fields not redacted: %+v", parsed)
	}
	if parsed["note"] != "Authorization: Bearer "+RedactedPlaceholder {
		t.Fatalf("Authorization Bearer not cleanly bounded: %q", parsed["note"])
	}
	if parsed["hdr"] != "Basic "+RedactedPlaceholder {
		t.Fatalf("Basic auth not cleanly bounded: %q", parsed["hdr"])
	}

	// Brace-delimited Bearer/Basic without quotes must not consume trailing '}'.
	if got := RedactString("{Authorization: Bearer tok999}"); got != "{Authorization: Bearer [REDACTED]}" {
		t.Fatalf("Bearer consumed brace: %q", got)
	}
	// Plain English "Basic config" must not be mangled.
	if got := RedactString("Basic config settings"); got != "Basic config settings" {
		t.Fatalf("plain prose mangled by Basic regex: %q", got)
	}

	// key=value scrubbing
	kv := "user=alice&client_secret=s3cr3t&token_count=42;accessToken=tokXYZ}"
	gotKV := RedactString(kv)
	if strings.Contains(gotKV, "s3cr3t") || strings.Contains(gotKV, "tokXYZ") {
		t.Fatalf("key=value secret leaked: %q", gotKV)
	}
	if !strings.Contains(gotKV, "user=alice") || !strings.Contains(gotKV, "token_count=42") || !strings.HasSuffix(gotKV, "}") {
		t.Fatalf("key=value benign parts altered: %q", gotKV)
	}

	// Idempotency: redacting an already-redacted string must not corrupt placeholders.
	if twice := RedactString(redactedJSON); twice != redactedJSON {
		t.Fatalf("RedactString not idempotent on JSON:\nfirst:  %s\nsecond: %s", redactedJSON, twice)
	}
	if twiceKV := RedactString(gotKV); twiceKV != gotKV {
		t.Fatalf("RedactString not idempotent on KV:\nfirst:  %s\nsecond: %s", gotKV, twiceKV)
	}

	// EVAL / EVALSHA / EVAL_RO / EVALSHA_RO / FCALL / FCALL_RO mask ARGV while preserving keys.
	for _, verb := range []string{"EVAL", "EVALSHA", "EVAL_RO", "EVALSHA_RO", "FCALL", "FCALL_RO"} {
		got := RedactCommandArgs([]string{verb, "myscript", "2", "key:1", "key:2", "raw-password", "raw-token"})
		if got[3] != "key:1" || got[4] != "key:2" || got[5] != RedactedPlaceholder || got[6] != RedactedPlaceholder {
			t.Fatalf("%s ARGV redaction failed: %#v", verb, got)
		}
	}

	// HSET / SET inline secret redaction in slowlog args.
	hset := RedactCommandArgs([]string{"HSET", "sess:1", "user", "alice", "access_token", "rawtok", "meta", `{"stripeKey":"sk_live_1234567890abcd"}`})
	if hset[3] != "alice" || hset[5] != RedactedPlaceholder || strings.Contains(hset[7], "sk_live_") {
		t.Fatalf("HSET slowlog redaction failed: %#v", hset)
	}
	setCmd := RedactCommandArgs([]string{"SET", "k:1", `{"password":"p1","tok":"sk_live_1234567890abcd"}`})
	if strings.Contains(setCmd[2], "p1") || strings.Contains(setCmd[2], "sk_live_") {
		t.Fatalf("SET slowlog redaction failed: %#v", setCmd)
	}
}

func TestCollapseKeyPatternAllPlaceholdersAndFastPath(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	cases := []struct {
		name          string
		key           string
		wantPattern   string
		wantCollapsed bool
	}{
		{"int", "order:987654321:items", "order:<int>:items", true},
		{"uuid_dashed", "sess:550e8400-e29b-41d4-a716-446655440000", "sess:<uuid>", true},
		{"uuid_32hex", "sess:550e8400e29b41d4a716446655440000", "sess:<uuid>", true},
		{"ulid", "evt:01ARZ3NDEKTSV4RRFFQ69G5FAV", "evt:<ulid>", true},
		{"date_iso", "metrics:2025-12-31:count", "metrics:<date>:count", true},
		{"date_compact_ymd", "metrics:20251231:count", "metrics:<date>:count", true},
		{"date_invalid_month_is_int", "metrics:20251301:count", "metrics:<int>:count", true},
		{"ip_valid", "rl:10.0.1.254:req", "rl:<ip>:req", true},
		{"ip_leading_zero_not_ip", "rl:10.0.01.254:req", "rl:10.0.01.254:req", false},
		{"ip_octet_overflow_not_ip", "rl:10.0.256.1:req", "rl:10.0.256.1:req", false},
		{"hex_16", "hash:deadbeef01234567", "hash:<hex>", true},
		{"hex_40_sha1", "sha:0123456789abcdef0123456789abcdef01234567", "sha:<hex>", true},
		{"email_segment", "user:alice.smith@example.com:prefs", "user:<email>:prefs", true},
		{"email_whole_key", "alice@example.com", "<email>", true},
		{"jwt_full", "auth:" + jwt, "auth:<jwt>", true},
		{"jwt_prefix", "auth:eyJhbGciOiJIUzI1NiJ9", "auth:<jwt>", true},
		{"api_stripe_sk", "pay:sk_live_" + "1234567890abcdef", "pay:<token>", true},
		{"api_stripe_rk", "pay:rk_live_" + "1234567890abcdef", "pay:<token>", true},
		{"api_stripe_whsec", "hook:whsec_" + "1234567890abcdef", "hook:<token>", true},
		{"api_aws_akia", "aws:AKIA" + "IOSFODNN7EXAMPLE", "aws:<token>", true},
		{"api_aws_asia", "aws:ASIA" + "IOSFODNN7EXAMPLE", "aws:<token>", true},
		{"api_ghp", "git:ghp_" + "1234567890abcdefghij", "git:<token>", true},
		{"api_github_pat", "git:github_pat_" + "1234567890abcdefghij", "git:<token>", true},
		{"api_slack", "slack:xoxb-" + "1234567890-abcdef", "slack:<token>", true},
		{"api_openai", "ai:sk-proj" + "1234567890abcdefgh", "ai:<token>", true},
		{"high_entropy", "oauth:9fK3mP8xQ2vL7nR4wZ1bY6cT5jH0dG8s", "oauth:<token>", true},
		{"hash_tag_uuid", "tenant:{550e8400-e29b-41d4-a716-446655440000}:cart", "tenant:{<uuid>}:cart", true},
		{"clean_static", "config:feature:flags", "config:feature:flags", false},
		{"clean_snake", "feature_flags:user_checkout_experiment_enabled", "feature_flags:user_checkout_experiment_enabled", false},
		{"delimiters_slash_pipe", "ns/12345|192.168.0.1", "ns/<int>|<ip>", true},
		{"ansi_in_static_key", "config:\x1b[31mflag\x1b[0m", "config:flag", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotPat, gotCollapsed := CollapseKeyPattern(tc.key)
			if gotPat != tc.wantPattern || gotCollapsed != tc.wantCollapsed {
				t.Errorf("CollapseKeyPattern(%q) = (%q, %v), want (%q, %v)",
					tc.key, gotPat, gotCollapsed, tc.wantPattern, tc.wantCollapsed)
			}
			buf, bufCollapsed := AppendCollapsedKeyPattern(nil, []byte(tc.key))
			if string(buf) != tc.wantPattern || bufCollapsed != tc.wantCollapsed {
				t.Errorf("AppendCollapsedKeyPattern(%q) = (%q, %v), want (%q, %v)",
					tc.key, string(buf), bufCollapsed, tc.wantPattern, tc.wantCollapsed)
			}
		})
	}
}

func TestRedactStringPreScreenEdgeCases(t *testing.T) {
	// Ensure short secrets and non-punctuated secrets are never skipped by mightContainSecret.
	mustRedact := []struct {
		in     string
		secret string
	}{
		{"pwd=x", "x"},
		{"db_pass=hunter2", "hunter2"},
		{"Bearer tok123", "tok123"},
		{"Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"},
		{"Authorization: AWS4-HMAC-SHA256 cred-abc-123", "cred-abc-123"},
		{"Authorization : ApiKey secret-key-99", "secret-key-99"},
		{"AKIA" + "IOSFODNN7EXAMPLE", "AKIA" + "IOSFODNN7EXAMPLE"},
		{"ASIA" + "IOSFODNN7EXAMPLE", "ASIA" + "IOSFODNN7EXAMPLE"},
		{"eyJhbGciOiJ.eyJzdWIiOiJ.abcdefgh1234", "eyJhbGciOiJ"},
		{"whsec_" + "1234567890", "whsec_" + "1234567890"},
		{"xoxb-" + "1234567890", "xoxb-" + "1234567890"},
		{`{"pwd":"abc"}`, "abc"},
		{`{"db_pass":"hunter2"}`, "hunter2"},
		{"redis://u:secret@127.0.0.1:6379/0", "secret"},
	}
	for _, tc := range mustRedact {
		got := RedactString(tc.in)
		if !strings.Contains(got, RedactedPlaceholder) {
			t.Errorf("RedactString(%q) = %q, expected redaction", tc.in, got)
		}
	}

	// Clean strings must pass through untouched and without allocating on pre-screen.
	clean := []string{
		"config:feature:flags",
		"feature_flags:user_checkout_experiment_enabled",
		"sess:v2:550e8400-e29b-41d4-a716-446655440000",
		"ratelimit:192.168.1.42:1734620400",
		"GET user:1001",
		"127.0.0.1:6379 ok",
		"abc",
		"foo:sk-123",
		"user_ghp_short",
	}
	for _, s := range clean {
		if mightContainSecret(s) {
			t.Errorf("mightContainSecret(%q) = true, want false", s)
		}
		if got := RedactString(s); got != s {
			t.Errorf("RedactString(%q) = %q, want unchanged", s, got)
		}
	}

	// Single-pass submatch replacer handles mixed benign and sensitive matches cleanly.
	mixed := `Basic settings and Basic dXNlcjpwYXNz with Bearer [REDACTED] and Bearer liveTok999`
	gotMixed := RedactString(mixed)
	wantMixed := `Basic settings and Basic [REDACTED] with Bearer [REDACTED] and Bearer [REDACTED]`
	if gotMixed != wantMixed {
		t.Errorf("RedactString(mixed) = %q, want %q", gotMixed, wantMixed)
	}

	// Control characters must still be sanitized when mightContainSecret is false.
	if got := RedactString("clean:\x1b[31mred\x1b[0m"); got != "clean:red" {
		t.Errorf("RedactString did not sanitize ANSI on fast path: %q", got)
	}
}

func BenchmarkCollapseKeyPattern(b *testing.B) {
	keys := []string{
		"sess:v2:550e8400-e29b-41d4-a716-446655440000",
		"ratelimit:192.168.1.42:1734620400",
		"config:feature:flags",
		"tenant:{98412}:cart:01ARZ3NDEKTSV4RRFFQ69G5FAV",
		"metrics:2025-12-31:orders",
		"feature_flags:user_checkout_experiment_enabled",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = CollapseKeyPattern(keys[i%len(keys)])
	}
}

func BenchmarkRedactString_CleanKey(b *testing.B) {
	keys := []string{
		"config:feature:flags",
		"feature_flags:user_checkout_experiment_enabled",
		"sess:v2:550e8400-e29b-41d4-a716-446655440000",
		"ratelimit:192.168.1.42:1734620400",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactString(keys[i%len(keys)])
	}
}

func BenchmarkRedactString_CommandWithColon(b *testing.B) {
	inputs := []string{
		"GET user:1001",
		"127.0.0.1:6379 ok",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactString(inputs[i%len(inputs)])
	}
}

func BenchmarkAppendCollapsedKeyPattern(b *testing.B) {
	keys := [][]byte{
		[]byte("sess:v2:550e8400-e29b-41d4-a716-446655440000"),
		[]byte("ratelimit:192.168.1.42:1734620400"),
		[]byte("config:feature:flags"),
		[]byte("tenant:{98412}:cart:01ARZ3NDEKTSV4RRFFQ69G5FAV"),
		[]byte("metrics:2025-12-31:orders"),
		[]byte("feature_flags:user_checkout_experiment_enabled"),
	}
	buf := make([]byte, 0, 128)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf, _ = AppendCollapsedKeyPattern(buf[:0], keys[i%len(keys)])
	}
}
