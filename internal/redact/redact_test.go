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
