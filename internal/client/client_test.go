package client

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

// mockRESPServer is an in-process RESP2/RESP3 TCP/TLS server for deterministic unit testing.
type mockRESPServer struct {
	ln      net.Listener
	handler func(args []string) string
	wg      sync.WaitGroup
}

func startMockServer(t *testing.T, tlsCfg *tls.Config, handler func(args []string) string) *mockRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	s := &mockRESPServer{ln: ln, handler: handler}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *mockRESPServer) addr() string {
	return s.ln.Addr().String()
}

func (s *mockRESPServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { _ = c.Close() }()
			r := bufio.NewReader(c)
			w := bufio.NewWriter(c)
			for {
				v, err := resp.ReadValue(r)
				if err != nil {
					return
				}
				args, ok := v.AsStringSlice()
				if !ok || len(args) == 0 {
					return
				}
				reply := s.handler(args)
				if reply == "__CLOSE__" {
					return
				}
				if _, err := w.WriteString(reply); err != nil {
					return
				}
				if err := w.Flush(); err != nil {
					return
				}
			}
		}(conn)
	}
}

func bulk(s string) string {
	return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s)
}

func arr(items ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(items))
	for _, it := range items {
		b.WriteString(it)
	}
	return b.String()
}

func strArr(items ...string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = bulk(s)
	}
	return arr(parts...)
}

func TestCheckCommand(t *testing.T) {
	if err := CheckCommand(nil, false); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("empty cmd code=%d", exitcode.CodeOf(err))
	}
	if err := CheckCommand([]string{"   "}, false); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("blank cmd code=%d", exitcode.CodeOf(err))
	}
	if err := CheckCommand([]string{"FLUSHALL"}, true); err != nil {
		t.Fatalf("allowWrite=true should allow FLUSHALL: %v", err)
	}

	explicit := []struct {
		args []string
		want string
	}{
		{[]string{"KEYS", "*"}, "KEYS is blocked in read-only mode because it stalls single-threaded Valkey/Redis; use 'keystat prefixes' or 'keystat inspect' (or pass --allow-write)"},
		{[]string{"monitor"}, "MONITOR is blocked in read-only mode because it degrades production throughput; pass --allow-write to run MONITOR"},
		{[]string{"DEBUG", "SLEEP", "1"}, "DEBUG is blocked in read-only mode; pass --allow-write to run DEBUG"},
		{[]string{"EVAL_RO", "return 1", "0"}, "EVAL_RO is blocked in read-only mode because Lua/Function execution can run KEYS or stall the single-threaded event loop; pass --allow-write to run EVAL_RO"},
		{[]string{"EVALSHA_RO", "abc", "0"}, "EVALSHA_RO is blocked in read-only mode because Lua/Function execution can run KEYS or stall the single-threaded event loop; pass --allow-write to run EVALSHA_RO"},
		{[]string{"FCALL_RO", "fn", "0"}, "FCALL_RO is blocked in read-only mode because Lua/Function execution can run KEYS or stall the single-threaded event loop; pass --allow-write to run FCALL_RO"},
	}
	for _, tc := range explicit {
		err := CheckCommand(tc.args, false)
		if err == nil || exitcode.CodeOf(err) != exitcode.BadRequest || err.Error() != tc.want {
			t.Fatalf("CheckCommand(%v) = %v, want %q", tc.args, err, tc.want)
		}
	}

	allowed := [][]string{
		{"PING"},
		{"info", "memory"},
		{"GET", "k"},
		{"SCAN", "0", "COUNT", "10"},
		{"HSCAN", "h", "0"},
		{"ZRANGE", "z", "0", "5", "WITHSCORES"},
		{"XREAD", "COUNT", "10", "STREAMS", "s", "0-0"},
		{"JSON.GET", "doc", "$"},
		{"FT.SEARCH", "idx", "*"},
		{"CONFIG", "GET", "maxmemory"},
		{"CLIENT", "LIST"},
		{"ACL", "LIST"},
		{"ACL", "LOG"},
		{"ACL", "LOG", "10"},
		{"CLUSTER", "SHARDS"},
		{"MEMORY", "USAGE", "k"},
		{"MEMORY", "USAGE", "k", "SAMPLES", "5"},
		{"OBJECT", "ENCODING", "k"},
		{"SLOWLOG", "GET", "5"},
		{"LATENCY", "LATEST"},
		{"XINFO", "GROUPS", "s"},
		{"XINFO", "STREAM", "s"},
		{"XINFO", "STREAM", "FULL"},
		{"XINFO", "STREAM", "s", "FULL"},
		{"XINFO", "STREAM", "s", "FULL", "COUNT", "10"},
		{"CLUSTER", "GETKEYSINSLOT", "100", "25"},
		{"SRANDMEMBER", "myset", "10"},
		{"SRANDMEMBER", "myset", "-10"},
		{"HRANDFIELD", "myhash", "-5", "WITHVALUES"},
		{"ZRANDMEMBER", "myzset", "50", "WITHSCORES"},
		{"FT.AGGREGATE", "idx", "*", "LOAD", "1", "@name"},
		{"SENTINEL", "GET-MASTER-ADDR-BY-NAME", "mymaster"},
		{"COMMAND", "COUNT"},
		{"COMMAND", "INFO", "GET"},
		{"MODULE", "LIST"},
		{"FUNCTION", "LIST"},
		{"SCRIPT", "EXISTS", "abc"},
		{"PUBSUB", "CHANNELS"},
	}
	for _, cmd := range allowed {
		if err := CheckCommand(cmd, false); err != nil {
			t.Fatalf("expected %v to be allowed, got: %v", cmd, err)
		}
	}

	blocked := [][]string{
		{"SET", "k", "v"},
		{"DEL", "k"},
		{"LCS", "k1", "k2"},
		{"DUMP", "k1"},
		{"XREAD", "BLOCK", "1000", "STREAMS", "s", "$"},
		{"XINFO", "STREAM", "s", "FULL", "COUNT", "0"},
		{"XINFO", "STREAM", "s", "FULL", "COUNT", "-5"},
		{"XINFO", "STREAM", "s", "FULL", "COUNT", "5000"},
		{"XINFO", "STREAM", "s", "FULL", "COUNT"},
		{"FT.AGGREGATE", "idx", "*", "WITHCURSOR", "COUNT", "10"},
		{"FUNCTION", "DUMP"},
		{"SINTER", "s1", "s2"},
		{"SUNION", "s1", "s2"},
		{"SDIFF", "s1", "s2"},
		{"CLUSTER", "GETKEYSINSLOT", "100", "0"},
		{"CLUSTER", "GETKEYSINSLOT", "100", "5000"},
		{"SRANDMEMBER", "myset", "-100000000"},
		{"SRANDMEMBER", "myset", "5000"},
		{"HRANDFIELD", "myhash", "-5000"},
		{"ZRANDMEMBER", "myzset", "50000"},
		{"COMMAND"},
		{"CONFIG"},
		{"CONFIG", "SET", "maxmemory", "0"},
		{"CLIENT", "KILL", "ID", "1"},
		{"ACL", "SETUSER", "u"},
		{"ACL", "LOG", "RESET"},
		{"CLUSTER", "FAILOVER"},
		{"MEMORY", "PURGE"},
		{"MEMORY", "MALLOC-STATS"},
		{"MEMORY", "USAGE", "k", "SAMPLES", "0"},
		{"SLOWLOG", "RESET"},
		{"MODULE", "LOAD", "/tmp/x.so"},
		{"SCRIPT", "FLUSH"},
		{"EVAL", "return 1", "0"},
		{"EVAL_RO", "return 1", "0"},
		{"EVALSHA_RO", "deadbeef", "0"},
		{"FCALL_RO", "myfn", "0"},
		{"QUIT"},
		{"READONLY"},
		{"READWRITE"},
		{"CLIENT", "CAPA", "redirect"},
		{"EVIL\x1b[31mCMD"},
	}
	for _, cmd := range blocked {
		err := CheckCommand(cmd, false)
		if err == nil || exitcode.CodeOf(err) != exitcode.BadRequest {
			t.Fatalf("expected %v to be blocked with BadRequest, got: %v", cmd, err)
		}
		if strings.Contains(err.Error(), "\x1b") {
			t.Fatalf("error message leaked ANSI sequence: %q", err.Error())
		}
	}
	for _, cmd := range [][]string{{"LCS", "a", "b"}, {"DUMP", "k"}} {
		err := CheckCommand(cmd, false)
		if err == nil || !strings.Contains(err.Error(), "--allow-write") {
			t.Fatalf("expected --allow-write hint for %v, got %v", cmd, err)
		}
	}
}

func TestHashSlot(t *testing.T) {
	if got := HashSlot("123456789"); got != 12739 {
		t.Fatalf("HashSlot(123456789) = %d, want 12739", got)
	}
	if got := HashSlot("foo"); got != 12182 {
		t.Fatalf("HashSlot(foo) = %d, want 12182", got)
	}
	if HashSlot("{user1000}.following") != HashSlot("{user1000}.followers") {
		t.Fatal("hash tag keys must map to same slot")
	}
	if HashSlot("foo{}{bar}") == HashSlot("bar") {
		t.Fatal("empty {} must hash whole key, not subsequent tag")
	}
	if HashSlot("foo{{bar}}zap") != HashSlot("{bar") {
		t.Fatal("nested brace tag mismatch")
	}
	if HashSlot("foo{bar}{zap}") != HashSlot("bar") {
		t.Fatal("first non-empty tag must win")
	}
}

func TestParseInfo(t *testing.T) {
	rawValkey := strings.Join([]string{
		"# Server",
		"valkey_version:8.0.1",
		"redis_version:7.2.4",
		"redis_mode:standalone",
		"uptime_in_seconds:86400",
		"# Clients",
		"connected_clients:42",
		"blocked_clients:1",
		"maxclients:10000",
		"rejected_connections:2",
		"# Memory",
		"used_memory:1048576",
		"used_memory_rss:2097152",
		"used_memory_peak:3145728",
		"maxmemory:4194304",
		"total_system_memory:8388608",
		"maxmemory_policy:allkeys-lru",
		"mem_fragmentation_ratio:2.0",
		"# Persistence",
		"rdb_last_bgsave_status:ok",
		"rdb_changes_since_last_save:15",
		"rdb_current_bgsave_time_sec:-1",
		"aof_enabled:1",
		"aof_last_write_status:ok",
		"# Stats",
		"instantaneous_ops_per_sec:5000",
		"instantaneous_input_kbps:12.5",
		"instantaneous_output_kbps:24.5",
		"evicted_keys:3",
		"expired_keys:10",
		"keyspace_hits:800",
		"keyspace_misses:200",
		"# Replication",
		"role:master",
		"connected_slaves:1",
		"master_repl_offset:99999",
		"repl_backlog_active:1",
		"repl_backlog_size:1048576",
		"# CPU",
		"used_cpu_sys:1.25",
		"used_cpu_user:2.75",
		"# Cluster",
		"cluster_enabled:0",
		"# Keyspace",
		"db0:keys=100,expires=25,avg_ttl=60000",
		"db2:keys=50,expires=0,avg_ttl=0",
	}, "\r\n")

	info := ParseInfo(rawValkey)
	if info.Engine != "valkey" || info.Version != "8.0.1" {
		t.Fatalf("engine=%q version=%q", info.Engine, info.Version)
	}
	if info.HitRatePct != 80.0 || info.TotalKeys() != 150 {
		t.Fatalf("hitRate=%v totalKeys=%d", info.HitRatePct, info.TotalKeys())
	}
	if !info.AOFEnabled || !info.ReplBacklogActive || info.ConnectedSlaves != 1 {
		t.Fatalf("unexpected persistence/repl fields: %+v", info)
	}
	if info.Keyspace[0].Expires != 25 || info.Keyspace[0].AvgTTLMs != 60000 {
		t.Fatalf("db0 keyspace=%+v", info.Keyspace[0])
	}

	if r := ParseInfo("redis_version:7.4.0\nrole:slave\nmaster_host:10.0.0.1\nmaster_port:6379\nmaster_link_status:up\nmaster_last_io_seconds_ago:2\nmaster_sync_in_progress:1\n"); r.Engine != "redis" || r.MasterPort != 6379 || !r.MasterSyncInProgress {
		t.Fatalf("redis info failed: %+v", r)
	}
	if d := ParseInfo("dragonfly_version:1.21.0\nserver_mode:standalone\n"); d.Engine != "dragonfly" || d.Mode != "standalone" {
		t.Fatalf("dragonfly info failed: %+v", d)
	}
	if k := ParseInfo("kvrocks_version:2.9.0\n"); k.Engine != "kvrocks" {
		t.Fatalf("kvrocks info failed: %+v", k)
	}
	if o := ParseInfo("server_name:Garnet\n"); o.Engine != "garnet" {
		t.Fatalf("server_name fallback failed: %+v", o)
	}
}

func TestAWSIAMCredentialsAndToken(t *testing.T) {
	// Env resolution
	envLookup := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}
	creds, err := resolveAWSCredentialsWith("", envLookup(map[string]string{
		"AWS_ACCESS_KEY_ID":     "AKIAIOSFODNN7EXAMPLE",
		"AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"AWS_SESSION_TOKEN":     "sess-tok",
	}), "")
	if err != nil || creds.AccessKeyID != "AKIAIOSFODNN7EXAMPLE" || creds.SessionToken != "sess-tok" {
		t.Fatalf("env creds failed: %+v err=%v", creds, err)
	}

	// Shared credentials & config files
	tmpHome := t.TempDir()
	awsDir := filepath.Join(tmpHome, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	credContent := "# comment\n[default]\naws_access_key_id = AKDEFAULT\naws_secret_access_key = SKDEFAULT\n"
	if err := os.WriteFile(filepath.Join(awsDir, "credentials"), []byte(credContent), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	cfgContent := "[profile prod]\naws_access_key_id = AKPROD\naws_secret_access_key = SKPROD\naws_session_token = STPROD\n"
	if err := os.WriteFile(filepath.Join(awsDir, "config"), []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cDef, err := resolveAWSCredentialsWith("", envLookup(nil), tmpHome)
	if err != nil || cDef.AccessKeyID != "AKDEFAULT" {
		t.Fatalf("default profile failed: %+v %v", cDef, err)
	}
	cProd, err := resolveAWSCredentialsWith("prod", envLookup(nil), tmpHome)
	if err != nil || cProd.AccessKeyID != "AKPROD" || cProd.SessionToken != "STPROD" {
		t.Fatalf("prod config profile failed: %+v %v", cProd, err)
	}
	if _, err := resolveAWSCredentialsWith("missing", envLookup(nil), tmpHome); exitcode.CodeOf(err) != exitcode.Auth {
		t.Fatalf("expected Auth exitcode for missing profile, got %v", err)
	}

	// Token generation
	fixedNow := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	tok, err := GenerateElastiCacheIAMToken("my-cache", "iam-user", "us-east-1", creds, fixedNow)
	if err != nil {
		t.Fatalf("GenerateElastiCacheIAMToken error: %v", err)
	}
	if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
		t.Fatalf("token must not have scheme prefix: %s", tok)
	}
	wantPrefix := "my-cache/?Action=connect&User=iam-user&X-Amz-Algorithm=AWS4-HMAC-SHA256&"
	if !strings.HasPrefix(tok, wantPrefix) {
		t.Fatalf("token prefix mismatch:\n got: %s\nwant: %s", tok, wantPrefix)
	}
	for _, needle := range []string{
		"X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260315%2Fus-east-1%2Felasticache%2Faws4_request",
		"X-Amz-Date=20260315T120000Z",
		"X-Amz-Expires=900",
		"X-Amz-Security-Token=sess-tok",
		"X-Amz-SignedHeaders=host",
		"&X-Amz-Signature=",
	} {
		if !strings.Contains(tok, needle) {
			t.Fatalf("token missing %q: %s", needle, tok)
		}
	}

	// Deterministic signature check and SigV4 canonical host lowercasing.
	tok2, err := GenerateElastiCacheIAMToken("my-cache", "iam-user", "us-east-1", creds, fixedNow)
	if err != nil || tok != tok2 {
		t.Fatalf("token not deterministic: %v vs %v", tok, tok2)
	}
	tokUpper, err := GenerateElastiCacheIAMToken("My-Cache", "iam-user", "us-east-1", creds, fixedNow)
	if err != nil {
		t.Fatalf("mixed-case cache token error: %v", err)
	}
	_, sigLower, _ := strings.Cut(tok, "&X-Amz-Signature=")
	_, sigUpper, _ := strings.Cut(tokUpper, "&X-Amz-Signature=")
	if sigLower == "" || sigLower != sigUpper {
		t.Fatalf("expected lowercased canonical host signature match: %q vs %q", sigLower, sigUpper)
	}

	// Dynamic SSO / assumed-role profile guidance.
	ssoCfg := "[profile sso-prod]\nsso_start_url = https://example.awsapps.com/start\nsso_session = corp\n"
	if err := os.WriteFile(filepath.Join(awsDir, "config"), []byte(cfgContent+"\n"+ssoCfg), 0o600); err != nil {
		t.Fatalf("write sso config: %v", err)
	}
	_, ssoErr := resolveAWSCredentialsWith("sso-prod", envLookup(nil), tmpHome)
	wantSSOMsg := `AWS profile "sso-prod" uses dynamic SSO/assumed-role credentials; export temporary env credentials first with: eval "$(aws configure export-credentials --profile sso-prod --format env)"`
	if exitcode.CodeOf(ssoErr) != exitcode.Auth || ssoErr.Error() != wantSSOMsg {
		t.Fatalf("unexpected SSO error: %v", ssoErr)
	}

	// ECS/EKS container credentials endpoint with authorization token and token file.
	var gotAuth string
	credSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"AccessKeyId":"ASIACONTAINER","SecretAccessKey":"secret-container","Token":"tok-container"}`))
	}))
	defer credSrv.Close()

	cCreds, err := resolveAWSCredentialsWith("", envLookup(map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": credSrv.URL + "/v1/creds",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":  "Bearer direct-tok",
	}), tmpHome)
	if err != nil || cCreds.AccessKeyID != "ASIACONTAINER" || cCreds.SessionToken != "tok-container" || gotAuth != "Bearer direct-tok" {
		t.Fatalf("container creds failed: %+v auth=%q err=%v", cCreds, gotAuth, err)
	}

	tokFile := filepath.Join(tmpHome, "eks-token")
	if err := os.WriteFile(tokFile, []byte("file-auth-token\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	cCredsFile, err := resolveAWSCredentialsWith("", envLookup(map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI":     credSrv.URL + "/v1/creds",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": tokFile,
	}), tmpHome)
	if err != nil || cCredsFile.AccessKeyID != "ASIACONTAINER" || gotAuth != "file-auth-token" {
		t.Fatalf("container creds token file failed: %+v auth=%q err=%v", cCredsFile, gotAuth, err)
	}

	if _, err := resolveAWSCredentialsWith("", envLookup(map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.169.254/latest/meta-data/",
	}), tmpHome); exitcode.CodeOf(err) != exitcode.Auth {
		t.Fatalf("expected Auth rejection for disallowed container creds host, got %v", err)
	}
	if relURL, err := containerCredentialsURL(envLookup(map[string]string{
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc",
	})); err != nil || relURL != "http://169.254.170.2/v2/credentials/abc" {
		t.Fatalf("unexpected relative container creds URL: %q err=%v", relURL, err)
	}

	// Missing input validations
	if _, err := GenerateElastiCacheIAMToken("", "u", "us-east-1", creds, fixedNow); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for empty cache name: %v", err)
	}
	if _, err := GenerateElastiCacheIAMToken("c", "", "us-east-1", creds, fixedNow); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for empty user: %v", err)
	}
	if _, err := GenerateElastiCacheIAMToken("c", "u", "", creds, fixedNow); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for empty region: %v", err)
	}
	if _, err := GenerateElastiCacheIAMToken("c", "u", "us-east-1", AWSCredentials{}, fixedNow); exitcode.CodeOf(err) != exitcode.Auth {
		t.Fatalf("expected Auth for empty creds: %v", err)
	}
}

func TestClientAuthSelectErrorsAndPoolRetry(t *testing.T) {
	var seenAuth, seenSelect atomic.Int32
	var failOnce atomic.Bool

	srv := startMockServer(t, nil, func(args []string) string {
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "AUTH":
			seenAuth.Add(1)
			if len(args) == 3 && args[1] == "alice" && args[2] == "secret" {
				return "+OK\r\n"
			}
			if len(args) == 2 && args[1] == "legacy" {
				return "+OK\r\n"
			}
			return "-WRONGPASS invalid username-password pair\r\n"
		case "SELECT":
			seenSelect.Add(1)
			return "+OK\r\n"
		case "PING":
			if failOnce.Swap(false) {
				return "__CLOSE__"
			}
			return "+PONG\r\n"
		case "GET":
			switch args[1] {
			case "oom":
				return "-OOM command not allowed\r\n"
			case "wrongtype":
				return "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"
			case "noperm":
				return "-NOPERM no permission\r\n"
			default:
				return bulk("val")
			}
		default:
			return "-ERR unknown command\r\n"
		}
	})

	// Validation errors in New
	if _, err := New(nil); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for nil target: %v", err)
	}
	if _, err := New(&config.ResolvedTarget{}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for empty addr: %v", err)
	}

	c, err := New(&config.ResolvedTarget{
		Addr:     srv.addr(),
		User:     "alice",
		Password: "secret",
		DB:       2,
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	if c.Target().Addr != srv.addr() {
		t.Fatalf("Target().Addr mismatch")
	}

	ctx := context.Background()
	v, err := c.Do(ctx, "PING")
	if err != nil || v.AsString() != "PONG" {
		t.Fatalf("PING failed: %+v %v", v, err)
	}
	if seenAuth.Load() != 1 || seenSelect.Load() != 1 {
		t.Fatalf("expected 1 AUTH and 1 SELECT, got %d/%d", seenAuth.Load(), seenSelect.Load())
	}

	// Simulate idle pooled connection closed by server -> automatic single retry
	failOnce.Store(true)
	v, err = c.Do(ctx, "PING")
	if err != nil || v.AsString() != "PONG" {
		t.Fatalf("PING after stale conn close failed: %+v %v", v, err)
	}

	// Error exit code mapping
	if _, err := c.Do(ctx, "GET", "oom"); exitcode.CodeOf(err) != exitcode.Critical {
		t.Fatalf("OOM exitcode=%d, want Critical", exitcode.CodeOf(err))
	}
	if _, err := c.Do(ctx, "GET", "wrongtype"); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("WRONGTYPE exitcode=%d, want BadRequest", exitcode.CodeOf(err))
	}
	if _, err := c.Do(ctx, "GET", "noperm"); exitcode.CodeOf(err) != exitcode.Auth {
		t.Fatalf("NOPERM exitcode=%d, want Auth", exitcode.CodeOf(err))
	}

	// Legacy password auth
	cLeg, err := New(&config.ResolvedTarget{Addr: srv.addr(), Password: "legacy"})
	if err != nil {
		t.Fatalf("New legacy: %v", err)
	}
	defer func() { _ = cLeg.Close() }()
	if _, err := cLeg.Do(ctx, "PING"); err != nil {
		t.Fatalf("legacy auth PING failed: %v", err)
	}

	// Bad password -> Auth error
	cBad, err := New(&config.ResolvedTarget{Addr: srv.addr(), Password: "wrong"})
	if err != nil {
		t.Fatalf("New bad: %v", err)
	}
	defer func() { _ = cBad.Close() }()
	if _, err := cBad.Do(ctx, "PING"); exitcode.CodeOf(err) != exitcode.Auth {
		t.Fatalf("bad pass exitcode=%d, want Auth", exitcode.CodeOf(err))
	}

	// Closed client returns Connection error
	_ = c.Close()
	if _, err := c.Do(ctx, "PING"); exitcode.CodeOf(err) != exitcode.Connection {
		t.Fatalf("closed client exitcode=%d, want Connection", exitcode.CodeOf(err))
	}
}

func TestClientTLSAndAWSIAMHandshake(t *testing.T) {
	caPEM, serverCert, clientCertPEM, clientKeyPEM := generateTestPKI(t)
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.pem")
	certPath := filepath.Join(tmpDir, "client.pem")
	keyPath := filepath.Join(tmpDir, "client-key.pem")
	badPEMPath := filepath.Join(tmpDir, "bad.pem")
	_ = os.WriteFile(caPath, caPEM, 0o600)
	_ = os.WriteFile(certPath, clientCertPEM, 0o600)
	_ = os.WriteFile(keyPath, clientKeyPEM, 0o600)
	_ = os.WriteFile(badPEMPath, []byte("not-a-pem"), 0o600)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	var gotIAMToken string
	srv := startMockServer(t, serverTLS, func(args []string) string {
		if strings.EqualFold(args[0], "AUTH") && len(args) == 3 {
			gotIAMToken = args[2]
			return "+OK\r\n"
		}
		return "+PONG\r\n"
	})

	// Bad TLS config validations
	if _, err := New(&config.ResolvedTarget{Addr: srv.addr(), TLS: true, CACert: filepath.Join(tmpDir, "missing.pem")}); err == nil {
		t.Fatal("expected error for missing CA file")
	}
	if _, err := New(&config.ResolvedTarget{Addr: srv.addr(), TLS: true, CACert: badPEMPath}); err == nil {
		t.Fatal("expected error for invalid CA PEM")
	}
	if _, err := New(&config.ResolvedTarget{Addr: srv.addr(), TLS: true, Cert: certPath}); err == nil {
		t.Fatal("expected error for missing mTLS key")
	}
	if _, err := New(&config.ResolvedTarget{Addr: srv.addr(), TLS: true, Cert: badPEMPath, Key: badPEMPath}); err == nil {
		t.Fatal("expected error for invalid keypair")
	}

	c, err := New(&config.ResolvedTarget{
		Addr:         srv.addr(),
		TLS:          true,
		CACert:       caPath,
		Cert:         certPath,
		Key:          keyPath,
		ServerName:   "localhost",
		AWSIAM:       true,
		AWSRegion:    "us-west-2",
		AWSCacheName: "demo-valkey",
		AWSUser:      "svc-reader",
		Timeout:      3 * time.Second,
	})
	if err != nil {
		t.Fatalf("New mTLS: %v", err)
	}
	c.awsCredResolver = func(string) (AWSCredentials, error) {
		return AWSCredentials{AccessKeyID: "AKIA1234567890EXAMPLE", SecretAccessKey: "secret-key"}, nil
	}
	defer func() { _ = c.Close() }()

	val, err := c.Do(context.Background(), "PING")
	if err != nil || val.AsString() != "PONG" {
		t.Fatalf("mTLS+IAM PING failed: %+v %v", val, err)
	}
	if !strings.HasPrefix(gotIAMToken, "demo-valkey/?Action=connect&User=svc-reader&X-Amz-Algorithm=AWS4-HMAC-SHA256&") {
		t.Fatalf("unexpected IAM token sent in AUTH: %s", gotIAMToken)
	}
}

func generateTestPKI(t *testing.T) (caPEM []byte, serverCert tls.Certificate, clientCertPEM, clientKeyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	signLeaf := func(serial int64, cn string, usage x509.ExtKeyUsage) ([]byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("gen leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}

	sCertPEM, sKeyPEM := signLeaf(2, "server", x509.ExtKeyUsageServerAuth)
	serverCert, err = tls.X509KeyPair(sCertPEM, sKeyPEM)
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	clientCertPEM, clientKeyPEM = signLeaf(3, "client", x509.ExtKeyUsageClientAuth)
	return caPEM, serverCert, clientCertPEM, clientKeyPEM
}

func TestClientSentinelDiscovery(t *testing.T) {
	master := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "ROLE":
			return arr(bulk("master"), ":0\r\n", arr())
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.0\r\nrole:master\r\ndb0:keys=12,expires=2,avg_ttl=5000\r\n")
		default:
			return bulk("from-master")
		}
	})
	mHost, mPort, _ := net.SplitHostPort(master.addr())

	sentinel := startMockServer(t, nil, func(args []string) string {
		if len(args) == 3 && strings.EqualFold(args[0], "SENTINEL") && strings.EqualFold(args[1], "GET-MASTER-ADDR-BY-NAME") {
			if args[2] == "mymaster" {
				return arr(bulk(mHost), bulk(mPort))
			}
			return "$-1\r\n"
		}
		return "-ERR unexpected\r\n"
	})

	c, err := New(&config.ResolvedTarget{
		Addr:           sentinel.addr(),
		SentinelMaster: "mymaster",
	})
	if err != nil {
		t.Fatalf("New sentinel: %v", err)
	}
	defer func() { _ = c.Close() }()

	topo, err := c.DiscoverTopology(context.Background())
	if err != nil {
		t.Fatalf("DiscoverTopology sentinel: %v", err)
	}
	if topo.Mode != "sentinel" || len(topo.Nodes) != 1 || topo.Nodes[0].Addr != master.addr() {
		t.Fatalf("unexpected sentinel topo: %+v", topo)
	}

	// Missing sentinel master returns Connection error
	cMissing, _ := New(&config.ResolvedTarget{Addr: sentinel.addr(), SentinelMaster: "unknown"})
	defer func() { _ = cMissing.Close() }()
	if _, err := cMissing.Do(context.Background(), "PING"); exitcode.CodeOf(err) != exitcode.Connection {
		t.Fatalf("expected Connection error for missing sentinel master, got %v", err)
	}

	// Reject a resolved endpoint that still reports ROLE slave (mid-failover).
	demoted := startMockServer(t, nil, func(args []string) string {
		if strings.EqualFold(args[0], "ROLE") {
			return arr(bulk("slave"), bulk("127.0.0.1"), ":6379\r\n", bulk("connected"), ":0\r\n")
		}
		return "+PONG\r\n"
	})
	dHost, dPort, _ := net.SplitHostPort(demoted.addr())
	sentinelDemoted := startMockServer(t, nil, func(args []string) string {
		return arr(bulk(dHost), bulk(dPort))
	})
	cDemoted, _ := New(&config.ResolvedTarget{Addr: sentinelDemoted.addr(), SentinelMaster: "mymaster"})
	defer func() { _ = cDemoted.Close() }()
	if _, err := cDemoted.Do(context.Background(), "PING"); exitcode.CodeOf(err) != exitcode.Connection || !strings.Contains(err.Error(), "ROLE") {
		t.Fatalf("expected ROLE verification error for slave master, got %v", err)
	}

	// Gracefully tolerate servers where ROLE is disabled or unknown.
	noRoleMaster := startMockServer(t, nil, func(args []string) string {
		if strings.EqualFold(args[0], "ROLE") {
			return "-ERR unknown command 'ROLE'\r\n"
		}
		return "+PONG\r\n"
	})
	nrHost, nrPort, _ := net.SplitHostPort(noRoleMaster.addr())
	sentinelNoRole := startMockServer(t, nil, func(args []string) string {
		return arr(bulk(nrHost), bulk(nrPort))
	})
	cNoRole, _ := New(&config.ResolvedTarget{Addr: sentinelNoRole.addr(), SentinelMaster: "mymaster"})
	defer func() { _ = cNoRole.Close() }()
	if val, err := cNoRole.Do(context.Background(), "PING"); err != nil || val.AsString() != "PONG" {
		t.Fatalf("expected graceful fallback when ROLE is unknown, got val=%+v err=%v", val, err)
	}
}

func TestClusterRedirectsAndPipeline(t *testing.T) {
	var sawAsking atomic.Bool
	var sawReadOnly atomic.Int32

	nodeB := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "ASKING":
			sawAsking.Store(true)
			return "+OK\r\n"
		case "READONLY":
			sawReadOnly.Add(1)
			return "+OK\r\n"
		case "GET":
			if args[1] == "errkey" {
				return "-WRONGTYPE bad\r\n"
			}
			return bulk("value-from-B:" + args[1])
		default:
			return "+OK\r\n"
		}
	})

	var loopAddr string
	nodeA := startMockServer(t, nil, func(args []string) string {
		if strings.EqualFold(args[0], "GET") {
			switch args[1] {
			case "moved":
				return fmt.Sprintf("-MOVED 12182 %s\r\n", nodeB.addr())
			case "ask":
				return fmt.Sprintf("-ASK 12182 %s\r\n", nodeB.addr())
			case "loop":
				return fmt.Sprintf("-MOVED 1 %s\r\n", loopAddr)
			}
		}
		return "+OK\r\n"
	})
	loopAddr = nodeA.addr()

	c, err := New(&config.ResolvedTarget{Addr: nodeA.addr(), Cluster: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()
	ctx := context.Background()

	v, err := c.Do(ctx, "GET", "moved")
	if err != nil || v.AsString() != "value-from-B:moved" {
		t.Fatalf("MOVED redirect failed: %+v %v", v, err)
	}
	v, err = c.Do(ctx, "GET", "ask")
	if err != nil || v.AsString() != "value-from-B:ask" || !sawAsking.Load() {
		t.Fatalf("ASK redirect failed: %+v %v asking=%v", v, err, sawAsking.Load())
	}
	if _, err := c.Do(ctx, "GET", "loop"); exitcode.CodeOf(err) != exitcode.Connection {
		t.Fatalf("expected Connection on redirect loop, got %v", err)
	}

	// PipelineOnAddr with readOnlyReplica=true sends READONLY once and keeps inline errors
	vals, err := c.PipelineOnAddr(ctx, nodeB.addr(), true, [][]string{
		{"GET", "a"},
		{"GET", "errkey"},
		{"GET", "b"},
	})
	if err != nil || len(vals) != 3 {
		t.Fatalf("PipelineOnAddr failed: len=%d err=%v", len(vals), err)
	}
	if vals[0].AsString() != "value-from-B:a" || vals[1].Kind != resp.KindError || vals[2].AsString() != "value-from-B:b" {
		t.Fatalf("unexpected pipeline replies: %+v", vals)
	}
	// Second pipeline reuses readOnly connection without re-sending READONLY
	if _, err := c.PipelineOnAddr(ctx, nodeB.addr(), true, [][]string{{"GET", "c"}}); err != nil {
		t.Fatalf("second pipeline failed: %v", err)
	}
	if sawReadOnly.Load() != 1 {
		t.Fatalf("expected READONLY once, got %d", sawReadOnly.Load())
	}

	// Blocked write inside pipeline rejected before network send
	if _, err := c.PipelineOnAddr(ctx, nodeB.addr(), false, [][]string{{"GET", "a"}, {"SET", "a", "1"}}); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("expected BadRequest for write in pipeline, got %v", err)
	}
}

func TestTopologyClusterShardsSlotsAndScanTargets(t *testing.T) {
	infoFor := func(role string, keys int64, linkStatus string, syncInProg int) string {
		return bulk(fmt.Sprintf(
			"valkey_version:8.0.2\r\nredis_mode:cluster\r\ncluster_enabled:1\r\nrole:%s\r\nmaster_link_status:%s\r\nmaster_sync_in_progress:%d\r\ndb0:keys=%d,expires=5,avg_ttl=1000\r\n",
			role, linkStatus, syncInProg, keys,
		))
	}

	rep0 := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "READONLY", "PING":
			return "+PONG\r\n"
		case "INFO":
			return infoFor("slave", 100, "up", 0)
		default:
			return "+OK\r\n"
		}
	})
	rep1Unhealthy := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "READONLY", "PING":
			return "+PONG\r\n"
		case "INFO":
			return infoFor("slave", 200, "down", 1)
		default:
			return "+OK\r\n"
		}
	})
	prim1 := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return infoFor("master", 200, "", 0)
		default:
			return "+OK\r\n"
		}
	})

	p1Host, p1Port, _ := net.SplitHostPort(prim1.addr())
	r0Host, r0Port, _ := net.SplitHostPort(rep0.addr())
	r1Host, r1Port, _ := net.SplitHostPort(rep1Unhealthy.addr())

	var p0Addr string
	var useSlotsFallback atomic.Bool
	prim0 := startMockServer(t, nil, func(args []string) string {
		p0Host, p0Port, _ := net.SplitHostPort(p0Addr)
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return infoFor("master", 100, "", 0)
		case "CLUSTER":
			sub := strings.ToUpper(args[1])
			switch sub {
			case "INFO":
				return bulk("cluster_state:ok\r\ncluster_slots_assigned:16380\r\ncluster_slots_ok:16380\r\ncluster_slots_pfail:0\r\ncluster_slots_fail:0\r\ncluster_known_nodes:4\r\ncluster_size:2\r\n")
			case "SHARDS":
				if useSlotsFallback.Load() {
					return "-ERR unknown subcommand 'SHARDS'\r\n"
				}
				// RESP3 map reply for shard 0 + RESP2 flat array for shard 1
				s0 := "%2\r\n+slots\r\n*2\r\n:0\r\n:8191\r\n+nodes\r\n" + arr(
					fmt.Sprintf("%%5\r\n+id\r\n%s+endpoint\r\n%s+port\r\n:%s\r\n+role\r\n+master\r\n+health\r\n+online\r\n", bulk("id-p0"), bulk(p0Host), p0Port),
					fmt.Sprintf("%%5\r\n+id\r\n%s+endpoint\r\n%s+port\r\n:%s\r\n+role\r\n+replica\r\n+health\r\n+online\r\n", bulk("id-r0"), bulk(r0Host), r0Port),
				)
				s1 := arr(
					bulk("slots"), arr(":8192\r\n", ":16379\r\n"),
					bulk("nodes"), arr(
						arr(bulk("id"), bulk("id-p1"), bulk("ip"), bulk(p1Host), bulk("port"), ":"+p1Port+"\r\n", bulk("role"), bulk("master"), bulk("health"), bulk("online")),
						arr(bulk("id"), bulk("id-r1"), bulk("ip"), bulk(r1Host), bulk("port"), ":"+r1Port+"\r\n", bulk("role"), bulk("replica"), bulk("health"), bulk("online")),
					),
				)
				return arr(s0, s1)
			case "SLOTS":
				return arr(
					arr(":0\r\n", ":8191\r\n", arr(bulk(p0Host), ":"+p0Port+"\r\n", bulk("id-p0")), arr(bulk(r0Host), ":"+r0Port+"\r\n", bulk("id-r0"))),
					arr(":8192\r\n", ":16379\r\n", arr(bulk(p1Host), ":"+p1Port+"\r\n", bulk("id-p1")), arr(bulk(r1Host), ":"+r1Port+"\r\n", bulk("id-r1"))),
				)
			case "NODES":
				lines := []string{
					fmt.Sprintf("id-p0 %s@16379 myself,master - 0 0 1 connected 0-8191 [100->-id-p1]", p0Addr),
					fmt.Sprintf("id-r0 %s@16380 slave id-p0 0 0 1 connected", rep0.addr()),
					fmt.Sprintf("id-p1 %s@16381 master - 0 0 2 connected 8192-16379 [100-<-id-p0]", prim1.addr()),
					fmt.Sprintf("id-r1 %s@16382 slave id-p1 0 0 2 connected", rep1Unhealthy.addr()),
				}
				return bulk(strings.Join(lines, "\n"))
			}
		}
		return "+OK\r\n"
	})
	p0Addr = prim0.addr()

	c, err := New(&config.ResolvedTarget{Addr: prim0.addr()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()
	ctx := context.Background()

	// CLUSTER SHARDS discovery path.
	topo, err := c.DiscoverTopology(ctx)
	if err != nil {
		t.Fatalf("DiscoverTopology SHARDS: %v", err)
	}
	if topo.Mode != "cluster" || topo.ClusterState != "ok" || len(topo.Nodes) != 4 {
		t.Fatalf("unexpected cluster topo: %+v", topo)
	}
	if topo.UnassignedSlots != 4 || topo.MigratingSlots != 1 || topo.ImportingSlots != 1 {
		t.Fatalf("slot counts: unassigned=%d mig=%d imp=%d", topo.UnassignedSlots, topo.MigratingSlots, topo.ImportingSlots)
	}

	// ScanTargets preferring replicas: shard 0 picks rep0, shard 1 falls back to prim1.
	targets, usedReplica, err := c.ScanTargets(ctx, true)
	if err != nil {
		t.Fatalf("ScanTargets: %v", err)
	}
	if !usedReplica || len(targets) != 2 {
		t.Fatalf("ScanTargets usedReplica=%v len=%d", usedReplica, len(targets))
	}
	if !targets[0].IsReplica || targets[0].Addr != rep0.addr() || targets[0].PrimaryAddr != prim0.addr() {
		t.Fatalf("shard 0 target=%+v", targets[0])
	}
	if targets[1].IsReplica || targets[1].Addr != prim1.addr() {
		t.Fatalf("shard 1 should fallback to primary, got %+v", targets[1])
	}

	// Fallback to CLUSTER SLOTS when CLUSTER SHARDS fails.
	useSlotsFallback.Store(true)
	topo2, err := c.DiscoverTopology(ctx)
	if err != nil || len(topo2.Nodes) != 4 || topo2.UnassignedSlots != 4 {
		t.Fatalf("SLOTS fallback failed: %+v err=%v", topo2, err)
	}
}

func TestStandaloneReplicaAndDiagnostics(t *testing.T) {
	rep := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "READONLY":
			return "-ERR This instance has cluster support disabled\r\n"
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("redis_version:7.2.0\r\nrole:slave\r\nmaster_link_status:up\r\ndb0:keys=50,expires=10,avg_ttl=1000\r\n")
		default:
			return "+OK\r\n"
		}
	})
	rHost, rPort, _ := net.SplitHostPort(rep.addr())

	var restrictConfigACL atomic.Bool
	prim := startMockServer(t, nil, func(args []string) string {
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk(fmt.Sprintf(
				"valkey_version:8.0.0\r\nredis_mode:standalone\r\nrole:master\r\nconnected_slaves:1\r\nslave0:ip=%s,port=%s,state=online,offset=100,lag=0\r\ndb0:keys=50,expires=10,avg_ttl=1000\r\n",
				rHost, rPort,
			))
		case "SLOWLOG":
			return arr(
				arr(":10\r\n", ":1700000000\r\n", ":15000\r\n", arr(bulk("AUTH"), bulk("admin"), bulk("supersecret")), bulk("127.0.0.1:50000"), bulk("app1")),
				arr(":11\r\n", ":1700000010\r\n", ":25000\r\n", arr(bulk("GET"), bulk("k1")), bulk("127.0.0.1:50001"), bulk("app2")),
			)
		case "LATENCY":
			return arr(
				arr(bulk("command"), ":1700000000\r\n", ":12\r\n", ":55\r\n"),
				arr(bulk("fork"), ":1700000005\r\n", ":8\r\n", ":90\r\n"),
			)
		case "CLIENT":
			return bulk("id=1 addr=10.0.0.1:1000 name=web user=default db=0 age=100 idle=2 flags=N cmd=get qbuf=0 omem=1024 sub=0 psub=0 ssub=0\nid=2 addr=10.0.0.2:2000 name=worker user=svc db=1 age=200 idle=5 flags=N cmd=hscan qbuf=64 omem=8192 sub=1 psub=0 ssub=0\n")
		case "CONFIG":
			if restrictConfigACL.Load() {
				return "-ERR unknown command 'CONFIG'\r\n"
			}
			return arr(bulk("maxmemory"), bulk("1073741824"), bulk("requirepass"), bulk("topsecret"))
		case "ACL":
			if restrictConfigACL.Load() {
				return "-NOPERM this user has no permissions to run the 'acl|list' command\r\n"
			}
			return arr(bulk("user default on >myplaintextpass #abcdef123456 ~* +@all"))
		case "MODULE":
			return arr(arr(bulk("name"), bulk("ReJSON"), bulk("ver"), ":20600\r\n", bulk("path"), bulk("/usr/lib/rejson.so")))
		default:
			return "+OK\r\n"
		}
	})

	c, err := New(&config.ResolvedTarget{Addr: prim.addr()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()
	ctx := context.Background()

	// Standalone topology discovers attached replica
	topo, err := c.DiscoverTopology(ctx)
	if err != nil || topo.Mode != "standalone" || len(topo.Nodes) != 2 {
		t.Fatalf("standalone topo failed: %+v err=%v", topo, err)
	}

	// Slowlog redacts AUTH password
	slow, err := c.Slowlog(ctx, 10)
	if err != nil || len(slow) != 2 {
		t.Fatalf("Slowlog failed: %+v err=%v", slow, err)
	}
	if slow[0].ID != 11 {
		t.Fatalf("expected newest slowlog entry first, got ID=%d", slow[0].ID)
	}
	if slow[1].Args[2] != redact.RedactedPlaceholder {
		t.Fatalf("AUTH password not redacted in slowlog: %v", slow[1].Args)
	}

	// LatencyEvents sorted by MaxMs desc
	lat, err := c.LatencyEvents(ctx)
	if err != nil || len(lat) != 2 || lat[0].Event != "fork" || lat[0].MaxMs != 90 {
		t.Fatalf("LatencyEvents failed: %+v err=%v", lat, err)
	}

	// Clients sorted by OMemBytes desc
	cl, err := c.Clients(ctx, 1)
	if err != nil || len(cl) != 1 || cl[0].OMemBytes != 8192 || cl[0].Name != "worker" {
		t.Fatalf("Clients failed: %+v err=%v", cl, err)
	}

	// ConfigGet redacts requirepass
	cfg, warn, err := c.ConfigGet(ctx, "*")
	if err != nil || warn != "" || cfg["requirepass"] != redact.RedactedPlaceholder || cfg["maxmemory"] != "1073741824" {
		t.Fatalf("ConfigGet failed: cfg=%v warn=%q err=%v", cfg, warn, err)
	}

	// ACLList redacts passwords
	acls, warn, err := c.ACLList(ctx)
	if err != nil || warn != "" || len(acls) != 1 || strings.Contains(acls[0], "myplaintextpass") || strings.Contains(acls[0], "abcdef123456") {
		t.Fatalf("ACLList failed: acls=%v warn=%q err=%v", acls, warn, err)
	}

	// Modules
	mods, err := c.Modules(ctx)
	if err != nil || len(mods) != 1 || mods[0].Name != "ReJSON" || mods[0].Version != 20600 {
		t.Fatalf("Modules failed: %+v err=%v", mods, err)
	}

	// Restricted CONFIG/ACL returns graceful warning instead of error
	restrictConfigACL.Store(true)
	_, cfgWarn, err := c.ConfigGet(ctx, "")
	if err != nil || cfgWarn == "" {
		t.Fatalf("expected graceful warning for disabled CONFIG, got warn=%q err=%v", cfgWarn, err)
	}
	_, aclWarn, err := c.ACLList(ctx)
	if err != nil || aclWarn == "" {
		t.Fatalf("expected graceful warning for NOPERM ACL, got warn=%q err=%v", aclWarn, err)
	}
}

func TestStreams(t *testing.T) {
	var failConsumers atomic.Bool
	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.0\r\nrole:master\r\ndb0:keys=10,expires=1,avg_ttl=5000\r\n")
		case "SCAN":
			return arr(bulk("0"), arr(bulk("orders:events")))
		case "XLEN":
			return ":42\r\n"
		case "XINFO":
			if strings.EqualFold(args[1], "STREAM") {
				return arr(
					bulk("length"), ":42\r\n",
					bulk("groups"), ":1\r\n",
					bulk("radix-tree-keys"), ":2\r\n",
					bulk("radix-tree-nodes"), ":4\r\n",
					bulk("last-generated-id"), bulk("1700000000000-0"),
					bulk("first-entry"), arr(bulk("1699999999000-0"), arr(bulk("a"), bulk("1"))),
					bulk("last-entry"), arr(bulk("1700000000000-0"), arr(bulk("a"), bulk("2"))),
				)
			}
			if strings.EqualFold(args[1], "CONSUMERS") {
				if failConsumers.Load() {
					return "-NOPERM no access to XINFO CONSUMERS\r\n"
				}
				return arr(
					arr(bulk("name"), bulk("worker-b"), bulk("pending"), ":2\r\n", bulk("idle"), ":5000\r\n"),
					arr(bulk("name"), bulk("worker-a"), bulk("pending"), ":2\r\n", bulk("idle"), ":15000\r\n"),
					arr(bulk("name"), bulk("worker-dead\x1b[31m"), bulk("pending"), ":3\r\n", bulk("idle"), ":120000\r\n"),
					arr(bulk("name"), bulk("worker-idle"), bulk("pending"), ":0\r\n", bulk("idle"), ":900000\r\n"),
				)
			}
			return arr(arr(
				bulk("name"), bulk("workers"),
				bulk("consumers"), ":4\r\n",
				bulk("pending"), ":5\r\n",
				bulk("lag"), ":12\r\n",
				bulk("last-delivered-id"), bulk("1700000000000-0"),
				bulk("entries-read"), ":30\r\n",
			))
		case "XPENDING":
			return arr(
				":7\r\n",
				bulk("1699999999100-0"),
				bulk("1699999999900-0"),
				arr(
					arr(bulk("worker-b"), bulk("2")),
					arr(bulk("worker-dead\x1b[31m"), bulk("3")),
					arr(bulk("worker-zero"), bulk("0")),
				),
			)
		default:
			return "+OK\r\n"
		}
	})

	c, err := New(&config.ResolvedTarget{Addr: srv.addr()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()
	ctx := context.Background()

	streams, err := c.Streams(ctx, "", 0)
	if err != nil || len(streams) != 1 {
		t.Fatalf("Streams failed: %+v err=%v", streams, err)
	}
	st := streams[0]
	if st.Length != 42 || st.TotalPending != 7 || st.MaxLag != 12 || len(st.Groups) != 1 || st.Groups[0].PendingMinID != "1699999999100-0" {
		t.Fatalf("unexpected StreamInfo: %+v", st)
	}
	gotPC := st.Groups[0].PendingConsumers
	if len(gotPC) != 3 {
		t.Fatalf("expected 3 pending consumers, got %+v", gotPC)
	}
	if gotPC[0].Name != "worker-dead" || gotPC[0].Pending != 3 || gotPC[0].IdleMs != 120000 {
		t.Fatalf("unexpected first pending consumer: %+v", gotPC[0])
	}
	if gotPC[1].Name != "worker-a" || gotPC[1].Pending != 2 || gotPC[1].IdleMs != 15000 {
		t.Fatalf("unexpected second pending consumer (tie-broken by idle): %+v", gotPC[1])
	}
	if gotPC[2].Name != "worker-b" || gotPC[2].Pending != 2 || gotPC[2].IdleMs != 5000 {
		t.Fatalf("unexpected third pending consumer: %+v", gotPC[2])
	}

	// Fallback gracefully when XINFO CONSUMERS fails: XPENDING consumer breakdown still populated.
	failConsumers.Store(true)
	streams, err = c.Streams(ctx, "", 0)
	if err != nil || len(streams) != 1 {
		t.Fatalf("Streams fallback failed: %+v err=%v", streams, err)
	}
	fallbackPC := streams[0].Groups[0].PendingConsumers
	if len(fallbackPC) != 2 || fallbackPC[0].Name != "worker-dead" || fallbackPC[0].Pending != 3 || fallbackPC[0].IdleMs != 0 {
		t.Fatalf("unexpected fallback pending consumers: %+v", fallbackPC)
	}
}

func inspectKeyMockHandler(jsonStr string, vecBytes []byte) func(args []string) string {
	keyTypes := map[string]string{
		"missing":       "none",
		"str:json":      "string",
		"str:bin":       "string",
		"str:vec":       "string",
		"hash:1":        "hash",
		"list:1":        "list",
		"set:1":         "set",
		"zset:1":        "zset",
		"orders:events": "stream",
		"doc:1":         "ReJSON-RL",
	}
	return func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "XLEN":
			return ":42\r\n"
		case "XINFO":
			return arr(arr(
				bulk("name"), bulk("workers"),
				bulk("consumers"), ":3\r\n",
				bulk("pending"), ":5\r\n",
				bulk("lag"), ":12\r\n",
				bulk("last-delivered-id"), bulk("1700000000000-0"),
				bulk("entries-read"), ":30\r\n",
			))
		case "XREVRANGE":
			return arr(arr(bulk("1700000000000-0"), arr(bulk("event"), bulk("paid"), bulk("url"), bulk("https://user:pass@example.com/hook"))))
		case "TYPE":
			if typ, ok := keyTypes[args[1]]; ok {
				return "+" + typ + "\r\n"
			}
		case "PTTL":
			return ":60000\r\n"
		case "MEMORY":
			if args[2] == "str:bin" {
				return "-ERR unknown command 'MEMORY'\r\n"
			}
			return ":512\r\n"
		case "OBJECT":
			if strings.EqualFold(args[1], "ENCODING") {
				return bulk("embstr")
			}
			return ":15\r\n"
		case "STRLEN":
			switch args[1] {
			case "str:vec":
				return fmt.Sprintf(":%d\r\n", len(vecBytes))
			case "str:bin":
				return ":4\r\n"
			default:
				return fmt.Sprintf(":%d\r\n", len(jsonStr))
			}
		case "GETRANGE":
			switch args[1] {
			case "str:json":
				return bulk(jsonStr)
			case "str:bin":
				return bulk(string([]byte{0xff, 0xfe, 0x00, 0x80}))
			case "str:vec":
				return bulk(string(vecBytes))
			}
		case "HLEN":
			return ":5\r\n"
		case "HSCAN":
			return arr(bulk("0"), arr(bulk("f1"), bulk("v1"), bulk("f2"), bulk(string([]byte{0xff, 0x00}))))
		case "LLEN":
			return ":3\r\n"
		case "LRANGE":
			return arr(bulk("item1"), bulk("item2"))
		case "SCARD":
			return ":4\r\n"
		case "SSCAN":
			return arr(bulk("0"), arr(bulk("m1"), bulk("m2")))
		case "ZCARD":
			return ":3\r\n"
		case "ZRANGE":
			return arr(bulk("alice"), bulk("10.5"), bulk("bob"), bulk("20"))
		case "JSON.OBJKEYS":
			return arr(arr(bulk("b"), bulk("a")))
		case "JSON.OBJLEN":
			return arr(":2\r\n")
		case "JSON.GET":
			return bulk(`[{"a":1,"b":"https://u:p@host/x"}]`)
		}
		return "+OK\r\n"
	}
}

func TestInspectKey(t *testing.T) {
	jsonStr := `{"user":"alice","url":"redis://admin:pw@db:6379/0"}`
	// Construct a 64-dim float32 embedding vector (256 bytes, non-UTF8)
	vecBytes := make([]byte, 64*4)
	for i := range 64 {
		binary.LittleEndian.PutUint32(vecBytes[i*4:], math.Float32bits(float32(i)*0.015-0.4))
	}

	srv := startMockServer(t, nil, inspectKeyMockHandler(jsonStr, vecBytes))
	c, err := New(&config.ResolvedTarget{Addr: srv.addr()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()
	ctx := context.Background()

	// Inspect missing key
	ins, err := c.InspectKey(ctx, "missing", 10)
	if err != nil || ins.Exists || ins.Type != "none" {
		t.Fatalf("missing inspect: %+v err=%v", ins, err)
	}

	// Inspect JSON string (with secret redaction)
	ins, err = c.InspectKey(ctx, "str:json", 10)
	if err != nil || !ins.Exists || len(ins.JSONKeys) != 2 || ins.JSONKeys[0] != "url" || strings.Contains(ins.StringPreview, "pw@") {
		t.Fatalf("str:json inspect: %+v err=%v", ins, err)
	}

	// Inspect binary string + MEMORY USAGE warning fallback
	ins, err = c.InspectKey(ctx, "str:bin", 10)
	if err != nil || !ins.IsBinary || ins.StringPreview != "<binary 4 bytes>" || len(ins.Warnings) == 0 {
		t.Fatalf("str:bin inspect: %+v err=%v", ins, err)
	}

	// Inspect float32 vector embedding
	ins, err = c.InspectKey(ctx, "str:vec", 10)
	if err != nil || !ins.IsVector || ins.VectorDims != 64 {
		t.Fatalf("str:vec inspect: %+v err=%v", ins, err)
	}

	// Inspect hash
	ins, err = c.InspectKey(ctx, "hash:1", 2)
	if err != nil || len(ins.HashFields) != 2 || !ins.Truncated || ins.HashFields[1].Value != "<binary 2 bytes>" {
		t.Fatalf("hash inspect: %+v err=%v", ins, err)
	}

	// Inspect list
	ins, err = c.InspectKey(ctx, "list:1", 2)
	if err != nil || len(ins.ListItems) != 2 || !ins.Truncated {
		t.Fatalf("list inspect: %+v err=%v", ins, err)
	}

	// Inspect set
	ins, err = c.InspectKey(ctx, "set:1", 2)
	if err != nil || len(ins.SetMembers) != 2 || !ins.Truncated {
		t.Fatalf("set inspect: %+v err=%v", ins, err)
	}

	// Inspect zset
	ins, err = c.InspectKey(ctx, "zset:1", 2)
	if err != nil || len(ins.ZSetMembers) != 2 || ins.ZSetMembers[0].Score != 10.5 || !ins.Truncated {
		t.Fatalf("zset inspect: %+v err=%v", ins, err)
	}

	// Inspect stream
	ins, err = c.InspectKey(ctx, "orders:events", 5)
	if err != nil || len(ins.StreamEntries) != 1 || len(ins.StreamGroups) != 1 || strings.Contains(ins.StreamEntries[0].Fields["url"], "pass@") {
		t.Fatalf("stream inspect: %+v err=%v", ins, err)
	}

	// Inspect ReJSON-RL
	ins, err = c.InspectKey(ctx, "doc:1", 5)
	if err != nil || len(ins.JSONKeys) != 2 || ins.JSONKeys[0] != "a" || strings.Contains(ins.StringPreview, "u:p@") {
		t.Fatalf("json inspect: %+v err=%v", ins, err)
	}

	if ins.Length != 2 {
		t.Fatalf("json length=%d", ins.Length)
	}
}

func TestInspectKeyLargeJSONSkipsJSONGet(t *testing.T) {
	var jsonGetCalls atomic.Int32
	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "TYPE":
			return "+ReJSON-RL\r\n"
		case "PTTL":
			return ":-1\r\n"
		case "MEMORY":
			return ":131072\r\n"
		case "OBJECT":
			return bulk("raw")
		case "JSON.OBJKEYS":
			return arr(arr(bulk("meta"), bulk("payload")))
		case "JSON.OBJLEN":
			return ":2\r\n"
		case "JSON.GET":
			jsonGetCalls.Add(1)
			return bulk(`{"huge":"payload"}`)
		default:
			return "+OK\r\n"
		}
	})
	c, err := New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	ins, err := c.InspectKey(context.Background(), "doc:huge", 10)
	if err != nil {
		t.Fatalf("InspectKey doc:huge: %v", err)
	}
	if jsonGetCalls.Load() != 0 {
		t.Fatalf("expected JSON.GET skipped for >64KB JSON key, got %d call(s)", jsonGetCalls.Load())
	}
	if !ins.Truncated || ins.Length != 2 || len(ins.JSONKeys) != 2 || ins.StringPreview != "" {
		t.Fatalf("unexpected large JSON inspect result: %+v", ins)
	}
	wantWarn := "JSON value exceeds 64 KB bounded preview limit; skipped JSON.GET payload fetch"
	if len(ins.Warnings) == 0 || ins.Warnings[len(ins.Warnings)-1] != wantWarn {
		t.Fatalf("expected warning %q, got %v", wantWarn, ins.Warnings)
	}
}

func TestProbeNodeMeasuresWarmPingRTT(t *testing.T) {
	var (
		mu    sync.Mutex
		order []string
	)
	srv := startMockServer(t, nil, func(args []string) string {
		cmd := strings.ToUpper(args[0])
		mu.Lock()
		order = append(order, cmd)
		mu.Unlock()
		switch cmd {
		case "AUTH":
			time.Sleep(40 * time.Millisecond)
			return "+OK\r\n"
		case "INFO":
			return bulk("valkey_version:8.1.0\r\nrole:master\r\ndb0:keys=5,expires=0,avg_ttl=0\r\n")
		case "PING":
			return "+PONG\r\n"
		default:
			return "+OK\r\n"
		}
	})
	c, err := New(&config.ResolvedTarget{Addr: srv.addr(), Password: "pw", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	topo, err := c.DiscoverTopology(context.Background())
	if err != nil {
		t.Fatalf("DiscoverTopology: %v", err)
	}
	mu.Lock()
	gotOrder := append([]string(nil), order...)
	mu.Unlock()
	if len(gotOrder) < 3 || gotOrder[0] != "AUTH" || gotOrder[1] != "INFO" || gotOrder[2] != "PING" {
		t.Fatalf("expected AUTH -> INFO -> PING warm-pool sequence, got %v", gotOrder)
	}
	if topo.Nodes[0].PingRTTMillis >= 35.0 {
		t.Fatalf("expected warm PingRTTMillis without 40ms cold AUTH latency, got %.2fms", topo.Nodes[0].PingRTTMillis)
	}
}

func TestClientPipelineRetryAuthAndClusterFallback(t *testing.T) {
	// ResolveAWSCredentials via real env
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAENVTEST123456789")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-from-env")
	t.Setenv("AWS_SESSION_TOKEN", "")
	envCreds, err := ResolveAWSCredentials("")
	if err != nil || envCreds.AccessKeyID != "AKIAENVTEST123456789" {
		t.Fatalf("ResolveAWSCredentials env failed: %+v err=%v", envCreds, err)
	}

	// Pipeline retry on stale connection + empty pipeline + Sentinel with password
	var closeNextPipe atomic.Bool
	var selectErr atomic.Bool
	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			return "+OK\r\n"
		case "SELECT":
			if selectErr.Load() {
				return "-ERR invalid DB index\r\n"
			}
			return "+OK\r\n"
		case "SENTINEL":
			if args[2] == "err" {
				return "-ERR sentinel failure\r\n"
			}
			return arr(bulk("127.0.0.1"), bulk("6379"))
		case "GET":
			if closeNextPipe.Swap(false) {
				return "__CLOSE__"
			}
			return bulk("ok:" + args[1])
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("valkey_version:8.0.0\r\ncluster_enabled:1\r\n")
		case "CLUSTER":
			switch strings.ToUpper(args[1]) {
			case "SHARDS", "SLOTS":
				return "-ERR disabled\r\n"
			case "NODES":
				return bulk("n1 127.0.0.1:6379@16379,node1 myself,master - 0 0 1 connected 0-100 101\n")
			case "INFO":
				return bulk("cluster_state:ok\r\n")
			}
		case "MODULE":
			return "-ERR unknown command 'MODULE'\r\n"
		}
		return "+OK\r\n"
	})

	ctx := context.Background()

	// Empty pipeline
	c, err := New(&config.ResolvedTarget{Addr: srv.addr(), Password: "pw"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	if vals, err := c.PipelineOnAddr(ctx, srv.addr(), false, nil); err != nil || vals != nil {
		t.Fatalf("empty pipeline: %v %v", vals, err)
	}
	// Warm pool then close conn on next pipeline to exercise pipeline retry
	if _, err := c.PipelineOnAddr(ctx, srv.addr(), false, [][]string{{"GET", "1"}}); err != nil {
		t.Fatalf("warm pipeline: %v", err)
	}
	closeNextPipe.Store(true)
	vals, err := c.PipelineOnAddr(ctx, srv.addr(), false, [][]string{{"GET", "2"}})
	if err != nil || len(vals) != 1 || vals[0].AsString() != "ok:2" {
		t.Fatalf("pipeline retry failed: %+v err=%v", vals, err)
	}

	// DoOnAddr blocked command and RESP error
	if _, err := c.DoOnAddr(ctx, srv.addr(), false, "SET", "k", "v"); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("DoOnAddr blocked write code=%d", exitcode.CodeOf(err))
	}
	if _, err := c.DoOnAddr(ctx, srv.addr(), false, "CLUSTER", "SLOTS"); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("DoOnAddr error code=%d", exitcode.CodeOf(err))
	}

	// Canceled context
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.Do(canceledCtx, "PING"); exitcode.CodeOf(err) != exitcode.Connection {
		t.Fatalf("canceled ctx exitcode=%d", exitcode.CodeOf(err))
	}

	// SELECT error during dial
	selectErr.Store(true)
	cSelErr, _ := New(&config.ResolvedTarget{Addr: srv.addr(), DB: 99})
	defer func() { _ = cSelErr.Close() }()
	if _, err := cSelErr.Do(ctx, "PING"); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("SELECT error code=%d", exitcode.CodeOf(err))
	}
	selectErr.Store(false)

	// Authenticated Sentinel discovery + error reply
	cSentErr, _ := New(&config.ResolvedTarget{Addr: srv.addr(), Password: "pw", SentinelMaster: "err"})
	defer func() { _ = cSentErr.Close() }()
	if _, err := cSentErr.Do(ctx, "PING"); exitcode.CodeOf(err) != exitcode.BadRequest {
		t.Fatalf("sentinel err code=%d", exitcode.CodeOf(err))
	}

	// Cluster topology fallback to CLUSTER NODES only + Modules unsupported command
	topo, err := c.DiscoverTopology(ctx)
	if err != nil || topo.ClusterSize != 1 || topo.UnassignedSlots != totalHashSlots-102 {
		t.Fatalf("CLUSTER NODES fallback topo=%+v err=%v", topo, err)
	}
	mods, err := c.Modules(ctx)
	if err != nil || len(mods) != 0 {
		t.Fatalf("unsupported MODULE LIST should return empty slice: %+v err=%v", mods, err)
	}

	// Unreachable server returns Connection error
	cDead, _ := New(&config.ResolvedTarget{Addr: "127.0.0.1:1", Timeout: 200 * time.Millisecond})
	defer func() { _ = cDead.Close() }()
	if _, err := cDead.DiscoverTopology(ctx); exitcode.CodeOf(err) != exitcode.Connection {
		t.Fatalf("unreachable server code=%d", exitcode.CodeOf(err))
	}
}

func TestStreamsMultiPageAndInspectHelpers(t *testing.T) {
	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "INFO":
			return bulk("redis_version:7.2.0\r\nrole:master\r\n")
		case "SCAN":
			if args[1] == "0" {
				return arr(bulk("10"), arr(bulk("s:a"), bulk("s:b")))
			}
			return arr(bulk("0"), arr(bulk("s:b"), bulk("s:c")))
		case "XLEN":
			switch args[1] {
			case "s:a":
				return ":5\r\n"
			case "s:b":
				return ":20\r\n"
			default:
				return ":10\r\n"
			}
		case "XINFO":
			if strings.EqualFold(args[1], "STREAM") {
				return arr(bulk("length"), ":10\r\n", bulk("groups"), ":1\r\n")
			}
			pending := ":0\r\n"
			if args[2] == "s:c" {
				pending = ":9\r\n"
			}
			return arr(arr(bulk("name"), bulk("g1"), bulk("consumers"), ":1\r\n", bulk("pending"), pending, bulk("lag"), ":1\r\n"))
		case "XPENDING":
			if args[1] == "s:c" {
				return arr(":9\r\n", bulk("1-0"), bulk("9-0"), arr())
			}
			return arr(":0\r\n", "$-1\r\n", "$-1\r\n", arr())
		case "TYPE":
			switch args[1] {
			case "bigjson":
				return "+ReJSON-RL\r\n"
			case "errhash":
				return "+hash\r\n"
			case "errlist":
				return "+list\r\n"
			case "errset":
				return "+set\r\n"
			case "errzset":
				return "+zset\r\n"
			case "errstr":
				return "+string\r\n"
			}
			return "+none\r\n"
		case "PTTL":
			return ":-1\r\n"
		case "MEMORY":
			return ":128\r\n"
		case "OBJECT":
			return bulk("raw")
		case "JSON.OBJKEYS":
			return arr(arr(bulk("k1"), bulk("k2"), bulk("k3")))
		case "JSON.OBJLEN":
			return ":3\r\n"
		case "JSON.GET":
			return bulk(strings.Repeat("x", maxStringPreviewByte+50))
		case "GETRANGE", "HSCAN", "LRANGE", "SSCAN", "ZRANGE":
			return "-ERR simulated read error\r\n"
		default:
			return ":1\r\n"
		}
	})

	c, _ := New(&config.ResolvedTarget{Addr: srv.addr()})
	defer func() { _ = c.Close() }()
	ctx := context.Background()

	// Multi-page SCAN + dedup + sorting (s:c has pending 9 so it sorts first)
	streams, err := c.Streams(ctx, "s:*", 2)
	if err != nil || len(streams) != 2 {
		t.Fatalf("Streams multi-page failed: %+v err=%v", streams, err)
	}
	if streams[0].Key != "s:b" && streams[0].Key != "s:a" {
		t.Fatalf("unexpected stream key: %+v", streams)
	}
	streamsAll, err := c.Streams(ctx, "s:*", 10)
	if err != nil || len(streamsAll) != 3 || streamsAll[0].Key != "s:c" {
		t.Fatalf("Streams all failed: %+v err=%v", streamsAll, err)
	}

	// JSON truncation (> maxStringPreviewByte) and warning paths on inspect errors
	insJSON, err := c.InspectKey(ctx, "bigjson", 2)
	if err != nil || !insJSON.Truncated || len(insJSON.JSONKeys) != 2 || len(insJSON.StringPreview) != maxStringPreviewByte {
		t.Fatalf("bigjson inspect: %+v err=%v", insJSON, err)
	}
	for _, k := range []string{"errstr", "errhash", "errlist", "errset", "errzset"} {
		ins, err := c.InspectKey(ctx, k, 5)
		if err != nil || len(ins.Warnings) == 0 {
			t.Fatalf("expected warning for %s, got %+v err=%v", k, ins, err)
		}
	}

	// Helper unit coverage for binary/vector/json edge cases
	if !isBinaryPayload([]byte{0x01, 0x02, 0x03, 'a'}) {
		t.Fatal("high control-byte payload should be detected as binary")
	}
	if isBinaryPayload(nil) {
		t.Fatal("empty payload must not be binary")
	}
	ascii128 := []byte(strings.Repeat("abcd", 32))
	if _, ok := detectFloat32Vector(ascii128, 128); ok {
		t.Fatal("pure printable ASCII must not be detected as float32 vector")
	}
	if !hasNullByte([]byte{'a', 0, 'b'}) || hasNullByte([]byte("abc")) {
		t.Fatal("hasNullByte mismatch")
	}
	if keys := extractJSONTopKeys([]byte(`{"c":1,"a":2,"b":3}`), 2); len(keys) != 2 || keys[0] != "a" || keys[1] != "b" {
		t.Fatalf("extractJSONTopKeys limit mismatch: %v", keys)
	}
	if keys := extractJSONTopKeys([]byte(`not json`), 5); keys != nil {
		t.Fatalf("non-json should return nil: %v", keys)
	}
	if n := parseInt64("bad"); n != 0 {
		t.Fatalf("parseInt64 bad = %d", n)
	}
	if f := parseFloat64("bad"); f != 0 {
		t.Fatalf("parseFloat64 bad = %f", f)
	}
}

func TestTLSIPHandshakeAndUnpinnedHostnameRefusal(t *testing.T) {
	tmpDir := t.TempDir()
	caPEM, serverCert, _, _ := generateTestPKI(t)
	caPath := filepath.Join(tmpDir, "ca.pem")
	_ = os.WriteFile(caPath, caPEM, 0o600)

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
	}
	peerSrv := startMockServer(t, serverTLS, func(args []string) string {
		return "+PONG-PEER\r\n"
	})
	_, peerPort, _ := net.SplitHostPort(peerSrv.addr())

	srv := startMockServer(t, serverTLS, func(args []string) string {
		if strings.EqualFold(args[0], "GET") && len(args) > 1 && args[1] == "redir" {
			return fmt.Sprintf("-MOVED 100 localhost:%s\r\n", peerPort)
		}
		return "+PONG\r\n"
	})

	// Connecting to 127.0.0.1 with --cacert and ExplicitSNI=false validates IP SAN on seed
	// and per-node DNS SAN ("localhost") on redirected peer!
	c, err := New(&config.ResolvedTarget{
		Addr:    srv.addr(),
		TLS:     true,
		CACert:  caPath,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New TLS IP client: %v", err)
	}
	defer func() { _ = c.Close() }()

	val, err := c.Do(context.Background(), "PING")
	if err != nil || val.AsString() != "PONG" {
		t.Fatalf("TLS IP-literal PING failed: val=%+v err=%v", val, err)
	}

	// Redirect from IP target to peer DNS hostname with matching CA-signed cert succeeds via per-node SNI.
	val, err = c.Do(context.Background(), "GET", "redir")
	if err != nil || val.AsString() != "PONG-PEER" {
		t.Fatalf("expected per-node SNI redirect to localhost peer to succeed, got val=%+v err=%v", val, err)
	}

	// ExplicitSNI=true pins ServerName and fails handshake when cert SAN does not match.
	cPinnedBad, err := New(&config.ResolvedTarget{
		Addr:        srv.addr(),
		TLS:         true,
		CACert:      caPath,
		ServerName:  "wrong.example.internal",
		ExplicitSNI: true,
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New TLS pinned client: %v", err)
	}
	defer func() { _ = cPinnedBad.Close() }()
	if _, err := cPinnedBad.Do(context.Background(), "PING"); exitcode.CodeOf(err) != exitcode.Connection {
		t.Fatalf("expected TLS handshake failure with mismatched ExplicitSNI, got %v", err)
	}
}

func TestPeerAddrValidationSSRFAndTopologyCap(t *testing.T) {
	cTCP, _ := New(&config.ResolvedTarget{Network: "tcp", Addr: "127.0.0.1:6379"})
	cUnix, _ := New(&config.ResolvedTarget{Network: "unix", Addr: "/tmp/valkey.sock"})
	cLinkLocal, _ := New(&config.ResolvedTarget{Network: "tcp", Addr: "169.254.1.10:6379"})

	if err := cUnix.validatePeerAddr("127.0.0.1:6379"); exitcode.CodeOf(err) != exitcode.Connection {
		t.Fatalf("expected unix socket peer redirect refused, got %v", err)
	}
	for _, bad := range []string{"", "no-port", ":6379", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:abc"} {
		if err := cTCP.validatePeerAddr(bad); exitcode.CodeOf(err) != exitcode.Connection {
			t.Fatalf("expected invalid peer addr %q refused, got %v", bad, err)
		}
	}
	for _, ll := range []string{"169.254.169.254:6379", "[::ffff:169.254.169.254]:6379", "[fe80::1]:6379", "[fe80::1%eth0]:6379"} {
		if err := cTCP.validatePeerAddr(ll); err == nil || !strings.Contains(err.Error(), "link-local") {
			t.Fatalf("expected link-local %q refused, got %v", ll, err)
		}
	}
	if err := cLinkLocal.validatePeerAddr("169.254.1.11:6379"); err != nil {
		t.Fatalf("link-local initial target should allow link-local peer, got %v", err)
	}

	// MOVED redirect to link-local metadata IP blocked.
	srvMoved := startMockServer(t, nil, func(_ []string) string {
		return "-MOVED 42 169.254.169.254:6379\r\n"
	})
	cMoved, _ := New(&config.ResolvedTarget{Addr: srvMoved.addr(), Timeout: 2 * time.Second})
	defer func() { _ = cMoved.Close() }()
	if _, err := cMoved.Do(context.Background(), "GET", "k"); err == nil || !strings.Contains(err.Error(), "link-local") {
		t.Fatalf("expected MOVED link-local refused, got %v", err)
	}

	// Sentinel master discovery returning link-local IP blocked.
	srvSent := startMockServer(t, nil, func(_ []string) string {
		return arr(bulk("169.254.169.254"), bulk("6379"))
	})
	cSent, _ := New(&config.ResolvedTarget{Addr: srvSent.addr(), SentinelMaster: "mymaster", Timeout: 2 * time.Second})
	defer func() { _ = cSent.Close() }()
	if _, err := cSent.Do(context.Background(), "PING"); err == nil || !strings.Contains(err.Error(), "link-local") {
		t.Fatalf("expected Sentinel link-local master refused, got %v", err)
	}

	// INFO slave0 link-local peer recorded as error without dialing, and replica count capped at maxTopologyNodes.
	var infoBuilder strings.Builder
	infoBuilder.WriteString("role:master\r\n")
	infoBuilder.WriteString("slave0:ip=169.254.169.254,port=6379,state=online\r\n")
	for i := 1; i <= maxTopologyNodes+10; i++ {
		fmt.Fprintf(&infoBuilder, "slave%d:ip=169.254.169.254,port=%d,state=online\r\n", i, 10000+i)
	}
	srvTopo := startMockServer(t, nil, func(args []string) string {
		if strings.EqualFold(args[0], "PING") {
			return "+PONG\r\n"
		}
		return bulk(infoBuilder.String())
	})
	cTopo, _ := New(&config.ResolvedTarget{Addr: srvTopo.addr(), Timeout: 2 * time.Second})
	defer func() { _ = cTopo.Close() }()
	topo, err := cTopo.DiscoverTopology(context.Background())
	if err != nil {
		t.Fatalf("DiscoverTopology standalone error: %v", err)
	}
	if len(topo.Nodes) != maxTopologyNodes {
		t.Fatalf("standalone topology nodes = %d, want capped at %d", len(topo.Nodes), maxTopologyNodes)
	}
	foundLLRefusal := false
	for _, n := range topo.Nodes {
		if strings.Contains(n.Err, "link-local") {
			foundLLRefusal = true
			break
		}
	}
	if !foundLLRefusal {
		t.Fatal("expected link-local refusal recorded on replica node snapshot")
	}
}

func TestDiscoverTopologyPreservesAuthAndMapNetErrorDeduplicates(t *testing.T) {
	srvAuth := startMockServer(t, nil, func(_ []string) string {
		return "-WRONGPASS invalid username-password pair\r\n"
	})
	cAuth, _ := New(&config.ResolvedTarget{Addr: srvAuth.addr(), Password: "bad", Timeout: 2 * time.Second})
	defer func() { _ = cAuth.Close() }()

	_, err := cAuth.DiscoverTopology(context.Background())
	if err == nil || exitcode.CodeOf(err) != exitcode.Auth {
		t.Fatalf("DiscoverTopology WRONGPASS code = %d (%v), want exitcode.Auth (%d)", exitcode.CodeOf(err), err, exitcode.Auth)
	}

	// mapNetError should print underlying error ONCE, redact secrets, and preserve errors.Is.
	baseErr := fmt.Errorf("read failed for redis://u:secretpass@host:6379: %w", io.EOF)
	mapped := mapNetError("read reply", baseErr)
	if exitcode.CodeOf(mapped) != exitcode.Connection {
		t.Fatalf("mapNetError code = %d, want Connection", exitcode.CodeOf(mapped))
	}
	if !errors.Is(mapped, io.EOF) {
		t.Fatalf("mapNetError lost errors.Is(io.EOF)")
	}
	msg := mapped.Error()
	if strings.Contains(msg, "secretpass") {
		t.Fatalf("mapNetError leaked secret: %q", msg)
	}
	if strings.Count(msg, "read failed") != 1 {
		t.Fatalf("mapNetError duplicated error message: %q", msg)
	}
}

func TestConnPoolPoisoningPrevention(t *testing.T) {
	srv := startMockServer(t, nil, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "SELECT", "CLIENT":
			return "+OK\r\n"
		default:
			return "+OK\r\n"
		}
	})
	c, _ := New(&config.ResolvedTarget{Addr: srv.addr(), AllowWrite: true, Timeout: 2 * time.Second})
	defer func() { _ = c.Close() }()
	ctx := context.Background()

	// Normal command returns connection to idle pool.
	if _, err := c.Do(ctx, "PING"); err != nil {
		t.Fatalf("PING failed: %v", err)
	}
	c.mu.Lock()
	idleAfterPing := len(c.pools[srv.addr()])
	c.mu.Unlock()
	if idleAfterPing != 1 {
		t.Fatalf("expected 1 idle conn after PING, got %d", idleAfterPing)
	}

	// State-mutating command closes connection instead of returning to idle pool.
	if _, err := c.Do(ctx, "SELECT", "3"); err != nil {
		t.Fatalf("SELECT failed: %v", err)
	}
	c.mu.Lock()
	idleAfterSelect := len(c.pools[srv.addr()])
	c.mu.Unlock()
	if idleAfterSelect != 0 {
		t.Fatalf("expected 0 idle conns after SELECT, got %d", idleAfterSelect)
	}
}

func TestRedactReplyAndInspectKeySanitizeType(t *testing.T) {
	sha := strings.Repeat("ab", 32)

	t.Run("config get resp2 and resp3", func(t *testing.T) {
		cfgArr := resp.Value{
			Kind: resp.KindArray,
			Elems: []resp.Value{
				{Kind: resp.KindBulkString, Bytes: []byte("requirepass")},
				{Kind: resp.KindBulkString, Bytes: []byte("hunter2")},
				{Kind: resp.KindBulkString, Bytes: []byte("masterauth")},
				{Kind: resp.KindBulkString, Bytes: []byte("")},
				{Kind: resp.KindBulkString, Bytes: []byte("maxmemory-policy")},
				{Kind: resp.KindBulkString, Bytes: []byte("allkeys-lru")},
			},
		}
		gotCfgArr := RedactReply([]string{"CONFIG", "GET", "*"}, cfgArr)
		if gotCfgArr.Elems[1].AsString() != redact.RedactedPlaceholder || gotCfgArr.Elems[3].AsString() != "" || gotCfgArr.Elems[5].AsString() != "allkeys-lru" {
			t.Fatalf("unexpected CONFIG GET RESP2 redaction: %+v", gotCfgArr)
		}

		cfgMap := resp.Value{
			Kind: resp.KindMap,
			KV: []resp.KeyValue{
				{Key: resp.Value{Kind: resp.KindBulkString, Bytes: []byte("requirepass")}, Val: resp.Value{Kind: resp.KindBulkString, Bytes: []byte("topsecret")}},
				{Key: resp.Value{Kind: resp.KindBulkString, Bytes: []byte("save")}, Val: resp.Value{Kind: resp.KindBulkString, Bytes: []byte("3600 1")}},
			},
		}
		gotCfgMap := RedactReply([]string{"config", "get", "*"}, cfgMap)
		if gotCfgMap.KV[0].Val.AsString() != redact.RedactedPlaceholder || gotCfgMap.KV[1].Val.AsString() != "3600 1" {
			t.Fatalf("unexpected CONFIG GET RESP3 redaction: %+v", gotCfgMap)
		}
	})

	t.Run("acl list", func(t *testing.T) {
		aclList := resp.Value{
			Kind: resp.KindArray,
			Elems: []resp.Value{
				{Kind: resp.KindBulkString, Bytes: []byte("user app on #" + sha + " >plain !" + sha + " !get ~*")},
			},
		}
		gotACL := RedactReply([]string{"ACL", "LIST"}, aclList)
		aclStr := gotACL.Elems[0].AsString()
		if strings.Contains(aclStr, sha) || strings.Contains(aclStr, "plain") || !strings.Contains(aclStr, "!get") {
			t.Fatalf("unexpected ACL LIST redaction: %q", aclStr)
		}
	})

	t.Run("acl getuser resp2 and resp3", func(t *testing.T) {
		getUserArr := resp.Value{
			Kind: resp.KindArray,
			Elems: []resp.Value{
				{Kind: resp.KindBulkString, Bytes: []byte("flags")},
				{Kind: resp.KindArray, Elems: []resp.Value{{Kind: resp.KindBulkString, Bytes: []byte("on")}}},
				{Kind: resp.KindBulkString, Bytes: []byte("passwords")},
				{Kind: resp.KindArray, Elems: []resp.Value{
					{Kind: resp.KindBulkString, Bytes: []byte(sha)},
				}},
			},
		}
		gotGU := RedactReply([]string{"ACL", "GETUSER", "app"}, getUserArr)
		if gotGU.Elems[3].Elems[0].AsString() != redact.RedactedPlaceholder {
			t.Fatalf("ACL GETUSER RESP2 password not redacted: %+v", gotGU)
		}
		getUserMap := resp.Value{
			Kind: resp.KindMap,
			KV: []resp.KeyValue{
				{
					Key: resp.Value{Kind: resp.KindBulkString, Bytes: []byte("passwords")},
					Val: resp.Value{Kind: resp.KindSet, Elems: []resp.Value{{Kind: resp.KindBulkString, Bytes: []byte(sha)}}},
				},
			},
		}
		gotGUMap := RedactReply([]string{"ACL", "GETUSER", "app"}, getUserMap)
		if gotGUMap.KV[0].Val.Elems[0].AsString() != redact.RedactedPlaceholder {
			t.Fatalf("ACL GETUSER RESP3 password not redacted: %+v", gotGUMap)
		}
	})

	t.Run("slowlog get", func(t *testing.T) {
		slowlog := resp.Value{
			Kind: resp.KindArray,
			Elems: []resp.Value{
				{
					Kind: resp.KindArray,
					Elems: []resp.Value{
						{Kind: resp.KindInt, Int: 1},
						{Kind: resp.KindInt, Int: 1700000000},
						{Kind: resp.KindInt, Int: 500},
						{
							Kind: resp.KindArray,
							Elems: []resp.Value{
								{Kind: resp.KindBulkString, Bytes: []byte("AUTH")},
								{Kind: resp.KindBulkString, Bytes: []byte("admin")},
								{Kind: resp.KindBulkString, Bytes: []byte("s3cr3t")},
							},
						},
					},
				},
			},
		}
		gotSL := RedactReply([]string{"SLOWLOG", "GET", "5"}, slowlog)
		slCmd := gotSL.Elems[0].Elems[3].Elems
		if slCmd[1].AsString() != "admin" || slCmd[2].AsString() != redact.RedactedPlaceholder {
			t.Fatalf("SLOWLOG GET args not redacted: %+v", slCmd)
		}
	})

	t.Run("recursive fallback preserves binary", func(t *testing.T) {
		rawBin := []byte{0xff, 0xfe, 0x00, 0x80}
		mixed := resp.Value{
			Kind: resp.KindArray,
			Elems: []resp.Value{
				{Kind: resp.KindBulkString, Bytes: rawBin},
				{Kind: resp.KindBulkString, Bytes: []byte("key=sk-1234567890abcdefghij")},
				{Kind: resp.KindError, Str: "ERR redis://u:pw@host:6379"},
			},
		}
		gotMixed := RedactReply([]string{"GET", "x"}, mixed)
		if string(gotMixed.Elems[0].Bytes) != string(rawBin) {
			t.Fatalf("non-UTF8 binary bulk string was altered: %x", gotMixed.Elems[0].Bytes)
		}
		if strings.Contains(gotMixed.Elems[1].AsString(), "sk-1234") || gotMixed.Elems[1].Str != string(gotMixed.Elems[1].Bytes) {
			t.Fatalf("UTF-8 bulk string not redacted across Str and Bytes: %+v", gotMixed.Elems[1])
		}
		if strings.Contains(gotMixed.Elems[2].Str, ":pw@") {
			t.Fatalf("KindError not redacted: %q", gotMixed.Elems[2].Str)
		}
	})

	t.Run("inspect key sanitizes ANSI from type", func(t *testing.T) {
		srvType := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "TYPE":
				return "+custom\x1b[31mtype\r\n"
			case "PTTL":
				return ":-1\r\n"
			case "MEMORY", "OBJECT":
				return ":10\r\n"
			default:
				return "+OK\r\n"
			}
		})
		cType, _ := New(&config.ResolvedTarget{Addr: srvType.addr(), Timeout: 2 * time.Second})
		defer func() { _ = cType.Close() }()
		ins, err := cType.InspectKey(context.Background(), "k", 5)
		if err != nil {
			t.Fatalf("InspectKey error: %v", err)
		}
		if ins.Type != "customtype" || strings.Contains(ins.Type, "\x1b") {
			t.Fatalf("InspectKey Type was not sanitized: %q", ins.Type)
		}
	})
}

func compatInspectMockHandler(args []string) string {
	switch strings.ToUpper(args[0]) {
	case "PING":
		return "+PONG\r\n"
	case "INFO":
		return bulk("redis_version:6.2.14\r\nrole:master\r\ndb0:keys=3,expires=0,avg_ttl=0\r\n")
	case "SCAN":
		return arr(bulk("0"), arr(bulk("s:nil"), bulk("s:mixed")))
	case "XLEN":
		return ":10\r\n"
	case "XINFO":
		if strings.EqualFold(args[1], "STREAM") {
			return arr(bulk("length"), ":10\r\n", bulk("groups"), ":2\r\n")
		}
		if args[2] == "s:nil" {
			return arr(
				arr(bulk("name"), bulk("g1"), bulk("consumers"), ":1\r\n", bulk("pending"), ":0\r\n"),
				arr(bulk("name"), bulk("g2"), bulk("consumers"), ":1\r\n", bulk("pending"), ":0\r\n", bulk("lag"), "$-1\r\n"),
			)
		}
		return arr(
			arr(bulk("name"), bulk("g1"), bulk("consumers"), ":1\r\n", bulk("pending"), ":0\r\n", bulk("lag"), "$-1\r\n"),
			arr(bulk("name"), bulk("g2"), bulk("consumers"), ":1\r\n", bulk("pending"), ":0\r\n", bulk("lag"), ":7\r\n"),
		)
	case "XPENDING":
		return arr(":0\r\n", "$-1\r\n", "$-1\r\n", arr())
	case "TYPE":
		switch args[1] {
		case "big:json":
			return "+string\r\n"
		case "sec:hash":
			return "+hash\r\n"
		case "sec:stream":
			return "+stream\r\n"
		case "err:list":
			return "+list\r\n"
		}
		return "+none\r\n"
	case "PTTL":
		return ":-1\r\n"
	case "MEMORY":
		return ":256\r\n"
	case "OBJECT":
		if strings.EqualFold(args[1], "IDLETIME") {
			return "-NOPERM idletime disabled\r\n"
		}
		return bulk("raw")
	case "STRLEN":
		return ":5000\r\n"
	case "GETRANGE":
		return bulk(`{"zeta": {"nested": 1}, "alpha": "val \"quoted\": ok", "apiKey": "rawsecret", "big": "` + strings.Repeat("a", maxStringPreviewByte))
	case "HLEN":
		return "-NOPERM hlen disabled\r\n"
	case "HSCAN":
		return arr(bulk("0"), arr(bulk("zebra"), bulk("1"), bulk("apiKey"), bulk("raw-key"), bulk("alpha"), bulk("2"), bulk("token_count"), bulk("99")))
	case "XREVRANGE":
		return arr(arr(bulk("1-0"), arr(bulk("password"), bulk("hunter2"), bulk("token_count"), bulk("5"))))
	case "LLEN":
		return "-NOPERM llen disabled\r\n"
	case "LRANGE":
		return arr(bulk("x"))
	default:
		return "+OK\r\n"
	}
}

func TestClientEngineCompatStreamLagAndInspectRedaction(t *testing.T) {
	ctx := context.Background()

	t.Run("detectEngine prefers server_name over redis_version", func(t *testing.T) {
		vkInfo := ParseInfo("server_name:valkey\r\nredis_version:7.2.4\r\n")
		if vkInfo.Engine != "valkey" || vkInfo.Version != "7.2.4" {
			t.Fatalf("expected server_name=valkey to win over redis_version, got engine=%q version=%q", vkInfo.Engine, vkInfo.Version)
		}
	})

	t.Run("guard messages for SELECT and unknown commands", func(t *testing.T) {
		if err := CheckCommand([]string{"SELECT", "2"}, false); err == nil || !strings.Contains(err.Error(), "pass -n <db>") {
			t.Fatalf("unexpected SELECT guard error: %v", err)
		}
		if err := CheckCommand([]string{"FOOBAR"}, false); err == nil || !strings.Contains(err.Error(), "not in the read-only [RO] allowlist") {
			t.Fatalf("unexpected unrecognized command guard error: %v", err)
		}
	})

	srv := startMockServer(t, nil, compatInspectMockHandler)
	c, err := New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = c.Close() }()

	t.Run("redis 6.2 nil stream lag sets LagUnknown", func(t *testing.T) {
		streams, err := c.Streams(ctx, "*", 10)
		if err != nil || len(streams) != 2 {
			t.Fatalf("Streams failed: %+v err=%v", streams, err)
		}
		byKey := map[string]StreamInfo{streams[0].Key: streams[0], streams[1].Key: streams[1]}
		sNil := byKey["s:nil"]
		if !sNil.MaxLagUnknown || !sNil.Groups[0].LagUnknown || !sNil.Groups[1].LagUnknown {
			t.Fatalf("expected LagUnknown and MaxLagUnknown on s:nil: %+v", sNil)
		}
		sMix := byKey["s:mixed"]
		if sMix.MaxLagUnknown || sMix.MaxLag != 7 || !sMix.Groups[0].LagUnknown || sMix.Groups[1].LagUnknown {
			t.Fatalf("unexpected mixed lag result: %+v", sMix)
		}
	})

	t.Run("inspect truncated json extracts partial keys and redacts secrets", func(t *testing.T) {
		insJSON, err := c.InspectKey(ctx, "big:json", 10)
		if err != nil {
			t.Fatalf("InspectKey big:json: %v", err)
		}
		if !insJSON.Truncated || !insJSON.IdleUnknown {
			t.Fatalf("expected Truncated=true IdleUnknown=true, got %+v", insJSON)
		}
		wantKeys := []string{"alpha", "apiKey", "big", "zeta"}
		if strings.Join(insJSON.JSONKeys, ",") != strings.Join(wantKeys, ",") {
			t.Fatalf("partial JSONKeys = %v, want %v", insJSON.JSONKeys, wantKeys)
		}
		if strings.Contains(insJSON.StringPreview, "rawsecret") {
			t.Fatalf("JSON sensitive field leaked in preview: %q", insJSON.StringPreview)
		}
	})

	t.Run("inspect hash sorts fields and redacts sensitive values", func(t *testing.T) {
		insHash, err := c.InspectKey(ctx, "sec:hash", 10)
		if err != nil {
			t.Fatalf("InspectKey sec:hash: %v", err)
		}
		if !insHash.LengthUnknown || len(insHash.HashFields) != 4 {
			t.Fatalf("unexpected hash inspect: %+v", insHash)
		}
		if insHash.HashFields[0].Field != "alpha" || insHash.HashFields[1].Field != "apiKey" ||
			insHash.HashFields[2].Field != "token_count" || insHash.HashFields[3].Field != "zebra" {
			t.Fatalf("HashFields not sorted deterministically: %+v", insHash.HashFields)
		}
		if insHash.HashFields[1].Value != redact.RedactedPlaceholder || insHash.HashFields[2].Value != "99" {
			t.Fatalf("HashFields redaction mismatch: %+v", insHash.HashFields)
		}
	})

	t.Run("inspect stream redacts sensitive fields", func(t *testing.T) {
		insStream, err := c.InspectKey(ctx, "sec:stream", 5)
		if err != nil || len(insStream.StreamEntries) != 1 {
			t.Fatalf("InspectKey sec:stream: %+v err=%v", insStream, err)
		}
		if insStream.StreamEntries[0].Fields["password"] != redact.RedactedPlaceholder || insStream.StreamEntries[0].Fields["token_count"] != "5" {
			t.Fatalf("StreamEntry redaction mismatch: %+v", insStream.StreamEntries[0].Fields)
		}
	})

	t.Run("inspect list marks LengthUnknown when LLEN fails", func(t *testing.T) {
		insList, err := c.InspectKey(ctx, "err:list", 5)
		if err != nil || !insList.LengthUnknown {
			t.Fatalf("expected LengthUnknown on err:list: %+v err=%v", insList, err)
		}
	})

	t.Run("NOAUTH error includes MissingPasswordEnv hint", func(t *testing.T) {
		srvAuth := startMockServer(t, nil, func(args []string) string {
			return "-NOAUTH Authentication required.\r\n"
		})
		cAuth, _ := New(&config.ResolvedTarget{
			Addr:               srvAuth.addr(),
			MissingPasswordEnv: "PROD_VALKEY_PASS",
			Timeout:            2 * time.Second,
		})
		defer func() { _ = cAuth.Close() }()
		_, authErr := cAuth.Do(ctx, "PING")
		if authErr == nil || exitcode.CodeOf(authErr) != exitcode.Auth || !strings.Contains(authErr.Error(), "PROD_VALKEY_PASS") {
			t.Fatalf("expected NOAUTH hint mentioning PROD_VALKEY_PASS, got %v", authErr)
		}
	})
}

func TestClientPoolConnModesAndRetrySafety(t *testing.T) {
	ctx := context.Background()

	t.Run("PFCOUNT blocked in read-only mode", func(t *testing.T) {
		if err := CheckCommand([]string{"PFCOUNT", "hll:1"}, false); err == nil || exitcode.CodeOf(err) != exitcode.BadRequest || !strings.Contains(err.Error(), "@write") {
			t.Fatalf("expected PFCOUNT blocked with @write explanation, got %v", err)
		}
		if err := CheckCommand([]string{"PFCOUNT", "hll:1"}, true); err != nil {
			t.Fatalf("expected PFCOUNT allowed with allowWrite=true, got %v", err)
		}
	})

	t.Run("cluster rejects nonzero DB and DisableWrite stays isolated", func(t *testing.T) {
		if _, err := New(&config.ResolvedTarget{Addr: "127.0.0.1:6379", Cluster: true, DB: 1}); exitcode.CodeOf(err) != exitcode.BadRequest {
			t.Fatalf("expected BadRequest for Cluster + DB > 0, got %v", err)
		}
		srvClusterSel := startMockServer(t, nil, func(args []string) string {
			if strings.EqualFold(args[0], "SELECT") {
				return "-ERR SELECT is not allowed in cluster mode\r\n"
			}
			return "+PONG\r\n"
		})
		cClusterSel, _ := New(&config.ResolvedTarget{Addr: srvClusterSel.addr(), DB: 2, Timeout: time.Second})
		defer func() { _ = cClusterSel.Close() }()
		if _, err := cClusterSel.Do(ctx, "PING"); exitcode.CodeOf(err) != exitcode.BadRequest || !strings.Contains(err.Error(), "database 0") {
			t.Fatalf("expected BadRequest cluster DB 0 message, got %v", err)
		}

		cAW, _ := New(&config.ResolvedTarget{Addr: srvClusterSel.addr(), AllowWrite: true})
		if !cAW.AllowWrite() {
			t.Fatal("expected AllowWrite()=true")
		}
		tCopy := cAW.Target()
		tCopy.AllowWrite = false
		if !cAW.AllowWrite() {
			t.Fatal("mutating Target() copy must not mutate Client state")
		}
		cAW.DisableWrite()
		if cAW.AllowWrite() || cAW.Target().AllowWrite {
			t.Fatal("DisableWrite must switch AllowWrite to false")
		}
	})

	t.Run("pool hygiene retry safety and readonly mode switching", func(t *testing.T) {
		var (
			setCalls       atomic.Int32
			slowCalls      atomic.Int32
			readOnlyCalls  atomic.Int32
			readWriteCalls atomic.Int32
			closeNextSet   atomic.Bool
		)
		srvPool := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "READONLY":
				readOnlyCalls.Add(1)
				return "+OK\r\n"
			case "READWRITE":
				readWriteCalls.Add(1)
				return "+OK\r\n"
			case "CLIENT":
				return bulk("id=1 addr=127.0.0.1:1000\n")
			case "SET":
				setCalls.Add(1)
				if closeNextSet.Swap(false) {
					return "__CLOSE__"
				}
				return "+OK\r\n"
			case "GET":
				if len(args) > 1 && args[1] == "slow" {
					slowCalls.Add(1)
					time.Sleep(150 * time.Millisecond)
					return bulk("late")
				}
				return bulk("ok")
			default:
				return "+OK\r\n"
			}
		})

		cPool, _ := New(&config.ResolvedTarget{Addr: srvPool.addr(), AllowWrite: true, Timeout: 60 * time.Millisecond})
		defer func() { _ = cPool.Close() }()

		if _, err := cPool.Do(ctx, "PING"); err != nil {
			t.Fatalf("warm PING: %v", err)
		}
		if _, err := cPool.Do(ctx, "CLIENT", "LIST"); err != nil {
			t.Fatalf("CLIENT LIST: %v", err)
		}
		cPool.mu.Lock()
		idleAfterClientList := len(cPool.pools[srvPool.addr()])
		cPool.mu.Unlock()
		if idleAfterClientList != 1 {
			t.Fatalf("expected CLIENT LIST to preserve pooled conn, got idle=%d", idleAfterClientList)
		}
		if _, err := cPool.Do(ctx, "CLIENT", "SETNAME", "temp"); err != nil {
			t.Fatalf("CLIENT SETNAME: %v", err)
		}
		cPool.mu.Lock()
		idleAfterSetName := len(cPool.pools[srvPool.addr()])
		cPool.mu.Unlock()
		if idleAfterSetName != 0 {
			t.Fatalf("expected CLIENT SETNAME to close pooled conn, got idle=%d", idleAfterSetName)
		}

		if _, err := cPool.Do(ctx, "PING"); err != nil {
			t.Fatalf("rewarm PING: %v", err)
		}
		closeNextSet.Store(true)
		if _, err := cPool.Do(ctx, "SET", "k", "v"); err == nil {
			t.Fatal("expected SET on closed reused conn to fail without retry")
		}
		if setCalls.Load() != 1 {
			t.Fatalf("non-idempotent SET was retried! calls=%d", setCalls.Load())
		}

		if _, err := cPool.Do(ctx, "PING"); err != nil {
			t.Fatalf("rewarm PING 2: %v", err)
		}
		if _, err := cPool.Do(ctx, "GET", "slow"); err == nil {
			t.Fatal("expected GET slow to time out")
		}
		if slowCalls.Load() != 1 {
			t.Fatalf("timed-out GET was retried! calls=%d", slowCalls.Load())
		}

		cRW, _ := New(&config.ResolvedTarget{Addr: srvPool.addr(), Timeout: 2 * time.Second})
		defer func() { _ = cRW.Close() }()
		if _, err := cRW.DoOnAddr(ctx, srvPool.addr(), true, "GET", "a"); err != nil {
			t.Fatalf("DoOnAddr replica: %v", err)
		}
		if _, err := cRW.DoOnAddr(ctx, srvPool.addr(), false, "GET", "b"); err != nil {
			t.Fatalf("DoOnAddr primary after replica: %v", err)
		}
		if readOnlyCalls.Load() != 1 || readWriteCalls.Load() != 1 {
			t.Fatalf("expected READONLY=1 and READWRITE=1, got %d/%d", readOnlyCalls.Load(), readWriteCalls.Load())
		}
	})

	t.Run("blocked socket unblocks on context cancellation", func(t *testing.T) {
		unblockHang := make(chan struct{})
		srvHang := startMockServer(t, nil, func(args []string) string {
			<-unblockHang
			return "+PONG\r\n"
		})
		defer close(unblockHang)
		cHang, _ := New(&config.ResolvedTarget{Addr: srvHang.addr(), Timeout: 5 * time.Second})
		defer func() { _ = cHang.Close() }()
		cancelCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := cHang.Do(cancelCtx, "PING"); err == nil {
			t.Fatal("expected canceled blocked socket error")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("blocked socket took too long to unblock on ctx cancel: %v", elapsed)
		}
	})
}

func TestClusterSlotCacheTryAgainSentinelFailoverAndMemoryDBIAM(t *testing.T) {
	ctx := context.Background()

	t.Run("TRYAGAIN retries up to three attempts", func(t *testing.T) {
		var tryCalls atomic.Int32
		srvTry := startMockServer(t, nil, func(args []string) string {
			if tryCalls.Add(1) <= 2 {
				return "-TRYAGAIN Multiple keys request during rehashing of slot\r\n"
			}
			return bulk("recovered")
		})
		cTry, _ := New(&config.ResolvedTarget{Addr: srvTry.addr(), Timeout: 2 * time.Second})
		defer func() { _ = cTry.Close() }()
		val, err := cTry.Do(ctx, "GET", "k")
		if err != nil || val.AsString() != "recovered" || tryCalls.Load() != 3 {
			t.Fatalf("TRYAGAIN retry failed: val=%+v err=%v calls=%d", val, err, tryCalls.Load())
		}
	})

	t.Run("slot cache routes single-key commands after MOVED", func(t *testing.T) {
		var seedHits, ownerHits atomic.Int32
		ownerSrv := startMockServer(t, nil, func(args []string) string {
			ownerHits.Add(1)
			return bulk("from-owner")
		})
		fooSlot := HashSlot("foo")
		seedSrv := startMockServer(t, nil, func(args []string) string {
			seedHits.Add(1)
			return fmt.Sprintf("-MOVED %d %s\r\n", fooSlot, ownerSrv.addr())
		})
		cSlot, _ := New(&config.ResolvedTarget{Addr: seedSrv.addr(), Cluster: true, Timeout: 2 * time.Second})
		defer func() { _ = cSlot.Close() }()
		if _, err := cSlot.Do(ctx, "GET", "foo"); err != nil {
			t.Fatalf("first GET foo: %v", err)
		}
		if _, err := cSlot.Do(ctx, "TYPE", "foo"); err != nil {
			t.Fatalf("second TYPE foo: %v", err)
		}
		if _, err := cSlot.Do(ctx, "MEMORY", "USAGE", "foo"); err != nil {
			t.Fatalf("third MEMORY USAGE foo: %v", err)
		}
		if seedHits.Load() != 1 || ownerHits.Load() != 3 {
			t.Fatalf("expected slot cache to route directly (seedHits=1 ownerHits=3), got seed=%d owner=%d", seedHits.Load(), ownerHits.Load())
		}
	})

	t.Run("sentinel failover re-resolves on READONLY with no-auth fallback", func(t *testing.T) {
		var activeMaster atomic.Int32
		var sentinelNoAuthHits atomic.Int32
		master1 := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "AUTH":
				return "+OK\r\n"
			case "ROLE":
				if activeMaster.Load() == 2 {
					return arr(bulk("slave"), bulk("127.0.0.1"), ":6379\r\n", bulk("connected"), ":0\r\n")
				}
				return arr(bulk("master"), ":0\r\n", arr())
			}
			if activeMaster.Load() == 2 {
				return "-READONLY You can't write against a read only replica.\r\n"
			}
			return bulk("from-m1")
		})
		master2 := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "AUTH":
				return "+OK\r\n"
			case "ROLE":
				return arr(bulk("master"), ":0\r\n", arr())
			}
			return bulk("from-m2")
		})
		m1H, m1P, _ := net.SplitHostPort(master1.addr())
		m2H, m2P, _ := net.SplitHostPort(master2.addr())
		sentinel := startMockServer(t, nil, func(args []string) string {
			if strings.EqualFold(args[0], "AUTH") {
				sentinelNoAuthHits.Add(1)
				return "-ERR AUTH <password> called without any password configured for the default user.\r\n"
			}
			if activeMaster.Load() == 2 {
				return arr(bulk(m2H), bulk(m2P))
			}
			return arr(bulk(m1H), bulk(m1P))
		})
		activeMaster.Store(1)
		cSent, _ := New(&config.ResolvedTarget{
			Addr:           sentinel.addr(),
			SentinelMaster: "mymaster",
			Password:       "data-node-secret",
			Timeout:        2 * time.Second,
		})
		defer func() { _ = cSent.Close() }()
		v1, err := cSent.Do(ctx, "GET", "k")
		if err != nil || v1.AsString() != "from-m1" || sentinelNoAuthHits.Load() != 1 {
			t.Fatalf("sentinel initial GET with no-auth fallback failed: val=%+v err=%v authHits=%d", v1, err, sentinelNoAuthHits.Load())
		}
		activeMaster.Store(2)
		if _, err := cSent.Do(ctx, "GET", "k"); err == nil {
			t.Fatal("expected -READONLY error on demoted primary")
		}
		v2, err := cSent.Do(ctx, "GET", "k")
		if err != nil || v2.AsString() != "from-m2" {
			t.Fatalf("expected failover re-resolution to master2, got val=%+v err=%v", v2, err)
		}
	})

	t.Run("WRONGPASS includes MissingPasswordEnv hint", func(t *testing.T) {
		srvWrongPass := startMockServer(t, nil, func(args []string) string {
			return "-WRONGPASS invalid username-password pair\r\n"
		})
		cWP, _ := New(&config.ResolvedTarget{
			Addr:               srvWrongPass.addr(),
			Password:           "bad",
			MissingPasswordEnv: "MY_REDIS_PW",
			Timeout:            time.Second,
		})
		defer func() { _ = cWP.Close() }()
		if _, err := cWP.Do(ctx, "PING"); exitcode.CodeOf(err) != exitcode.Auth || !strings.Contains(err.Error(), "MY_REDIS_PW") {
			t.Fatalf("expected WRONGPASS hint mentioning MY_REDIS_PW, got %v", err)
		}
	})

	t.Run("MemoryDB IAM token generation and service auto-detection", func(t *testing.T) {
		fixedNow := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
		creds := AWSCredentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
		memTok, err := GenerateIAMToken(creds, "us-east-1", "memorydb", "prod-mdb", "reader", fixedNow)
		if err != nil || !strings.Contains(memTok, "%2Fus-east-1%2Fmemorydb%2Faws4_request") {
			t.Fatalf("unexpected MemoryDB IAM token: %q err=%v", memTok, err)
		}
		cMDB, _ := New(&config.ResolvedTarget{Addr: "clustercfg.prod.abcdef.memorydb.us-east-1.amazonaws.com:6379"})
		if svc := cMDB.resolveIAMService(); svc != "memorydb" {
			t.Fatalf("expected memorydb auto-detect, got %q", svc)
		}
		cExplicit, _ := New(&config.ResolvedTarget{Addr: "clustercfg.prod.abcdef.memorydb.us-east-1.amazonaws.com:6379", AWSService: "elasticache"})
		if svc := cExplicit.resolveIAMService(); svc != "elasticache" {
			t.Fatalf("expected explicit AWSService=elasticache, got %q", svc)
		}
	})
}

func TestInfoFieldsRestrictedClusterSlotsAndTopologyCollectors(t *testing.T) {
	ctx := context.Background()

	t.Run("ParseInfo parses persistence replication and throughput counters", func(t *testing.T) {
		raw := strings.Join([]string{
			"total_commands_processed:123456",
			"total_connections_received:789",
			"total_net_input_bytes:40960",
			"total_net_output_bytes:81920",
			"rdb_bgsave_in_progress:1",
			"aof_last_bgrewrite_status:ok",
			"aof_rewrite_in_progress:1",
			"aof_current_rewrite_time_sec:17",
			"latest_fork_usec:3450",
			"slave_repl_offset:55555",
			"sync_full:3",
			"sync_partial_err:2",
		}, "\r\n")
		info := ParseInfo(raw)
		if info.TotalCommandsProcessed != 123456 || info.TotalConnectionsReceived != 789 ||
			info.TotalNetInputBytes != 40960 || info.TotalNetOutputBytes != 81920 ||
			!info.RDBBgsaveInProgress || info.AOFLastBgrewriteStatus != "ok" ||
			!info.AOFRewriteInProgress || info.AOFCurrentRewriteTimeSec != 17 ||
			info.LatestForkUsec != 3450 || info.SlaveReplOffset != 55555 ||
			info.SyncFull != 3 || info.SyncPartialErr != 2 {
			t.Fatalf("ServerInfo fields mismatch: %+v", info)
		}
	})

	t.Run("cleanClusterNodeAddr parses hostnames and TLS preference", func(t *testing.T) {
		if got := cleanClusterNodeAddr(":6379@16379,redis-0.headless.svc", false); got != "redis-0.headless.svc:6379" {
			t.Fatalf("empty ip hostname fallback = %q", got)
		}
		if got := cleanClusterNodeAddr("10.0.0.1:6379@16379,redis-0.headless.svc", true); got != "redis-0.headless.svc:6379" {
			t.Fatalf("TLS hostname preference = %q", got)
		}
		if got := cleanClusterNodeAddr("10.0.0.1:6379@16379,redis-0.headless.svc", false); got != "10.0.0.1:6379" {
			t.Fatalf("non-TLS ip preservation = %q", got)
		}
	})

	t.Run("restricted cluster slot commands and WithTopology collector reuse", func(t *testing.T) {
		var infoCalls atomic.Int32
		srvRestricted := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "PING":
				return "+PONG\r\n"
			case "INFO":
				infoCalls.Add(1)
				return bulk("valkey_version:8.1.0\r\ncluster_enabled:1\r\nrole:master\r\n")
			case "CLUSTER":
				if strings.EqualFold(args[1], "INFO") {
					return bulk("cluster_state:ok\r\ncluster_slots_assigned:16384\r\ncluster_slots_ok:16384\r\ncluster_size:3\r\n")
				}
				return "-NOPERM cluster subcommand restricted\r\n"
			case "MODULE":
				return "-NOPERM module list restricted\r\n"
			case "SLOWLOG":
				return arr()
			case "LATENCY":
				return arr()
			case "CLIENT":
				return bulk("id=1 addr=10.0.0.1:1000\n")
			default:
				return "+OK\r\n"
			}
		})
		cRes, _ := New(&config.ResolvedTarget{Addr: srvRestricted.addr(), Timeout: 2 * time.Second})
		defer func() { _ = cRes.Close() }()

		topo, err := cRes.DiscoverTopology(ctx)
		if err != nil {
			t.Fatalf("DiscoverTopology restricted: %v", err)
		}
		if topo.SlotsAssigned != 16384 || topo.UnassignedSlots != 0 {
			t.Fatalf("expected SlotsAssigned=16384 UnassignedSlots=0, got %d/%d", topo.SlotsAssigned, topo.UnassignedSlots)
		}

		beforeInfo := infoCalls.Load()
		if _, err := cRes.SlowlogWithTopology(ctx, topo, 10); err != nil {
			t.Fatalf("SlowlogWithTopology: %v", err)
		}
		if _, err := cRes.LatencyEventsWithTopology(ctx, topo); err != nil {
			t.Fatalf("LatencyEventsWithTopology: %v", err)
		}
		if _, err := cRes.ClientsWithTopology(ctx, topo, 10); err != nil {
			t.Fatalf("ClientsWithTopology: %v", err)
		}
		mods, modWarn, err := cRes.ModulesWithTopology(ctx, topo)
		if err != nil || len(mods) != 0 || modWarn == "" {
			t.Fatalf("expected ModulesWithTopology warning on NOPERM, got mods=%v warn=%q err=%v", mods, modWarn, err)
		}
		if _, _, err := cRes.ScanTargetsWithTopology(ctx, topo, true); err != nil {
			t.Fatalf("ScanTargetsWithTopology: %v", err)
		}
		if infoCalls.Load() != beforeInfo {
			t.Fatalf("*WithTopology called DiscoverTopology unexpectedly! infoCalls %d -> %d", beforeInfo, infoCalls.Load())
		}
	})

	t.Run("StreamsWithTopology multi-shard preference XLEN fallback and scan cap warning", func(t *testing.T) {
		var xlenCallsShard0, xlenCallsShard1 atomic.Int32
		shard0Rep := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "READONLY":
				return "+OK\r\n"
			case "SCAN":
				return arr(bulk("0"), arr(bulk("s:shard0:a"), bulk("s:shard0:b")))
			case "XLEN":
				xlenCallsShard0.Add(1)
				return ":99\r\n"
			case "XINFO":
				if strings.EqualFold(args[1], "STREAM") {
					return arr(bulk("length"), ":15\r\n", bulk("groups"), ":0\r\n")
				}
				return arr()
			default:
				return "+OK\r\n"
			}
		})
		shard1Prim := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "SCAN":
				return arr(bulk("0"), arr(bulk("s:shard1:hot")))
			case "XLEN":
				xlenCallsShard1.Add(1)
				return ":50\r\n"
			case "XINFO":
				if strings.EqualFold(args[1], "STREAM") {
					return "-NOPERM xinfo stream restricted\r\n"
				}
				return arr(arr(bulk("name"), bulk("g1"), bulk("consumers"), ":1\r\n", bulk("pending"), ":20\r\n", bulk("lag"), ":5\r\n"))
			case "XPENDING":
				return arr(":20\r\n", bulk("1-0"), bulk("20-0"), arr())
			default:
				return "+OK\r\n"
			}
		})
		multiTopo := &Topology{
			Mode: "cluster",
			Nodes: []NodeSnapshot{
				{Addr: "127.0.0.1:1", Role: "primary", ShardIndex: 0, LinkState: "connected"},
				{Addr: shard0Rep.addr(), Role: "replica", ShardIndex: 0, LinkState: "connected", Info: ServerInfo{MasterLinkStatus: "up"}},
				{Addr: shard1Prim.addr(), Role: "primary", ShardIndex: 1, LinkState: "connected"},
			},
		}
		cStream, _ := New(&config.ResolvedTarget{Addr: shard1Prim.addr(), Timeout: 2 * time.Second})
		defer func() { _ = cStream.Close() }()
		stList, stWarns, err := cStream.StreamsWithTopology(ctx, multiTopo, "*", 2)
		if err != nil || len(stWarns) != 0 || len(stList) != 2 {
			t.Fatalf("StreamsWithTopology multi-shard failed: list=%+v warns=%v err=%v", stList, stWarns, err)
		}
		if stList[0].Key != "s:shard1:hot" || stList[0].Length != 50 || stList[0].TotalPending != 20 {
			t.Fatalf("expected shard1 hot stream first, got %+v", stList)
		}
		if xlenCallsShard0.Load() != 0 {
			t.Fatalf("expected zero redundant XLEN calls on shard0, got %d", xlenCallsShard0.Load())
		}
		if xlenCallsShard1.Load() != 1 {
			t.Fatalf("expected 1 fallback XLEN call on shard1, got %d", xlenCallsShard1.Load())
		}

		srvCap := startMockServer(t, nil, func(args []string) string {
			if strings.EqualFold(args[0], "SCAN") {
				return arr(bulk("42"), arr())
			}
			return "+OK\r\n"
		})
		capTopo := &Topology{
			Mode:  "standalone",
			Nodes: []NodeSnapshot{{Addr: srvCap.addr(), Role: "primary", ShardIndex: 0}},
		}
		_, capWarns, err := cStream.StreamsWithTopology(ctx, capTopo, "rare:*", 10)
		if err != nil || len(capWarns) == 0 || !strings.Contains(capWarns[0], "reached 500 SCAN pages") {
			t.Fatalf("expected stream scan iter cap warning, got warns=%v err=%v", capWarns, err)
		}
	})
}

func TestPeerTimeoutSlotsHostnameSSRFAndPoolHardening(t *testing.T) {
	t.Run("peerProbeTimeout_bounds_dial_duration", func(t *testing.T) {
		if got := peerProbeTimeout(5*time.Second, 2*time.Millisecond); got != 350*time.Millisecond {
			t.Fatalf("2ms seedRTT peerProbeTimeout = %v, want 350ms", got)
		}
		if got := peerProbeTimeout(5*time.Second, 0); got != 500*time.Millisecond {
			t.Fatalf("0ms seedRTT peerProbeTimeout = %v, want 500ms", got)
		}
		if got := peerProbeTimeout(5*time.Second, 80*time.Millisecond); got != 480*time.Millisecond {
			t.Fatalf("80ms seedRTT peerProbeTimeout = %v, want 480ms", got)
		}
		if got := peerProbeTimeout(5*time.Second, 150*time.Millisecond); got != 1200*time.Millisecond {
			t.Fatalf("150ms seedRTT peerProbeTimeout = %v, want 1200ms", got)
		}
		if got := peerProbeTimeout(5*time.Second, 250*time.Millisecond); got != 1500*time.Millisecond {
			t.Fatalf("250ms seedRTT peerProbeTimeout = %v, want 1500ms", got)
		}
		if got := peerProbeTimeout(200*time.Millisecond, 10*time.Millisecond); got != 200*time.Millisecond {
			t.Fatalf("baseTimeout cap = %v, want 200ms", got)
		}
	})

	t.Run("cluster_slots_hostname_metadata_resp2_and_resp3", func(t *testing.T) {
		resp2Slots := resp.Value{
			Kind: resp.KindArray,
			Elems: []resp.Value{
				{
					Kind: resp.KindArray,
					Elems: []resp.Value{
						{Kind: resp.KindInt, Int: 0},
						{Kind: resp.KindInt, Int: 8191},
						{
							Kind: resp.KindArray,
							Elems: []resp.Value{
								{Kind: resp.KindBulkString, Bytes: []byte("10.0.0.1")},
								{Kind: resp.KindInt, Int: 6379},
								{Kind: resp.KindBulkString, Bytes: []byte("id-p0")},
								{
									Kind: resp.KindArray,
									Elems: []resp.Value{
										{Kind: resp.KindBulkString, Bytes: []byte("hostname")},
										{Kind: resp.KindBulkString, Bytes: []byte("shard0.cache.amazonaws.com")},
									},
								},
							},
						},
						{
							Kind: resp.KindArray,
							Elems: []resp.Value{
								{Kind: resp.KindBulkString, Bytes: []byte("")},
								{Kind: resp.KindInt, Int: 6379},
								{Kind: resp.KindBulkString, Bytes: []byte("id-r0")},
								{
									Kind: resp.KindMap,
									KV: []resp.KeyValue{
										{
											Key: resp.Value{Kind: resp.KindBulkString, Bytes: []byte("hostname")},
											Val: resp.Value{Kind: resp.KindBulkString, Bytes: []byte("replica0.cache.amazonaws.com")},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		tlsNodes := parseClusterSlots(resp2Slots, true)
		if len(tlsNodes) != 2 {
			t.Fatalf("expected 2 nodes from CLUSTER SLOTS, got %+v", tlsNodes)
		}
		if tlsNodes[0].Addr != "shard0.cache.amazonaws.com:6379" || tlsNodes[1].Addr != "replica0.cache.amazonaws.com:6379" {
			t.Fatalf("TLS should prefer metadata hostname, got %+v", tlsNodes)
		}

		plainNodes := parseClusterSlots(resp2Slots, false)
		if len(plainNodes) != 2 {
			t.Fatalf("expected 2 nodes (plain), got %+v", plainNodes)
		}
		if plainNodes[0].Addr != "10.0.0.1:6379" || plainNodes[1].Addr != "replica0.cache.amazonaws.com:6379" {
			t.Fatalf("plain should keep IP when present and use hostname when IP is empty, got %+v", plainNodes)
		}
	})

	t.Run("peer_ip_zone_ssrf_and_cross_domain_tls_guards", func(t *testing.T) {
		mustBlock := []struct {
			ip       string
			seedZone addrZone
		}{
			{"0.0.0.0", zoneLoopback},
			{"::", zoneLoopback},
			{"224.0.0.1", zonePrivate},
			{"169.254.169.254", zonePrivate},
			{"169.254.169.254", zoneLoopback},
			{"127.0.0.1", zonePublic},
			{"127.0.0.1", zonePrivate},
			{"::1", zonePublic},
			{"::ffff:127.0.0.1", zonePublic},
			{"10.0.0.5", zonePublic},
			{"192.168.1.10", zonePublic},
		}
		for _, tc := range mustBlock {
			addr := netip.MustParseAddr(tc.ip)
			if err := checkPeerIP(addr, tc.seedZone, tc.ip+":6379"); err == nil {
				t.Errorf("expected checkPeerIP(%s, zone=%d) to be blocked", tc.ip, tc.seedZone)
			}
		}

		mustAllow := []struct {
			ip       string
			seedZone addrZone
		}{
			{"127.0.0.1", zoneLoopback},
			{"10.0.0.5", zonePrivate},
			{"172.16.0.9", zonePrivate},
			{"169.254.1.11", zoneLinkLocal},
			{"203.0.113.10", zonePublic},
		}
		for _, tc := range mustAllow {
			addr := netip.MustParseAddr(tc.ip)
			if err := checkPeerIP(addr, tc.seedZone, tc.ip+":6379"); err != nil {
				t.Errorf("expected checkPeerIP(%s, zone=%d) to be allowed, got %v", tc.ip, tc.seedZone, err)
			}
		}

		cTLS, err := New(&config.ResolvedTarget{
			Addr:       "clustercfg.prod.abc123.use1.cache.amazonaws.com:6379",
			ServerName: "clustercfg.prod.abc123.use1.cache.amazonaws.com",
			TLS:        true,
			Password:   "prod-secret",
		})
		if err != nil {
			t.Fatalf("New TLS client: %v", err)
		}
		if err := cTLS.validatePeerTLSHost("prod-0001-001.abc123.use1.cache.amazonaws.com:6379"); err != nil {
			t.Fatalf("same-domain ElastiCache peer should be allowed, got %v", err)
		}
		if err := cTLS.validatePeerTLSHost("evil.attacker.com:6379"); err == nil {
			t.Fatal("expected cross-domain TLS redirect to be blocked when password is set")
		}
		if !hostsShareParentDomain("shard1.redis.cache.windows.net", "mycache.redis.cache.windows.net") {
			t.Fatal("expected Azure Redis Cache sibling hostnames to share parent domain")
		}
		if hostsShareParentDomain("evil.com", "cache.example.com") {
			t.Fatal("single-label TLD must not satisfy shared parent domain")
		}
	})

	t.Run("conn_state_mutating_and_poisoned_pool_guard", func(t *testing.T) {
		for _, cmd := range [][]string{
			{"MONITOR"},
			{"WATCH", "k1"},
			{"UNWATCH"},
			{"SYNC"},
			{"PSYNC", "?", "-1"},
			{"REPLCONF", "listening-port", "6379"},
		} {
			if !isConnStateMutating(cmd) {
				t.Errorf("expected %v to be marked connection-state mutating", cmd)
			}
		}

		srv := startMockServer(t, nil, func(args []string) string { return "+PONG\r\n" })
		c, _ := New(&config.ResolvedTarget{Addr: srv.addr(), Timeout: 2 * time.Second})
		defer func() { _ = c.Close() }()

		pc, err := c.dialConn(context.Background(), srv.addr())
		if err != nil {
			t.Fatalf("dialConn: %v", err)
		}
		pc.poisoned = true
		c.finishConn(srv.addr(), pc, false)
		c.mu.Lock()
		pooled := len(c.pools[srv.addr()])
		c.mu.Unlock()
		if pooled != 0 {
			t.Fatalf("poisoned connection must not be returned to idle pool, got %d", pooled)
		}
	})

	t.Run("restricted_proxy_errors_and_resilient_multishard_collectors", func(t *testing.T) {
		for _, msg := range []string{
			"-ERR command unsupported by proxy",
			"-ERR proxy does not support CLUSTER SLOTS",
			"-ERR forbidden operation",
			"-ERR admin command disabled",
		} {
			if !isCommandRestricted(errors.New(msg)) {
				t.Errorf("expected %q to be recognized as restricted", msg)
			}
		}

		healthy := startMockServer(t, nil, func(args []string) string {
			switch strings.ToUpper(args[0]) {
			case "SLOWLOG":
				return arr(arr(":1\r\n", ":1700000000\r\n", ":12000\r\n", strArr("GET", "k1")))
			case "LATENCY":
				return arr(arr(bulk("command"), ":1700000000\r\n", ":25\r\n", ":40\r\n"))
			case "CLIENT":
				return bulk("id=1 addr=10.0.0.1:1000 omem=512\n")
			default:
				return "+OK\r\n"
			}
		})
		broken := startMockServer(t, nil, func(args []string) string {
			return "-ERR simulated shard failure\r\n"
		})

		topo := &Topology{
			Mode: "cluster",
			Nodes: []NodeSnapshot{
				{Addr: healthy.addr(), Role: "primary", ShardIndex: 0},
				{Addr: broken.addr(), Role: "primary", ShardIndex: 1},
			},
		}
		c, _ := New(&config.ResolvedTarget{Addr: healthy.addr(), Timeout: 2 * time.Second})
		defer func() { _ = c.Close() }()
		ctx := context.Background()

		sl, err := c.SlowlogWithTopology(ctx, topo, 10)
		if err != nil || len(sl) != 1 {
			t.Fatalf("expected healthy shard slowlog despite 1 failing shard, got len=%d err=%v", len(sl), err)
		}
		lat, err := c.LatencyEventsWithTopology(ctx, topo)
		if err != nil || len(lat) != 1 {
			t.Fatalf("expected healthy shard latency despite 1 failing shard, got len=%d err=%v", len(lat), err)
		}
		cl, err := c.ClientsWithTopology(ctx, topo, 10)
		if err != nil || len(cl) != 1 {
			t.Fatalf("expected healthy shard clients despite 1 failing shard, got len=%d err=%v", len(cl), err)
		}

		allBrokenTopo := &Topology{
			Mode:  "cluster",
			Nodes: []NodeSnapshot{{Addr: broken.addr(), Role: "primary", ShardIndex: 0}},
		}
		if _, err := c.SlowlogWithTopology(ctx, allBrokenTopo, 10); err == nil {
			t.Fatal("expected error when all queried shards fail")
		}
	})
}
