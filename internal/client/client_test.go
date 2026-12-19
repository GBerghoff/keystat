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
		{"OBJECT", "ENCODING", "k"},
		{"SLOWLOG", "GET", "5"},
		{"LATENCY", "LATEST"},
		{"XINFO", "GROUPS", "s"},
		{"SENTINEL", "GET-MASTER-ADDR-BY-NAME", "mymaster"},
		{"COMMAND"},
		{"COMMAND", "COUNT"},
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
		{"XREAD", "BLOCK", "1000", "STREAMS", "s", "$"},
		{"CONFIG"},
		{"CONFIG", "SET", "maxmemory", "0"},
		{"CLIENT", "KILL", "ID", "1"},
		{"ACL", "SETUSER", "u"},
		{"ACL", "LOG", "RESET"},
		{"CLUSTER", "FAILOVER"},
		{"MEMORY", "PURGE"},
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

	// Deterministic signature check
	tok2, err := GenerateElastiCacheIAMToken("my-cache", "iam-user", "us-east-1", creds, fixedNow)
	if err != nil || tok != tok2 {
		t.Fatalf("token not deterministic: %v vs %v", tok, tok2)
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

	// 1. CLUSTER SHARDS path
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

	// 2. ScanTargets preferring replicas: shard 0 picks rep0, shard 1 falls back to prim1!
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

	// 3. Fallback to CLUSTER SLOTS when CLUSTER SHARDS fails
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

func TestClientEdgeCasesAndCoverage(t *testing.T) {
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
	srv := startMockServer(t, serverTLS, func(args []string) string {
		if strings.EqualFold(args[0], "GET") && len(args) > 1 && args[1] == "redir" {
			return "-MOVED 100 evil.example.com:6379\r\n"
		}
		return "+PONG\r\n"
	})

	// Connecting to 127.0.0.1 with --cacert and empty ServerName validates IP SAN.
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

	// Redirect from IP target without --sni to an unpinned hostname MUST be refused.
	_, err = c.Do(context.Background(), "GET", "redir")
	if err == nil || exitcode.CodeOf(err) != exitcode.Connection || !strings.Contains(err.Error(), "unpinned hostname without --sni") {
		t.Fatalf("expected unpinned TLS hostname redirect refusal, got %v", err)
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
	idleAfterPing := len(c.pools[srv.addr()].idle)
	c.mu.Unlock()
	if idleAfterPing != 1 {
		t.Fatalf("expected 1 idle conn after PING, got %d", idleAfterPing)
	}

	// State-mutating command closes connection instead of returning to idle pool.
	if _, err := c.Do(ctx, "SELECT", "3"); err != nil {
		t.Fatalf("SELECT failed: %v", err)
	}
	c.mu.Lock()
	idleAfterSelect := len(c.pools[srv.addr()].idle)
	c.mu.Unlock()
	if idleAfterSelect != 0 {
		t.Fatalf("expected 0 idle conns after SELECT, got %d", idleAfterSelect)
	}
}

func TestRedactReplyAndInspectKeySanitizeType(t *testing.T) {
	// 1. CONFIG GET (RESP2 flat array and RESP3 map).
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

	// 2. ACL LIST.
	sha := strings.Repeat("ab", 32)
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

	// 3. ACL GETUSER (RESP2 array and RESP3 map).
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

	// 4. SLOWLOG GET.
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

	// 5. Fallback recursive redaction updates Str+Bytes for UTF-8 and preserves non-UTF8 binary.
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

	// 6. InspectKey sanitizes ANSI escape sequences from Type.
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
}
