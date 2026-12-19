// Package client implements a pooled, read-only-safe Valkey and Redis client
// supporting RESP2/RESP3, TLS/mTLS, Sentinel discovery, AWS ElastiCache IAM auth,
// cluster redirects, topology inspection, stream diagnostics, and bounded key inspection.
package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

const (
	maxIdlePerNode   = 4
	maxRedirectHops  = 5
	maxTopologyNodes = 512
	defaultTimeout   = 5 * time.Second
)

type pooledConn struct {
	netConn  net.Conn
	r        *bufio.Reader
	w        *bufio.Writer
	readOnly bool
}

func (pc *pooledConn) close() {
	if pc != nil && pc.netConn != nil {
		_ = pc.netConn.Close()
	}
}

type nodePool struct {
	idle []*pooledConn
}

// Client manages pooled connections to a standalone, sentinel, or cluster Valkey/Redis target.
type Client struct {
	target           *config.ResolvedTarget
	tlsCfg           *tls.Config
	awsCredResolver  func(profile string) (AWSCredentials, error)
	nowFunc          func() time.Time
	mu               sync.Mutex
	pools            map[string]*nodePool
	primaryAddr      string
	sentinelResolved bool
	closed           bool
}

// New constructs a Client for target, validating TLS configuration upfront.
func New(target *config.ResolvedTarget) (*Client, error) {
	if target == nil {
		return nil, exitcode.New(exitcode.BadRequest, "nil target configuration", nil)
	}
	if strings.TrimSpace(target.Addr) == "" {
		return nil, exitcode.New(exitcode.BadRequest, "empty target address", nil)
	}
	cp := *target
	if cp.Network == "" {
		cp.Network = "tcp"
	}
	if cp.Timeout <= 0 {
		cp.Timeout = defaultTimeout
	}

	var tlsCfg *tls.Config
	if cp.TLS {
		var err error
		tlsCfg, err = buildTLSConfig(&cp)
		if err != nil {
			return nil, err
		}
	}

	return &Client{
		target:          &cp,
		tlsCfg:          tlsCfg,
		awsCredResolver: ResolveAWSCredentials,
		nowFunc:         time.Now,
		pools:           make(map[string]*nodePool),
		primaryAddr:     cp.Addr,
	}, nil
}

func buildTLSConfig(target *config.ResolvedTarget) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         target.ServerName,
		InsecureSkipVerify: target.Insecure,
	}
	if target.CACert != "" {
		pemData, err := os.ReadFile(target.CACert)
		if err != nil {
			return nil, exitcode.New(exitcode.BadRequest, "read CA certificate", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, exitcode.New(exitcode.BadRequest, "invalid PEM in CA certificate", nil)
		}
		cfg.RootCAs = pool
	}
	if target.Cert != "" || target.Key != "" {
		if target.Cert == "" || target.Key == "" {
			return nil, exitcode.New(exitcode.BadRequest, "mTLS requires both client cert and key", nil)
		}
		cert, err := tls.LoadX509KeyPair(target.Cert, target.Key)
		if err != nil {
			return nil, exitcode.New(exitcode.BadRequest, "load client TLS keypair", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// Target returns the resolved target configuration for c.
func (c *Client) Target() *config.ResolvedTarget {
	return c.target
}

// Close closes all pooled connections held by c.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	pools := c.pools
	c.pools = make(map[string]*nodePool)
	c.mu.Unlock()

	for _, p := range pools {
		for _, pc := range p.idle {
			pc.close()
		}
	}
	return nil
}

// Do executes a command against the primary endpoint, following cluster MOVED and ASK
// redirects up to 5 hops while enforcing read-only command guardrails.
func (c *Client) Do(ctx context.Context, args ...string) (resp.Value, error) {
	if err := CheckCommand(args, c.target.AllowWrite); err != nil {
		return resp.Value{}, err
	}
	addr, err := c.resolvePrimaryAddr(ctx)
	if err != nil {
		return resp.Value{}, err
	}

	asking := false
	for hop := 0; hop <= maxRedirectHops; hop++ {
		val, err := c.execSingle(ctx, addr, false, asking, args...)
		if err != nil {
			return resp.Value{}, err
		}
		if val.Kind != resp.KindError {
			return val, nil
		}
		redirKind, nextAddr, ok := parseRedirect(val.Str)
		if !ok {
			return resp.Value{}, mapRESPError(val)
		}
		if err := c.validatePeerAddr(nextAddr); err != nil {
			return resp.Value{}, err
		}
		addr = nextAddr
		asking = redirKind == "ASK"
	}
	return resp.Value{}, exitcode.New(exitcode.Connection, "exceeded cluster redirect limit", nil)
}

// DoOnAddr executes a command directly on addr, sending READONLY first when readOnlyReplica is true.
func (c *Client) DoOnAddr(ctx context.Context, addr string, readOnlyReplica bool, args ...string) (resp.Value, error) {
	if err := CheckCommand(args, c.target.AllowWrite); err != nil {
		return resp.Value{}, err
	}
	val, err := c.execSingle(ctx, addr, readOnlyReplica, false, args...)
	if err != nil {
		return resp.Value{}, err
	}
	if val.Kind == resp.KindError {
		return val, mapRESPError(val)
	}
	return val, nil
}

// PipelineOnAddr executes multiple commands in a single network round-trip against addr.
// Individual command RESP errors are returned inline as KindError entries in the result slice.
func (c *Client) PipelineOnAddr(ctx context.Context, addr string, readOnlyReplica bool, cmds [][]string) ([]resp.Value, error) {
	if len(cmds) == 0 {
		return nil, nil
	}
	for _, cmd := range cmds {
		if err := CheckCommand(cmd, c.target.AllowWrite); err != nil {
			return nil, err
		}
	}

	pc, reused, err := c.acquireConn(ctx, addr)
	if err != nil {
		return nil, err
	}
	mutating := hasConnStateMutating(cmds)
	vals, err := c.runPipelineOnConn(ctx, pc, readOnlyReplica, cmds)
	if err != nil {
		pc.close()
		if reused && ctx.Err() == nil {
			pc2, dialErr := c.dialConn(ctx, addr)
			if dialErr != nil {
				return nil, dialErr
			}
			vals, err = c.runPipelineOnConn(ctx, pc2, readOnlyReplica, cmds)
			if err != nil {
				pc2.close()
				return nil, err
			}
			if mutating {
				pc2.close()
			} else {
				c.releaseConn(addr, pc2)
			}
			return vals, nil
		}
		return nil, err
	}
	if mutating {
		pc.close()
	} else {
		c.releaseConn(addr, pc)
	}
	return vals, nil
}

func (c *Client) runPipelineOnConn(ctx context.Context, pc *pooledConn, readOnlyReplica bool, cmds [][]string) ([]resp.Value, error) {
	if err := c.applyDeadline(ctx, pc); err != nil {
		return nil, err
	}
	if readOnlyReplica && !pc.readOnly {
		if err := ensureReadOnly(pc); err != nil {
			return nil, err
		}
	}
	for _, cmd := range cmds {
		if err := resp.WriteCommandBuffered(pc.w, cmd...); err != nil {
			return nil, mapNetError("write pipeline", err)
		}
	}
	if err := pc.w.Flush(); err != nil {
		return nil, mapNetError("flush pipeline", err)
	}
	out := make([]resp.Value, len(cmds))
	for i := range cmds {
		v, err := resp.ReadValue(pc.r)
		if err != nil {
			return nil, mapNetError("read pipeline reply", err)
		}
		out[i] = v
	}
	return out, nil
}

func (c *Client) execSingle(ctx context.Context, addr string, readOnlyReplica, asking bool, args ...string) (resp.Value, error) {
	pc, reused, err := c.acquireConn(ctx, addr)
	if err != nil {
		return resp.Value{}, err
	}
	mutating := isConnStateMutating(args)
	val, err := c.runSingleOnConn(ctx, pc, readOnlyReplica, asking, args...)
	if err != nil {
		pc.close()
		if reused && ctx.Err() == nil {
			pc2, dialErr := c.dialConn(ctx, addr)
			if dialErr != nil {
				return resp.Value{}, dialErr
			}
			val, err = c.runSingleOnConn(ctx, pc2, readOnlyReplica, asking, args...)
			if err != nil {
				pc2.close()
				return resp.Value{}, err
			}
			if mutating {
				pc2.close()
			} else {
				c.releaseConn(addr, pc2)
			}
			return val, nil
		}
		return resp.Value{}, err
	}
	if mutating {
		pc.close()
	} else {
		c.releaseConn(addr, pc)
	}
	return val, nil
}

func isConnStateMutating(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch strings.ToUpper(strings.TrimSpace(args[0])) {
	case "SELECT", "MULTI", "EXEC", "DISCARD", "AUTH", "HELLO",
		"QUIT", "READONLY", "READWRITE", "CLIENT", "RESET",
		"SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE":
		return true
	default:
		return false
	}
}

func hasConnStateMutating(cmds [][]string) bool {
	for _, cmd := range cmds {
		if isConnStateMutating(cmd) {
			return true
		}
	}
	return false
}

func (c *Client) runSingleOnConn(ctx context.Context, pc *pooledConn, readOnlyReplica, asking bool, args ...string) (resp.Value, error) {
	if err := c.applyDeadline(ctx, pc); err != nil {
		return resp.Value{}, err
	}
	if readOnlyReplica && !pc.readOnly {
		if err := ensureReadOnly(pc); err != nil {
			return resp.Value{}, err
		}
	}
	if asking {
		askVal, err := execRawOnConn(pc, "ASKING")
		if err != nil {
			return resp.Value{}, err
		}
		if askVal.Kind == resp.KindError {
			return resp.Value{}, mapRESPError(askVal)
		}
	}
	return execRawOnConn(pc, args...)
}

func ensureReadOnly(pc *pooledConn) error {
	v, err := execRawOnConn(pc, "READONLY")
	if err != nil {
		return err
	}
	if v.Kind == resp.KindError {
		lower := strings.ToLower(v.Str)
		if strings.Contains(lower, "cluster support disabled") || strings.Contains(lower, "unknown command") {
			return nil
		}
		return mapRESPError(v)
	}
	pc.readOnly = true
	return nil
}

func execRawOnConn(pc *pooledConn, args ...string) (resp.Value, error) {
	if err := resp.WriteCommand(pc.w, args...); err != nil {
		return resp.Value{}, mapNetError("write command", err)
	}
	val, err := resp.ReadValue(pc.r)
	if err != nil {
		return resp.Value{}, mapNetError("read reply", err)
	}
	return val, nil
}

func (c *Client) resolvePrimaryAddr(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return "", exitcode.New(exitcode.Connection, "client is closed", nil)
	}
	if c.target.SentinelMaster == "" || c.sentinelResolved {
		addr := c.primaryAddr
		c.mu.Unlock()
		return addr, nil
	}
	sentinelAddr := c.target.Addr
	masterName := c.target.SentinelMaster
	c.mu.Unlock()

	masterAddr, err := c.discoverSentinelMaster(ctx, sentinelAddr, masterName)
	if err != nil {
		return "", err
	}

	c.mu.Lock()
	c.primaryAddr = masterAddr
	c.sentinelResolved = true
	c.mu.Unlock()
	return masterAddr, nil
}

func (c *Client) discoverSentinelMaster(ctx context.Context, sentinelAddr, masterName string) (string, error) {
	pc, err := c.dialSentinelConn(ctx, sentinelAddr)
	if err != nil {
		return "", err
	}
	defer pc.close()

	if err := c.applyDeadline(ctx, pc); err != nil {
		return "", err
	}
	val, err := execRawOnConn(pc, "SENTINEL", "GET-MASTER-ADDR-BY-NAME", masterName)
	if err != nil {
		return "", err
	}
	if val.Kind == resp.KindError {
		return "", mapRESPError(val)
	}
	if val.IsNull() {
		return "", exitcode.New(exitcode.Connection, fmt.Sprintf("sentinel master %q not found", redact.SanitizeInline(masterName)), nil)
	}
	parts, ok := val.AsStringSlice()
	if !ok || len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", exitcode.New(exitcode.Connection, fmt.Sprintf("unexpected sentinel response for master %q", redact.SanitizeInline(masterName)), nil)
	}
	masterAddr := net.JoinHostPort(parts[0], parts[1])
	if err := c.validatePeerAddr(masterAddr); err != nil {
		return "", err
	}
	return masterAddr, nil
}

func (c *Client) validatePeerAddr(addr string) error {
	if c.target.Network == "unix" {
		return exitcode.New(exitcode.Connection, "refusing peer redirect from unix socket target", nil)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return exitcode.New(exitcode.Connection, fmt.Sprintf("invalid peer address %q", redact.SanitizeInline(addr)), nil)
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port < 1 || port > 65535 {
		return exitcode.New(exitcode.Connection, fmt.Sprintf("invalid peer port in %q", redact.SanitizeInline(addr)), nil)
	}
	hostNoZone, _, _ := strings.Cut(host, "%")
	if ip := net.ParseIP(hostNoZone); ip != nil && ip.IsLinkLocalUnicast() && !isLinkLocalAddr(c.target.Addr) {
		return exitcode.New(exitcode.Connection, fmt.Sprintf("refusing redirect to link-local address %q", redact.SanitizeInline(addr)), nil)
	}
	return nil
}

func isLinkLocalAddr(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	hNoZone, _, _ := strings.Cut(h, "%")
	ip := net.ParseIP(hNoZone)
	return ip != nil && ip.IsLinkLocalUnicast()
}

func (c *Client) dialSentinelConn(ctx context.Context, addr string) (*pooledConn, error) {
	pc, err := c.dialTransport(ctx, addr)
	if err != nil {
		return nil, err
	}
	if c.target.Password != "" {
		if err := c.applyDeadline(ctx, pc); err != nil {
			pc.close()
			return nil, err
		}
		if err := c.authenticateConn(pc); err != nil {
			pc.close()
			return nil, err
		}
	}
	return pc, nil
}

func (c *Client) acquireConn(ctx context.Context, addr string) (*pooledConn, bool, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, false, exitcode.New(exitcode.Connection, "client is closed", nil)
	}
	if p := c.pools[addr]; p != nil && len(p.idle) > 0 {
		n := len(p.idle) - 1
		pc := p.idle[n]
		p.idle = p.idle[:n]
		c.mu.Unlock()
		return pc, true, nil
	}
	c.mu.Unlock()

	pc, err := c.dialConn(ctx, addr)
	if err != nil {
		return nil, false, err
	}
	return pc, false, nil
}

func (c *Client) releaseConn(addr string, pc *pooledConn) {
	if pc == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		pc.close()
		return
	}
	p := c.pools[addr]
	if p == nil {
		p = &nodePool{}
		c.pools[addr] = p
	}
	if len(p.idle) >= maxIdlePerNode {
		pc.close()
		return
	}
	p.idle = append(p.idle, pc)
}

func (c *Client) dialConn(ctx context.Context, addr string) (*pooledConn, error) {
	pc, err := c.dialTransport(ctx, addr)
	if err != nil {
		return nil, err
	}
	if err := c.applyDeadline(ctx, pc); err != nil {
		pc.close()
		return nil, err
	}
	if err := c.authenticateConn(pc); err != nil {
		pc.close()
		return nil, err
	}
	if c.target.DB > 0 {
		selVal, err := execRawOnConn(pc, "SELECT", strconv.Itoa(c.target.DB))
		if err != nil {
			pc.close()
			return nil, err
		}
		if selVal.Kind == resp.KindError {
			pc.close()
			return nil, mapRESPError(selVal)
		}
	}
	return pc, nil
}

func (c *Client) dialTransport(ctx context.Context, addr string) (*pooledConn, error) {
	var tlsServerName string
	if c.tlsCfg != nil && c.tlsCfg.ServerName == "" {
		if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			if net.ParseIP(h) != nil {
				tlsServerName = h
			} else if !c.tlsCfg.InsecureSkipVerify {
				return nil, exitcode.New(exitcode.Connection, "refusing TLS redirect from IP target to unpinned hostname without --sni", nil)
			}
		}
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, cancel = context.WithTimeout(ctx, c.target.Timeout)
		defer cancel()
	}

	dialer := &net.Dialer{Timeout: c.target.Timeout}
	conn, err := dialer.DialContext(dialCtx, c.target.Network, addr)
	if err != nil {
		return nil, mapNetError("dial "+redact.SanitizeInline(addr), err)
	}

	if c.tlsCfg != nil {
		cfg := c.tlsCfg.Clone()
		if cfg.ServerName == "" && tlsServerName != "" {
			cfg.ServerName = tlsServerName
		}
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = conn.Close()
			return nil, mapNetError("tls handshake "+redact.SanitizeInline(addr), err)
		}
		conn = tlsConn
	}

	return &pooledConn{
		netConn: conn,
		r:       bufio.NewReaderSize(conn, 32*1024),
		w:       bufio.NewWriterSize(conn, 16*1024),
	}, nil
}

func (c *Client) authenticateConn(pc *pooledConn) error {
	if c.target.AWSIAM {
		creds, err := c.awsCredResolver(c.target.AWSProfile)
		if err != nil {
			return err
		}
		user := strings.TrimSpace(c.target.AWSUser)
		if user == "" {
			user = strings.TrimSpace(c.target.User)
		}
		if user == "" {
			user = "default"
		}
		token, err := GenerateElastiCacheIAMToken(
			c.target.AWSCacheName,
			user,
			c.target.AWSRegion,
			creds,
			c.nowFunc(),
		)
		if err != nil {
			return err
		}
		val, err := execRawOnConn(pc, "AUTH", user, token)
		if err != nil {
			return err
		}
		if val.Kind == resp.KindError {
			return mapRESPError(val)
		}
		return nil
	}

	if c.target.Password == "" {
		return nil
	}

	var args []string
	if c.target.User != "" {
		args = []string{"AUTH", c.target.User, c.target.Password}
	} else {
		args = []string{"AUTH", c.target.Password}
	}
	val, err := execRawOnConn(pc, args...)
	if err != nil {
		return err
	}
	if val.Kind == resp.KindError {
		return mapRESPError(val)
	}
	return nil
}

func (c *Client) applyDeadline(ctx context.Context, pc *pooledConn) error {
	if err := ctx.Err(); err != nil {
		return mapNetError("context", err)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(c.target.Timeout)
	}
	if err := pc.netConn.SetDeadline(deadline); err != nil {
		return mapNetError("set deadline", err)
	}
	return nil
}

func parseRedirect(errMsg string) (kind, addr string, ok bool) {
	fields := strings.Fields(errMsg)
	if len(fields) < 3 {
		return "", "", false
	}
	if fields[0] != "MOVED" && fields[0] != "ASK" {
		return "", "", false
	}
	if fields[2] == "" {
		return "", "", false
	}
	return fields[0], fields[2], true
}

func mapRESPError(val resp.Value) error {
	msg := redact.RedactString(val.Str)
	switch val.ErrCode() {
	case "NOAUTH", "WRONGPASS", "NOPERM":
		return exitcode.New(exitcode.Auth, msg, nil)
	case "OOM", "LOADING", "BUSY", "MASTERDOWN", "CLUSTERDOWN":
		return exitcode.New(exitcode.Critical, msg, nil)
	case "ERR", "WRONGTYPE", "CROSSSLOT":
		return exitcode.New(exitcode.BadRequest, msg, nil)
	default:
		return exitcode.New(exitcode.BadRequest, msg, nil)
	}
}

type redactedError struct {
	msg string
	err error
}

func (r *redactedError) Error() string { return r.msg }
func (r *redactedError) Unwrap() error { return r.err }

func mapNetError(op string, err error) error {
	var ce *exitcode.CodedError
	if errors.As(err, &ce) {
		return err
	}
	cleanOp := redact.RedactString(op)
	if err == nil {
		return exitcode.New(exitcode.Connection, cleanOp, nil)
	}
	return exitcode.New(exitcode.Connection, cleanOp, &redactedError{
		msg: redact.RedactString(err.Error()),
		err: err,
	})
}
