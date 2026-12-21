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
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/GBerghoff/keystat/internal/config"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

const (
	maxIdlePerNode     = 4
	maxRedirectHops    = 5
	maxTryAgainRetries = 3
	maxTopologyNodes   = 512
	defaultTimeout     = 5 * time.Second
)

var aLongTimeAgo = time.Unix(1, 0)

type addrZone uint8

const (
	zoneUnknown addrZone = iota
	zonePublic
	zonePrivate
	zoneLinkLocal
	zoneLoopback
)

type pooledConn struct {
	netConn  net.Conn
	r        *bufio.Reader
	w        *bufio.Writer
	readOnly bool
	poisoned bool
}

func (pc *pooledConn) close() {
	if pc != nil && pc.netConn != nil {
		_ = pc.netConn.Close()
	}
}

// Client manages pooled connections to a standalone, sentinel, or cluster Valkey/Redis target.
type Client struct {
	target           *config.ResolvedTarget
	tlsCfg           *tls.Config
	awsCredResolver  func(profile string) (AWSCredentials, error)
	nowFunc          func() time.Time
	allowWrite       atomic.Bool
	mu               sync.Mutex
	pools            map[string][]*pooledConn
	primaryAddr      string
	seedZone         addrZone
	sentinelResolved bool
	slotAddrs        [totalHashSlots]string
	hasSlotTable     bool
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
	if cp.Cluster && cp.DB > 0 {
		return nil, exitcode.New(exitcode.BadRequest, "cluster mode only supports database 0 (-n 0)", nil)
	}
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

	c := &Client{
		target:          &cp,
		tlsCfg:          tlsCfg,
		awsCredResolver: ResolveAWSCredentials,
		nowFunc:         time.Now,
		pools:           make(map[string][]*pooledConn),
		primaryAddr:     cp.Addr,
		seedZone:        initialSeedZone(cp.Addr),
	}
	c.allowWrite.Store(cp.AllowWrite)
	return c, nil
}

func buildTLSConfig(target *config.ResolvedTarget) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         target.ServerName,
		InsecureSkipVerify: target.Insecure, //nolint:gosec // G402: honors explicit --insecure TLS skip-verify opt-in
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

// Target returns a shallow copy of the resolved target configuration for c.
func (c *Client) Target() *config.ResolvedTarget {
	if c == nil || c.target == nil {
		return nil
	}
	cp := *c.target
	cp.AllowWrite = c.allowWrite.Load()
	return &cp
}

// Close closes all pooled connections held by c.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	pools := c.pools
	c.pools = make(map[string][]*pooledConn)
	c.mu.Unlock()

	for _, list := range pools {
		for _, pc := range list {
			pc.close()
		}
	}
	return nil
}

// Do executes a command against the primary endpoint (or cached cluster slot owner),
// following cluster MOVED/ASK redirects up to 5 hops and retrying -TRYAGAIN up to 3 times
// while enforcing read-only command guardrails.
func (c *Client) Do(ctx context.Context, args ...string) (resp.Value, error) {
	if err := CheckCommand(args, c.allowWrite.Load()); err != nil {
		return resp.Value{}, err
	}
	primaryAddr, err := c.resolvePrimaryAddr(ctx)
	if err != nil {
		return resp.Value{}, err
	}

	addr := primaryAddr
	cachedSlot := -1
	if slotAddr, slot, ok := c.lookupSlotAddr(args); ok {
		addr = slotAddr
		cachedSlot = slot
	}

	asking := false
	redirects := 0
	tryAgainAttempts := 0
	for {
		val, err := c.execSingle(ctx, addr, false, asking, args...)
		if err != nil {
			if c.canFallbackFromSlotCache(ctx, cachedSlot, addr, primaryAddr, args) {
				c.clearSlotOwner(cachedSlot, addr)
				addr = primaryAddr
				cachedSlot = -1
				asking = false
				continue
			}
			if ctx.Err() == nil {
				c.invalidateSentinelPrimary()
			}
			return resp.Value{}, err
		}
		if val.Kind != resp.KindError {
			return val, nil
		}
		if val.ErrCode() == "READONLY" {
			c.invalidateSentinelPrimary()
			return resp.Value{}, c.mapRESPError(val)
		}
		if val.ErrCode() == "TRYAGAIN" && tryAgainAttempts < maxTryAgainRetries {
			tryAgainAttempts++
			if err := sleepWithContext(ctx, time.Duration(tryAgainAttempts)*25*time.Millisecond); err != nil {
				return resp.Value{}, mapNetError("context", err)
			}
			continue
		}
		nextAddr, nextAsking, err := c.nextRedirectTarget(val, redirects)
		if err != nil {
			return resp.Value{}, err
		}
		addr = nextAddr
		cachedSlot = -1
		asking = nextAsking
		redirects++
	}
}

func (c *Client) canFallbackFromSlotCache(ctx context.Context, cachedSlot int, addr, primaryAddr string, args []string) bool {
	return cachedSlot >= 0 && addr != primaryAddr && ctx.Err() == nil && CheckCommand(args, false) == nil
}

func (c *Client) nextRedirectTarget(val resp.Value, redirects int) (nextAddr string, asking bool, err error) {
	redirKind, slot, targetAddr, ok := parseRedirect(val.Str)
	if !ok {
		return "", false, c.mapRESPError(val)
	}
	if redirects >= maxRedirectHops {
		return "", false, exitcode.New(exitcode.Connection, "exceeded cluster redirect limit", nil)
	}
	if err := c.validatePeerAddr(targetAddr); err != nil {
		return "", false, err
	}
	if redirKind == "MOVED" && slot >= 0 {
		c.updateSlotOwner(slot, targetAddr)
	}
	return targetAddr, redirKind == "ASK", nil
}

// DoOnAddr executes a command directly on addr, sending READONLY first when readOnlyReplica is true.
func (c *Client) DoOnAddr(ctx context.Context, addr string, readOnlyReplica bool, args ...string) (resp.Value, error) {
	if err := CheckCommand(args, c.allowWrite.Load()); err != nil {
		return resp.Value{}, err
	}
	val, err := c.execSingle(ctx, addr, readOnlyReplica, false, args...)
	if err != nil {
		if !readOnlyReplica && ctx.Err() == nil && c.isSentinelPrimaryAddr(addr) {
			c.invalidateSentinelPrimary()
		}
		return resp.Value{}, err
	}
	if val.Kind == resp.KindError {
		if !readOnlyReplica && val.ErrCode() == "READONLY" && c.isSentinelPrimaryAddr(addr) {
			c.invalidateSentinelPrimary()
		}
		return val, c.mapRESPError(val)
	}
	return val, nil
}

// PipelineOnAddr executes multiple commands in a single network round-trip against addr.
// Individual command RESP errors are returned inline as KindError entries in the result slice.
func (c *Client) PipelineOnAddr(ctx context.Context, addr string, readOnlyReplica bool, cmds [][]string) ([]resp.Value, error) {
	if len(cmds) == 0 {
		return nil, nil
	}
	allowWrite := c.allowWrite.Load()
	for _, cmd := range cmds {
		if err := CheckCommand(cmd, allowWrite); err != nil {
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
		if canRetryReusedPipeline(ctx, reused, err, cmds) {
			pc2, dialErr := c.dialConn(ctx, addr)
			if dialErr != nil {
				return nil, dialErr
			}
			vals, err = c.runPipelineOnConn(ctx, pc2, readOnlyReplica, cmds)
			if err != nil {
				pc2.close()
				return nil, err
			}
			c.finishConn(addr, pc2, mutating)
			return vals, nil
		}
		return nil, err
	}
	c.finishConn(addr, pc, mutating)
	return vals, nil
}

func (c *Client) runPipelineOnConn(ctx context.Context, pc *pooledConn, readOnlyReplica bool, cmds [][]string) ([]resp.Value, error) {
	if err := c.applyDeadline(ctx, pc); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = pc.netConn.SetDeadline(aLongTimeAgo) })
	defer func() {
		if !stop() {
			pc.poisoned = true
		}
	}()

	if err := c.ensureConnMode(ctx, pc, readOnlyReplica); err != nil {
		return nil, err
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
		if canRetryReusedSingle(ctx, reused, err, args) {
			pc2, dialErr := c.dialConn(ctx, addr)
			if dialErr != nil {
				return resp.Value{}, dialErr
			}
			val, err = c.runSingleOnConn(ctx, pc2, readOnlyReplica, asking, args...)
			if err != nil {
				pc2.close()
				return resp.Value{}, err
			}
			c.finishConn(addr, pc2, mutating)
			return val, nil
		}
		return resp.Value{}, err
	}
	c.finishConn(addr, pc, mutating)
	return val, nil
}

func (c *Client) finishConn(addr string, pc *pooledConn, mutating bool) {
	if mutating || pc.poisoned {
		pc.close()
		return
	}
	c.releaseConn(addr, pc)
}

func isTimeoutError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func canRetryReusedSingle(ctx context.Context, reused bool, err error, args []string) bool {
	return reused && ctx.Err() == nil && !isTimeoutError(err) && CheckCommand(args, false) == nil
}

func canRetryReusedPipeline(ctx context.Context, reused bool, err error, cmds [][]string) bool {
	if !reused || ctx.Err() != nil || isTimeoutError(err) {
		return false
	}
	for _, cmd := range cmds {
		if CheckCommand(cmd, false) != nil {
			return false
		}
	}
	return true
}

func isConnStateMutating(args []string) bool {
	if len(args) == 0 {
		return false
	}
	cmd := strings.ToUpper(strings.TrimSpace(args[0]))
	switch cmd {
	case "SELECT", "MULTI", "EXEC", "DISCARD", "AUTH", "HELLO",
		"QUIT", "READONLY", "READWRITE", "RESET",
		"SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE",
		"MONITOR", "WATCH", "UNWATCH", "SYNC", "PSYNC", "REPLCONF":
		return true
	case "CLIENT":
		if len(args) < 2 {
			return true
		}
		switch strings.ToUpper(strings.TrimSpace(args[1])) {
		case "LIST", "INFO", "ID", "GETNAME":
			return false
		default:
			return true
		}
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
	stop := context.AfterFunc(ctx, func() { _ = pc.netConn.SetDeadline(aLongTimeAgo) })
	defer func() {
		if !stop() {
			pc.poisoned = true
		}
	}()

	if err := c.ensureConnMode(ctx, pc, readOnlyReplica); err != nil {
		return resp.Value{}, err
	}
	if asking {
		askVal, err := execRawOnConn(pc, "ASKING")
		if err != nil {
			return resp.Value{}, err
		}
		if askVal.Kind == resp.KindError {
			return resp.Value{}, c.mapRESPError(askVal)
		}
	}
	return execRawOnConn(pc, args...)
}

func (c *Client) ensureConnMode(_ context.Context, pc *pooledConn, readOnlyReplica bool) error {
	if readOnlyReplica && !pc.readOnly {
		v, err := execRawOnConn(pc, "READONLY")
		if err != nil {
			return err
		}
		if v.Kind == resp.KindError {
			lower := strings.ToLower(v.Str)
			if strings.Contains(lower, "cluster support disabled") || strings.Contains(lower, "unknown command") {
				return nil
			}
			return c.mapRESPError(v)
		}
		pc.readOnly = true
		return nil
	}
	if !readOnlyReplica && pc.readOnly {
		v, err := execRawOnConn(pc, "READWRITE")
		if err != nil {
			return err
		}
		if v.Kind == resp.KindError {
			lower := strings.ToLower(v.Str)
			if strings.Contains(lower, "cluster support disabled") || strings.Contains(lower, "unknown command") {
				pc.readOnly = false
				return nil
			}
			return c.mapRESPError(v)
		}
		pc.readOnly = false
	}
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

func (c *Client) invalidateSentinelPrimary() {
	if c.target.SentinelMaster == "" {
		return
	}
	c.mu.Lock()
	c.sentinelResolved = false
	c.mu.Unlock()
}

func (c *Client) isSentinelPrimaryAddr(addr string) bool {
	if c.target.SentinelMaster == "" {
		return false
	}
	c.mu.Lock()
	match := c.sentinelResolved && c.primaryAddr == addr
	c.mu.Unlock()
	return match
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
	stop := context.AfterFunc(ctx, func() { _ = pc.netConn.SetDeadline(aLongTimeAgo) })
	defer stop()

	val, err := execRawOnConn(pc, "SENTINEL", "GET-MASTER-ADDR-BY-NAME", masterName)
	if err != nil {
		return "", err
	}
	if val.Kind == resp.KindError {
		return "", c.mapRESPError(val)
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
	if err := c.verifySentinelMasterRole(ctx, masterAddr, masterName); err != nil {
		return "", err
	}
	return masterAddr, nil
}

func (c *Client) verifySentinelMasterRole(ctx context.Context, masterAddr, masterName string) error {
	val, err := c.execSingle(ctx, masterAddr, false, false, "ROLE")
	if err != nil {
		return err
	}
	if val.Kind == resp.KindError {
		mapped := c.mapRESPError(val)
		if isCommandRestricted(mapped) {
			return nil
		}
		return mapped
	}
	parts, ok := val.AsSlice()
	if !ok || len(parts) == 0 {
		return exitcode.New(
			exitcode.Connection,
			fmt.Sprintf("unexpected ROLE response from sentinel master %s", redact.SanitizeInline(masterAddr)),
			nil,
		)
	}
	role := strings.ToLower(strings.TrimSpace(parts[0].AsString()))
	if role != "master" {
		return exitcode.New(
			exitcode.Connection,
			fmt.Sprintf("sentinel master %q resolved to %s with ROLE %q instead of master (failover may be in progress)", redact.SanitizeInline(masterName), redact.SanitizeInline(masterAddr), redact.SanitizeInline(role)),
			nil,
		)
	}
	return nil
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
	hostNoZone, _, _ := strings.Cut(strings.Trim(host, "[]"), "%")
	if ip, parseErr := netip.ParseAddr(hostNoZone); parseErr == nil {
		if err := checkPeerIP(ip, c.getSeedZone(), addr); err != nil {
			return err
		}
	}
	if err := c.validatePeerTLSHost(addr); err != nil {
		return err
	}
	return nil
}

func (c *Client) isPeerAddr(addr string) bool {
	return !strings.EqualFold(strings.TrimSpace(addr), strings.TrimSpace(c.target.Addr))
}

func (c *Client) getSeedZone() addrZone {
	c.mu.Lock()
	z := c.seedZone
	c.mu.Unlock()
	return z
}

func (c *Client) setSeedZone(z addrZone) {
	if z == zoneUnknown {
		return
	}
	c.mu.Lock()
	c.seedZone = z
	c.mu.Unlock()
}

func initialSeedZone(addr string) addrZone {
	h := strings.TrimSpace(hostFromAddr(addr))
	if h == "" {
		return zoneUnknown
	}
	if strings.EqualFold(h, "localhost") {
		return zoneLoopback
	}
	hNoZone, _, _ := strings.Cut(h, "%")
	ip, err := netip.ParseAddr(hNoZone)
	if err != nil {
		return zoneUnknown
	}
	return classifyNetIP(ip)
}

func classifyNetIP(ip netip.Addr) addrZone {
	ip = ip.Unmap()
	switch {
	case !ip.IsValid():
		return zoneUnknown
	case ip.IsLoopback():
		return zoneLoopback
	case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast():
		return zoneLinkLocal
	case ip.IsPrivate():
		return zonePrivate
	default:
		return zonePublic
	}
}

func checkPeerIP(ip netip.Addr, seedZone addrZone, label string) error {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return exitcode.New(exitcode.Connection, fmt.Sprintf("invalid resolved peer address %q", redact.SanitizeInline(label)), nil)
	}
	if ip.IsUnspecified() {
		return exitcode.New(exitcode.Connection, fmt.Sprintf("refusing redirect to unspecified address %q", redact.SanitizeInline(label)), nil)
	}
	if ip.IsMulticast() {
		return exitcode.New(exitcode.Connection, fmt.Sprintf("refusing redirect to multicast address %q", redact.SanitizeInline(label)), nil)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		if seedZone != zoneLinkLocal {
			return exitcode.New(exitcode.Connection, fmt.Sprintf("refusing redirect to link-local address %q", redact.SanitizeInline(label)), nil)
		}
		return nil
	}
	if ip.IsLoopback() {
		if seedZone != zoneLoopback {
			return exitcode.New(exitcode.Connection, fmt.Sprintf("refusing redirect to loopback address %q from non-loopback seed", redact.SanitizeInline(label)), nil)
		}
		return nil
	}
	if ip.IsPrivate() && seedZone == zonePublic {
		return exitcode.New(exitcode.Connection, fmt.Sprintf("refusing redirect to private address %q from public seed", redact.SanitizeInline(label)), nil)
	}
	return nil
}

func parseControlAddrIP(address string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(address); err == nil {
		return ap.Addr().Unmap(), true
	}
	h, _, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, false
	}
	hNoZone, _, _ := strings.Cut(strings.Trim(h, "[]"), "%")
	ip, err := netip.ParseAddr(hNoZone)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func (c *Client) validatePeerTLSHost(peerAddr string) error {
	if !c.target.TLS || c.target.Insecure || (c.target.Password == "" && !c.target.AWSIAM) {
		return nil
	}
	if !c.isPeerAddr(peerAddr) {
		return nil
	}
	peerHost := normalizeHostname(hostFromAddr(peerAddr))
	if peerHost == "" || net.ParseIP(peerHost) != nil {
		return nil
	}
	seedHost := normalizeHostname(hostFromAddr(c.target.Addr))
	if net.ParseIP(seedHost) != nil {
		seedHost = ""
	}
	sniHost := normalizeHostname(c.target.ServerName)
	if net.ParseIP(sniHost) != nil {
		sniHost = ""
	}
	if seedHost == "" && sniHost == "" {
		if c.getSeedZone() == zoneLoopback && peerHost == "localhost" {
			return nil
		}
		return exitcode.New(
			exitcode.Connection,
			fmt.Sprintf("refusing cross-domain TLS redirect to %q with credentials configured", redact.SanitizeInline(peerHost)),
			nil,
		)
	}
	if hostsShareParentDomain(peerHost, seedHost) || hostsShareParentDomain(peerHost, sniHost) {
		return nil
	}
	return exitcode.New(
		exitcode.Connection,
		fmt.Sprintf("refusing cross-domain TLS redirect to %q with credentials configured", redact.SanitizeInline(peerHost)),
		nil,
	)
}

func normalizeHostname(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func hostsShareParentDomain(peerHost, refHost string) bool {
	if peerHost == "" || refHost == "" {
		return false
	}
	if peerHost == refHost {
		return true
	}
	pLabels := strings.Split(peerHost, ".")
	rLabels := strings.Split(refHost, ".")
	common := 0
	for pi, ri := len(pLabels)-1, len(rLabels)-1; pi >= 0 && ri >= 0; pi, ri = pi-1, ri-1 {
		if pLabels[pi] == "" || pLabels[pi] != rLabels[ri] {
			break
		}
		common++
	}
	return common >= 2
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
		stop := context.AfterFunc(ctx, func() { _ = pc.netConn.SetDeadline(aLongTimeAgo) })
		authErr := c.authenticateConn(pc)
		stop()
		if authErr != nil {
			pc.close()
			if isSentinelNoAuthError(authErr) {
				return c.dialTransport(ctx, addr)
			}
			return nil, authErr
		}
	}
	return pc, nil
}

func isSentinelNoAuthError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "no password is set") ||
		strings.Contains(lower, "without any password configured") ||
		strings.Contains(lower, "client sent auth, but no password")
}

func (c *Client) acquireConn(ctx context.Context, addr string) (*pooledConn, bool, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, false, exitcode.New(exitcode.Connection, "client is closed", nil)
	}
	if list := c.pools[addr]; len(list) > 0 {
		n := len(list) - 1
		pc := list[n]
		list[n] = nil
		c.pools[addr] = list[:n]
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
	if len(c.pools[addr]) >= maxIdlePerNode {
		pc.close()
		return
	}
	c.pools[addr] = append(c.pools[addr], pc)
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
	stop := context.AfterFunc(ctx, func() { _ = pc.netConn.SetDeadline(aLongTimeAgo) })
	stopped := false
	defer func() {
		if !stopped {
			stop()
		}
	}()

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
			if strings.Contains(strings.ToLower(selVal.Str), "select is not allowed in cluster mode") {
				return nil, exitcode.New(exitcode.BadRequest, "target is a cluster node and only supports database 0 (omit -n / /<db>)", nil)
			}
			return nil, c.mapRESPError(selVal)
		}
	}
	stopped = true
	if !stop() {
		pc.close()
		err := ctx.Err()
		if err == nil {
			err = context.Canceled
		}
		return nil, mapNetError("context", err)
	}
	return pc, nil
}

func hostFromAddr(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(addr, "[]")
}

func (c *Client) dialTransport(ctx context.Context, addr string) (*pooledConn, error) {
	isPeer := c.isPeerAddr(addr)
	if isPeer {
		if err := c.validatePeerTLSHost(addr); err != nil {
			return nil, err
		}
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, cancel = context.WithTimeout(ctx, c.target.Timeout)
		defer cancel()
	}

	dialer := &net.Dialer{Timeout: c.target.Timeout}
	if isPeer && c.target.Network != "unix" {
		seedZone := c.getSeedZone()
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			ip, ok := parseControlAddrIP(address)
			if !ok {
				return exitcode.New(exitcode.Connection, fmt.Sprintf("invalid resolved peer address %q", redact.SanitizeInline(address)), nil)
			}
			return checkPeerIP(ip, seedZone, address)
		}
	}
	conn, err := dialer.DialContext(dialCtx, c.target.Network, addr)
	if err != nil {
		return nil, mapNetError("dial "+redact.SanitizeInline(addr), err)
	}
	if !isPeer && c.target.Network != "unix" {
		c.recordSeedRemoteAddr(conn.RemoteAddr())
	}

	if c.tlsCfg != nil {
		cfg := c.tlsCfg.Clone()
		if !c.target.ExplicitSNI {
			if h := hostFromAddr(addr); h != "" {
				cfg.ServerName = h
			}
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

func (c *Client) recordSeedRemoteAddr(ra net.Addr) {
	ta, ok := ra.(*net.TCPAddr)
	if !ok || ta == nil {
		return
	}
	if ip, ok := netip.AddrFromSlice(ta.IP); ok {
		c.setSeedZone(classifyNetIP(ip))
	}
}

func (c *Client) resolveIAMService() string {
	if svc := strings.ToLower(strings.TrimSpace(c.target.AWSService)); svc != "" {
		return svc
	}
	if strings.Contains(strings.ToLower(c.target.Addr), ".memorydb.") ||
		strings.Contains(strings.ToLower(c.target.ServerName), ".memorydb.") {
		return awsMemoryDBService
	}
	return awsElastiCacheService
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
		token, err := GenerateIAMToken(
			creds,
			c.target.AWSRegion,
			c.resolveIAMService(),
			c.target.AWSCacheName,
			user,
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
			return c.mapRESPError(val)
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
		return c.mapRESPError(val)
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

func parseRedirect(errMsg string) (kind string, slot int, addr string, ok bool) {
	fields := strings.Fields(errMsg)
	if len(fields) < 3 {
		return "", -1, "", false
	}
	if fields[0] != "MOVED" && fields[0] != "ASK" {
		return "", -1, "", false
	}
	if fields[2] == "" {
		return "", -1, "", false
	}
	parsedSlot, err := strconv.Atoi(fields[1])
	if err != nil || parsedSlot < 0 || parsedSlot >= totalHashSlots {
		parsedSlot = -1
	}
	return fields[0], parsedSlot, fields[2], true
}

func (c *Client) mapRESPError(val resp.Value) error {
	code := val.ErrCode()
	if (code == "NOAUTH" || code == "WRONGPASS") && c != nil && c.target != nil && c.target.MissingPasswordEnv != "" {
		msg := fmt.Sprintf("%s (profile password_env %s is unset or empty)", redact.RedactString(val.Str), redact.SanitizeInline(c.target.MissingPasswordEnv))
		return exitcode.New(exitcode.Auth, msg, nil)
	}
	return mapRESPError(val)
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
