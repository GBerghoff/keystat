// Package diff compares configuration, topology, ACL rules, loaded modules,
// and optional keyspace prefix profiles between two Valkey/Redis environments.
package diff

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/GBerghoff/keystat/internal/client"
	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/model"
	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/scan"
)

const (
	defaultSampleSize      = 1000
	ttlPctDiffThreshold    = 20.0
	prefixOnlyMinShare     = 2.0
	prefixOnlyMinEstKeys   = 25
	smallDatasetMaxKeys    = 500
	smallDatasetMinEstKeys = 3
)

// Severity classifies the operational risk of an environment difference.
type Severity string

const (
	// SeverityBreaking indicates a mismatch likely to cause failures, OOMs, or auth outages.
	SeverityBreaking Severity = "breaking"
	// SeverityWarning indicates a behavioral, performance, or durability drift.
	SeverityWarning Severity = "warning"
	// SeverityInfo indicates a low-risk or informational difference.
	SeverityInfo Severity = "info"
)

// ItemDiff records a single difference between the left and right endpoints.
type ItemDiff struct {
	Category string   `json:"category"`
	Key      string   `json:"key"`
	Left     string   `json:"left"`
	Right    string   `json:"right"`
	Severity Severity `json:"severity"`
	Note     string   `json:"note,omitempty"`
}

// EndpointSummary captures top-level metadata for one compared endpoint.
type EndpointSummary struct {
	Label     string `json:"label"`
	Engine    string `json:"engine,omitempty"`
	Version   string `json:"version,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Primaries int    `json:"primaries"`
	Replicas  int    `json:"replicas"`
	TotalKeys int64  `json:"total_keys"`
}

// Summary counts reported differences by severity.
type Summary struct {
	Breaking int `json:"breaking"`
	Warning  int `json:"warning"`
	Info     int `json:"info"`
}

// Report is the complete output returned by Compare.
type Report struct {
	Left             EndpointSummary `json:"left"`
	Right            EndpointSummary `json:"right"`
	Identical        bool            `json:"identical"`
	Partial          bool            `json:"partial,omitempty"`
	Summary          Summary         `json:"summary"`
	Diffs            []ItemDiff      `json:"diffs"`
	UnchangedConfigs int             `json:"unchanged_configs"`
	Warnings         []string        `json:"warnings,omitempty"`
	ExitCode         int             `json:"exit_code"`
}

// Options controls which dimensions Compare evaluates and its exit code behavior.
type Options struct {
	ConfigsOnly     bool
	ACLsOnly        bool
	IncludePrefixes bool
	SampleSize      int
	ExitZero        bool
}

var ignoredConfigKeys = map[string]bool{
	"port":                      true,
	"tls-port":                  true,
	"bind":                      true,
	"dir":                       true,
	"logfile":                   true,
	"pidfile":                   true,
	"dbfilename":                true,
	"cluster-config-file":       true,
	"unixsocket":                true,
	"unixsocketperm":            true,
	"supervised":                true,
	"replicaof":                 true,
	"slaveof":                   true,
	"replica-announce-ip":       true,
	"replica-announce-port":     true,
	"cluster-announce-ip":       true,
	"cluster-announce-port":     true,
	"cluster-announce-bus-port": true,
	"cluster-announce-tls-port": true,
	"cluster-announce-hostname": true,
	"tls-cert-file":             true,
	"tls-key-file":              true,
	"tls-client-cert-file":      true,
	"tls-client-key-file":       true,
	"tls-dh-params-file":        true,
	"tls-ca-cert-file":          true,
	"tls-ca-cert-dir":           true,
	"bind-source-addr":          true,
	"replica-announce-hostname": true,
	"slave-announce-ip":         true,
	"slave-announce-port":       true,
	"cluster-port":              true,
	"syslog-ident":              true,
	"daemonize":                 true,
	"aclfile":                   true,
	"appendfilename":            true,
	"appenddirname":             true,
	"set-proc-title":            true,
	"proc-title-template":       true,
}

type sideData struct {
	label         string
	topo          *client.Topology
	cfg           map[string]string
	acls          []string
	modules       []client.ModuleInfo
	prefixRep     *model.PrefixReport
	warnings      []string
	cfgRestricted bool
	aclRestricted bool
	modRestricted bool
}

type compareScope struct {
	topology bool
	configs  bool
	acls     bool
	modules  bool
	prefixes bool
	sampleN  int
}

func resolveScope(opts Options) compareScope {
	sampleN := opts.SampleSize
	if sampleN <= 0 {
		sampleN = defaultSampleSize
	}
	return compareScope{
		topology: !opts.ConfigsOnly && !opts.ACLsOnly,
		configs:  !opts.ACLsOnly || opts.ConfigsOnly,
		acls:     !opts.ConfigsOnly || opts.ACLsOnly,
		modules:  !opts.ConfigsOnly && !opts.ACLsOnly,
		prefixes: opts.IncludePrefixes,
		sampleN:  sampleN,
	}
}

// Compare concurrently inspects leftClient and rightClient and returns a structured
// report of topology, configuration, ACL, module, and optional prefix differences.
func Compare(
	ctx context.Context,
	leftClient, rightClient *client.Client,
	leftLabel, rightLabel string,
	opts Options,
) (*Report, error) {
	if leftClient == nil || rightClient == nil {
		return nil, exitcode.New(exitcode.BadRequest, "both left and right clients are required", nil)
	}

	leftLabel = resolveLabel(leftLabel, leftClient)
	rightLabel = resolveLabel(rightLabel, rightClient)
	scope := resolveScope(opts)

	var (
		wg       sync.WaitGroup
		left     sideData
		right    sideData
		leftErr  error
		rightErr error
	)

	wg.Go(func() {
		left, leftErr = collectSide(ctx, leftClient, leftLabel, scope)
	})
	wg.Go(func() {
		right, rightErr = collectSide(ctx, rightClient, rightLabel, scope)
	})
	wg.Wait()

	if leftErr != nil {
		return nil, leftErr
	}
	if rightErr != nil {
		return nil, rightErr
	}

	return buildReport(left, right, scope, opts), nil
}

func resolveLabel(label string, c *client.Client) string {
	if s := strings.TrimSpace(label); s != "" {
		return redact.SanitizeInline(s)
	}
	if s := c.DisplayTarget(); s != "" {
		return redact.SanitizeInline(s)
	}
	return "unknown"
}

func collectSide(ctx context.Context, c *client.Client, label string, scope compareScope) (sideData, error) {
	topo, err := c.DiscoverTopology(ctx)
	if err != nil {
		return sideData{}, err
	}

	var (
		wg     sync.WaitGroup
		warnMu sync.Mutex
		out    = sideData{label: label, topo: topo}
	)

	addWarn := func(msg string) {
		if msg == "" {
			return
		}
		warnMu.Lock()
		out.warnings = append(out.warnings, fmt.Sprintf("%s: %s", label, msg))
		warnMu.Unlock()
	}

	if scope.configs {
		wg.Go(func() {
			m, warn, err := c.ConfigGet(ctx, "*")
			if warn != "" {
				addWarn(warn)
				out.cfgRestricted = true
			}
			if err != nil {
				addWarn(fmt.Sprintf("CONFIG GET unavailable: %s", err.Error()))
				out.cfgRestricted = true
				return
			}
			out.cfg = m
		})
	}

	if scope.acls {
		wg.Go(func() {
			list, warn, err := c.ACLList(ctx)
			if warn != "" {
				addWarn(warn)
				out.aclRestricted = true
			}
			if err != nil {
				addWarn(fmt.Sprintf("ACL LIST unavailable: %s", err.Error()))
				out.aclRestricted = true
				return
			}
			out.acls = list
		})
	}

	if scope.modules {
		wg.Go(func() {
			mods, warn, err := c.ModulesWithTopology(ctx, topo)
			if warn != "" {
				addWarn(warn)
				out.modRestricted = true
			}
			if err != nil {
				addWarn(fmt.Sprintf("MODULE LIST unavailable: %s", err.Error()))
				out.modRestricted = true
				return
			}
			out.modules = mods
		})
	}

	if scope.prefixes {
		wg.Go(func() {
			rep, err := scan.Run(ctx, c, scan.Options{
				SampleSize:    scope.sampleN,
				PreferReplica: true,
				Topology:      topo,
			})
			if err != nil {
				addWarn(fmt.Sprintf("prefix scan unavailable: %s", err.Error()))
				return
			}
			out.prefixRep = rep
		})
	}

	wg.Wait()
	return out, nil
}

func buildReport(left, right sideData, scope compareScope, opts Options) *Report {
	leftSum := summarizeEndpoint(left.label, left.topo)
	rightSum := summarizeEndpoint(right.label, right.topo)

	diffs := make([]ItemDiff, 0, 16)
	unchangedConfigs := 0

	if scope.topology {
		diffs = append(diffs, diffTopology(leftSum, rightSum)...)
	}
	if scope.configs {
		cfgDiffs, unchanged := diffSideConfigs(left, right)
		diffs = append(diffs, cfgDiffs...)
		unchangedConfigs = unchanged
	}
	if scope.acls && !left.aclRestricted && !right.aclRestricted && (len(left.acls) > 0 || len(right.acls) > 0) {
		diffs = append(diffs, diffACLs(left.acls, right.acls)...)
	}
	if scope.modules && !left.modRestricted && !right.modRestricted {
		diffs = append(diffs, diffModules(left.modules, right.modules)...)
	}
	if scope.prefixes && left.prefixRep != nil && right.prefixRep != nil {
		diffs = append(diffs, diffPrefixes(left.label, right.label, left.prefixRep, right.prefixRep)...)
	}

	partial := (scope.configs && (left.cfgRestricted || right.cfgRestricted)) ||
		(scope.acls && (left.aclRestricted || right.aclRestricted)) ||
		(scope.modules && (left.modRestricted || right.modRestricted))

	sortDiffs(diffs)

	var summary Summary
	for _, d := range diffs {
		switch d.Severity {
		case SeverityBreaking:
			summary.Breaking++
		case SeverityWarning:
			summary.Warning++
		default:
			summary.Info++
		}
	}

	warnings := make([]string, 0, len(left.warnings)+len(right.warnings))
	warnings = append(warnings, left.warnings...)
	warnings = append(warnings, right.warnings...)
	slices.Sort(warnings)

	identical := len(diffs) == 0
	code := exitcode.OK
	if !identical && !opts.ExitZero {
		code = exitcode.Warning
	}

	return &Report{
		Left:             leftSum,
		Right:            rightSum,
		Identical:        identical,
		Partial:          partial,
		Summary:          summary,
		Diffs:            diffs,
		UnchangedConfigs: unchangedConfigs,
		Warnings:         warnings,
		ExitCode:         code,
	}
}

func summarizeEndpoint(label string, topo *client.Topology) EndpointSummary {
	sum := EndpointSummary{Label: label}
	if topo == nil {
		return sum
	}
	sum.Mode = topo.Mode
	var fallbackKeys int64
	hasPrimary := false
	for _, n := range topo.Nodes {
		if n.Role == "replica" {
			sum.Replicas++
		} else {
			sum.Primaries++
		}
		if n.Err != "" {
			continue
		}
		if sum.Engine == "" && n.Info.Engine != "" {
			sum.Engine = n.Info.Engine
			sum.Version = n.Info.Version
		}
		if n.Role == "primary" {
			hasPrimary = true
			sum.TotalKeys += n.TotalKeys
		} else {
			fallbackKeys += n.TotalKeys
		}
	}
	if !hasPrimary {
		sum.TotalKeys = fallbackKeys
	}
	return sum
}

func diffTopology(left, right EndpointSummary) []ItemDiff {
	var out []ItemDiff
	if left.Mode != right.Mode {
		out = append(out, ItemDiff{
			Category: "topology",
			Key:      "mode",
			Left:     left.Mode,
			Right:    right.Mode,
			Severity: SeverityBreaking,
			Note:     "deployment topology mode mismatch (e.g. standalone vs cluster)",
		})
	}
	if left.Engine != "" && right.Engine != "" && left.Engine != right.Engine {
		out = append(out, ItemDiff{
			Category: "topology",
			Key:      "engine",
			Left:     left.Engine,
			Right:    right.Engine,
			Severity: SeverityWarning,
			Note:     "different server engine implementations",
		})
	}
	if left.Version != "" && right.Version != "" && left.Version != right.Version {
		sev := SeverityInfo
		if majorMinor(left.Version) != majorMinor(right.Version) {
			sev = SeverityWarning
		}
		out = append(out, ItemDiff{
			Category: "topology",
			Key:      "version",
			Left:     left.Version,
			Right:    right.Version,
			Severity: sev,
			Note:     "server version drift",
		})
	}
	if left.Primaries != right.Primaries {
		out = append(out, ItemDiff{
			Category: "topology",
			Key:      "primaries",
			Left:     strconv.Itoa(left.Primaries),
			Right:    strconv.Itoa(right.Primaries),
			Severity: SeverityWarning,
			Note:     "primary shard count differs",
		})
	}
	if left.Replicas != right.Replicas {
		sev := SeverityInfo
		note := "replica count differs"
		if (left.Replicas == 0) != (right.Replicas == 0) {
			sev = SeverityWarning
			note = "one environment has replicas while the other has none"
		}
		out = append(out, ItemDiff{
			Category: "topology",
			Key:      "replicas",
			Left:     strconv.Itoa(left.Replicas),
			Right:    strconv.Itoa(right.Replicas),
			Severity: sev,
			Note:     note,
		})
	}
	return out
}

func majorMinor(ver string) string {
	major, rest, ok := strings.Cut(ver, ".")
	if !ok {
		return ver
	}
	minor, _, _ := strings.Cut(rest, ".")
	return major + "." + minor
}

func diffSideConfigs(left, right sideData) ([]ItemDiff, int) {
	if !left.cfgRestricted && !right.cfgRestricted && (len(left.cfg) > 0 || len(right.cfg) > 0) {
		return diffConfigs(left.cfg, right.cfg)
	}

	leftMerged := mergeConfigWithInfoFallback(left.cfg, left.topo)
	rightMerged := mergeConfigWithInfoFallback(right.cfg, right.topo)
	if len(leftMerged) == 0 || len(rightMerged) == 0 {
		return nil, 0
	}

	leftShared := make(map[string]string, min(len(leftMerged), len(rightMerged)))
	rightShared := make(map[string]string, min(len(leftMerged), len(rightMerged)))
	for k, lv := range leftMerged {
		if rv, ok := rightMerged[k]; ok {
			leftShared[k] = lv
			rightShared[k] = rv
		}
	}
	if len(leftShared) == 0 {
		return nil, 0
	}
	return diffConfigs(leftShared, rightShared)
}

func mergeConfigWithInfoFallback(cfg map[string]string, topo *client.Topology) map[string]string {
	out := synthesizeConfigFromTopology(topo)
	for k, v := range cfg {
		nk := strings.ToLower(strings.TrimSpace(k))
		if nk != "" {
			out[nk] = strings.TrimSpace(v)
		}
	}
	return out
}

func synthesizeConfigFromTopology(topo *client.Topology) map[string]string {
	node, ok := primaryNodeForConfigFallback(topo)
	if !ok {
		return map[string]string{}
	}
	info := node.Info
	raw := info.Raw
	out := make(map[string]string, 8)

	if v := strings.TrimSpace(raw["maxmemory"]); v != "" {
		out["maxmemory"] = v
	} else if info.MaxMemory > 0 {
		out["maxmemory"] = strconv.FormatInt(info.MaxMemory, 10)
	}
	if p := strings.TrimSpace(info.MaxMemoryPolicy); p != "" {
		out["maxmemory-policy"] = p
	}
	if v := strings.TrimSpace(raw["maxclients"]); v != "" {
		out["maxclients"] = v
	} else if info.MaxClients > 0 {
		out["maxclients"] = strconv.FormatInt(info.MaxClients, 10)
	}
	if v := strings.TrimSpace(raw["configured_hz"]); v != "" {
		out["hz"] = v
	} else if v := strings.TrimSpace(raw["hz"]); v != "" {
		out["hz"] = v
	}
	if v := strings.TrimSpace(raw["tcp_backlog"]); v != "" {
		out["tcp-backlog"] = v
	}
	if v := strings.TrimSpace(raw["io_threads"]); v != "" {
		out["io-threads"] = v
	}
	if v := strings.TrimSpace(raw["aof_enabled"]); v == "1" {
		out["appendonly"] = "yes"
	} else if v == "0" {
		out["appendonly"] = "no"
	}
	if v := strings.TrimSpace(raw["repl_backlog_size"]); v != "" {
		out["repl-backlog-size"] = v
	} else if info.ReplBacklogSize > 0 {
		out["repl-backlog-size"] = strconv.FormatInt(info.ReplBacklogSize, 10)
	}
	if v := strings.TrimSpace(raw["cluster_enabled"]); v == "1" {
		out["cluster-enabled"] = "yes"
	} else if v == "0" {
		out["cluster-enabled"] = "no"
	}
	return out
}

func primaryNodeForConfigFallback(topo *client.Topology) (client.NodeSnapshot, bool) {
	if topo == nil {
		return client.NodeSnapshot{}, false
	}
	var fallback client.NodeSnapshot
	hasFallback := false
	for _, n := range topo.Nodes {
		if n.Err != "" {
			continue
		}
		if n.Role == "primary" {
			return n, true
		}
		if !hasFallback {
			fallback = n
			hasFallback = true
		}
	}
	return fallback, hasFallback
}

func diffConfigs(leftRaw, rightRaw map[string]string) ([]ItemDiff, int) {
	left := normalizeConfigMap(leftRaw)
	right := normalizeConfigMap(rightRaw)

	keys := make(map[string]struct{}, len(left)+len(right))
	for k := range left {
		keys[k] = struct{}{}
	}
	for k := range right {
		keys[k] = struct{}{}
	}

	var out []ItemDiff
	unchanged := 0
	for k := range keys {
		if ignoredConfigKeys[k] {
			continue
		}
		lv, lok := left[k]
		rv, rok := right[k]
		if lok && rok && lv == rv {
			unchanged++
			continue
		}
		// Skip optional engine-specific config keys that are missing on one side and empty on the other.
		if (!lok && rv == "") || (!rok && lv == "") {
			continue
		}
		leftDisplay := lv
		if !lok {
			leftDisplay = "<absent>"
		}
		rightDisplay := rv
		if !rok {
			rightDisplay = "<absent>"
		}
		sev, note := classifyConfigDiff(k, lv, rv)
		out = append(out, ItemDiff{
			Category: "config",
			Key:      k,
			Left:     leftDisplay,
			Right:    rightDisplay,
			Severity: sev,
			Note:     note,
		})
	}
	return out, unchanged
}

func normalizeConfigMap(raw map[string]string) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

func classifyConfigDiff(key, leftVal, rightVal string) (Severity, string) {
	switch key {
	case "maxmemory-policy":
		if strings.EqualFold(leftVal, "noeviction") || strings.EqualFold(rightVal, "noeviction") {
			return SeverityBreaking, "one side uses noeviction and will fail writes with -OOM when full"
		}
		return SeverityWarning, "eviction policy differs"
	case "cluster-enabled":
		return SeverityBreaking, "cluster mode differs between environments"
	case "acl-pubsub-default":
		return SeverityBreaking, "default ACL Pub/Sub channel permission policy differs"
	case "appendonly", "save":
		return SeverityWarning, "persistence configuration differs"
	case "maxmemory":
		return SeverityWarning, "memory ceiling differs"
	case "databases":
		return SeverityWarning, "logical database count differs"
	case "timeout", "tcp-keepalive":
		return SeverityWarning, "connection lifecycle setting differs"
	case "activedefrag", "io-threads", "hz":
		return SeverityWarning, "runtime performance tuning differs"
	case "notify-keyspace-events":
		return SeverityWarning, "keyspace notification behavior differs"
	case "repl-backlog-size", "min-replicas-to-write", "min-slaves-to-write":
		return SeverityWarning, "replication durability setting differs"
	case "repl-diskless-sync":
		return SeverityWarning, "diskless replication sync behavior differs"
	case "client-output-buffer-limit":
		return SeverityWarning, "client output buffer disconnect limit differs"
	}

	if strings.HasPrefix(key, "lazyfree-") {
		return SeverityWarning, "async deletion behavior differs"
	}
	if redact.IsSensitiveConfigKey(key) && ((leftVal == "") != (rightVal == "")) {
		return SeverityBreaking, "sensitive credential setting is configured on only one side"
	}
	return SeverityInfo, ""
}

type normalizedACL struct {
	user     string
	enabled  bool
	noPass   bool
	hasPass  bool
	perms    []string
	rendered string
}

func parseNormalizedACLs(lines []string) map[string]normalizedACL {
	out := make(map[string]normalizedACL, len(lines))
	for _, line := range lines {
		acl, ok := normalizeACLRule(line)
		if ok {
			out[acl.user] = acl
		}
	}
	return out
}

func normalizeACLRule(line string) (normalizedACL, bool) {
	fields := tokenizeACLRule(line)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "user") {
		return normalizedACL{}, false
	}
	a := normalizedACL{user: fields[1]}
	var statusFlags []string
	for _, tok := range fields[2:] {
		switch {
		case tok == "on":
			a.enabled = true
		case tok == "off":
			a.enabled = false
		case tok == "nopass":
			a.noPass = true
		case tok == "sanitize-payload" || tok == "skip-sanitize-payload" || tok == "resetpass":
			statusFlags = append(statusFlags, tok)
		case isACLPasswordToken(tok):
			a.hasPass = true
		default:
			a.perms = append(a.perms, tok)
		}
	}
	slices.Sort(statusFlags)

	parts := make([]string, 0, len(statusFlags)+len(a.perms)+2)
	if a.enabled {
		parts = append(parts, "on")
	} else {
		parts = append(parts, "off")
	}
	switch {
	case a.noPass:
		parts = append(parts, "nopass")
	case a.hasPass:
		parts = append(parts, "<password>")
	default:
		parts = append(parts, "<no-auth>")
	}
	parts = append(parts, statusFlags...)
	parts = append(parts, a.perms...)
	a.rendered = strings.Join(parts, " ")
	return a, true
}

func tokenizeACLRule(line string) []string {
	var tokens []string
	i := 0
	for i < len(line) {
		for i < len(line) && isASCIIWhitespace(line[i]) {
			i++
		}
		if i >= len(line) {
			break
		}
		if line[i] == '(' {
			end := findSelectorEnd(line, i)
			inner := strings.Join(strings.Fields(line[i+1:end]), " ")
			if end < len(line) && line[end] == ')' {
				tokens = append(tokens, "("+inner+")")
				i = end + 1
			} else {
				tokens = append(tokens, "("+inner)
				i = end
			}
			continue
		}
		start := i
		for i < len(line) && !isASCIIWhitespace(line[i]) && line[i] != '(' {
			i++
		}
		tokens = append(tokens, line[start:i])
	}
	return tokens
}

func findSelectorEnd(line string, openIdx int) int {
	depth := 0
	for j := openIdx; j < len(line); j++ {
		switch line[j] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return len(line)
}

func isASCIIWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

func isACLPasswordToken(tok string) bool {
	if len(tok) <= 1 {
		return false
	}
	if tok[0] == '#' || tok[0] == '>' || tok[0] == '<' {
		return true
	}
	if tok[0] != '!' {
		return false
	}
	if tok == "!"+redact.RedactedPlaceholder {
		return true
	}
	if len(tok) != 65 {
		return false
	}
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func samePermTokenMultiset(left, right []string) bool {
	if len(left) != len(right) || len(left) == 0 {
		return false
	}
	lc := slices.Clone(left)
	rc := slices.Clone(right)
	slices.Sort(lc)
	slices.Sort(rc)
	return slices.Equal(lc, rc)
}

func diffACLs(leftLines, rightLines []string) []ItemDiff {
	left := parseNormalizedACLs(leftLines)
	right := parseNormalizedACLs(rightLines)

	users := make(map[string]struct{}, len(left)+len(right))
	for u := range left {
		users[u] = struct{}{}
	}
	for u := range right {
		users[u] = struct{}{}
	}

	var out []ItemDiff
	for u := range users {
		la, lok := left[u]
		ra, rok := right[u]
		switch {
		case !lok:
			out = append(out, ItemDiff{
				Category: "acl",
				Key:      u,
				Left:     "<absent>",
				Right:    ra.rendered,
				Severity: SeverityBreaking,
				Note:     "ACL user missing in left environment",
			})
		case !rok:
			out = append(out, ItemDiff{
				Category: "acl",
				Key:      u,
				Left:     la.rendered,
				Right:    "<absent>",
				Severity: SeverityBreaking,
				Note:     "ACL user missing in right environment",
			})
		case la.rendered != ra.rendered:
			sev, note := classifyACLDiff(la, ra)
			out = append(out, ItemDiff{
				Category: "acl",
				Key:      u,
				Left:     la.rendered,
				Right:    ra.rendered,
				Severity: sev,
				Note:     note,
			})
		}
	}
	return out
}

func classifyACLDiff(left, right normalizedACL) (Severity, string) {
	if left.enabled != right.enabled {
		return SeverityBreaking, "ACL user enabled state differs (on vs off)"
	}
	if left.noPass != right.noPass {
		return SeverityBreaking, "ACL password protection differs (nopass vs password-protected)"
	}
	if left.hasPass != right.hasPass {
		return SeverityBreaking, "ACL password presence differs"
	}
	if slices.Equal(left.perms, right.perms) {
		return SeverityInfo, "ACL user status or payload-sanitization flags differ"
	}
	if samePermTokenMultiset(left.perms, right.perms) {
		return SeverityBreaking, "ACL rule evaluation order differs (rules are evaluated strictly left-to-right)"
	}
	return SeverityWarning, "ACL command or key permissions differ"
}

func diffModules(leftMods, rightMods []client.ModuleInfo) []ItemDiff {
	left := indexModules(leftMods)
	right := indexModules(rightMods)

	names := make(map[string]struct{}, len(left)+len(right))
	for name := range left {
		names[name] = struct{}{}
	}
	for name := range right {
		names[name] = struct{}{}
	}

	var out []ItemDiff
	for name := range names {
		lv, lok := left[name]
		rv, rok := right[name]
		switch {
		case !lok:
			out = append(out, ItemDiff{
				Category: "module",
				Key:      name,
				Left:     "<absent>",
				Right:    fmt.Sprintf("v%d", rv),
				Severity: SeverityBreaking,
				Note:     "module loaded only in right environment",
			})
		case !rok:
			out = append(out, ItemDiff{
				Category: "module",
				Key:      name,
				Left:     fmt.Sprintf("v%d", lv),
				Right:    "<absent>",
				Severity: SeverityBreaking,
				Note:     "module loaded only in left environment",
			})
		case lv != rv:
			out = append(out, ItemDiff{
				Category: "module",
				Key:      name,
				Left:     fmt.Sprintf("v%d", lv),
				Right:    fmt.Sprintf("v%d", rv),
				Severity: SeverityWarning,
				Note:     "module version differs",
			})
		}
	}
	return out
}

func indexModules(mods []client.ModuleInfo) map[string]int64 {
	out := make(map[string]int64, len(mods))
	for _, m := range mods {
		if m.Name == "" {
			continue
		}
		if cur, exists := out[m.Name]; !exists || m.Version > cur {
			out[m.Name] = m.Version
		}
	}
	return out
}

func diffPrefixes(leftLabel, rightLabel string, leftRep, rightRep *model.PrefixReport) []ItemDiff {
	leftMap := make(map[string]model.PrefixStat, len(leftRep.Prefixes))
	rightMap := make(map[string]model.PrefixStat, len(rightRep.Prefixes))
	patterns := make(map[string]struct{}, len(leftRep.Prefixes)+len(rightRep.Prefixes))

	for _, p := range leftRep.Prefixes {
		leftMap[p.Pattern] = p
		patterns[p.Pattern] = struct{}{}
	}
	for _, p := range rightRep.Prefixes {
		rightMap[p.Pattern] = p
		patterns[p.Pattern] = struct{}{}
	}

	leftTotal := leftRep.TotalDBKeys
	if leftTotal <= 0 {
		leftTotal = leftRep.SampledKeys
	}
	rightTotal := rightRep.TotalDBKeys
	if rightTotal <= 0 {
		rightTotal = rightRep.SampledKeys
	}
	maxTotal := max(leftTotal, rightTotal)

	var out []ItemDiff
	for pat := range patterns {
		lp, lok := leftMap[pat]
		rp, rok := rightMap[pat]
		switch {
		case lok && rok:
			if lp.DominantType != "" && rp.DominantType != "" && lp.DominantType != rp.DominantType {
				out = append(out, ItemDiff{
					Category: "prefix",
					Key:      pat + " (type)",
					Left:     lp.DominantType,
					Right:    rp.DominantType,
					Severity: SeverityBreaking,
					Note:     "dominant key data type differs for pattern",
				})
			}
			if math.Abs(lp.NoTTLPct-rp.NoTTLPct) >= ttlPctDiffThreshold {
				note := formatTTLDiffNote(leftLabel, rightLabel, lp, rp)
				out = append(out, ItemDiff{
					Category: "prefix",
					Key:      pat + " (ttl)",
					Left:     fmt.Sprintf("%.0f%% no-TTL", lp.NoTTLPct),
					Right:    fmt.Sprintf("%.0f%% no-TTL", rp.NoTTLPct),
					Severity: SeverityWarning,
					Note:     note,
				})
			}
		case lok && isNotablePrefix(lp, rightTotal, maxTotal):
			out = append(out, ItemDiff{
				Category: "prefix",
				Key:      pat,
				Left:     fmt.Sprintf("%s (%d est keys)", lp.DominantType, lp.EstKeys),
				Right:    "<absent>",
				Severity: SeverityInfo,
				Note:     "keyspace pattern observed only in left environment",
			})
		case rok && isNotablePrefix(rp, leftTotal, maxTotal):
			out = append(out, ItemDiff{
				Category: "prefix",
				Key:      pat,
				Left:     "<absent>",
				Right:    fmt.Sprintf("%s (%d est keys)", rp.DominantType, rp.EstKeys),
				Severity: SeverityInfo,
				Note:     "keyspace pattern observed only in right environment",
			})
		}
	}
	return out
}

func formatTTLDiffNote(leftLabel, rightLabel string, lp, rp model.PrefixStat) string {
	leftCtx := formatPrefixTTLContext(lp)
	rightCtx := formatPrefixTTLContext(rp)
	if lp.NoTTLPct < rp.NoTTLPct {
		return fmt.Sprintf("TTL set in %s (%s) vs missing in %s (%s)", leftLabel, leftCtx, rightLabel, rightCtx)
	}
	return fmt.Sprintf("TTL missing in %s (%s) vs set in %s (%s)", leftLabel, leftCtx, rightLabel, rightCtx)
}

func formatPrefixTTLContext(p model.PrefixStat) string {
	if p.AvgTTLSeconds > 0 {
		return fmt.Sprintf("%.0f%% no-TTL, avg TTL %ds, %d est keys, %s", p.NoTTLPct, p.AvgTTLSeconds, p.EstKeys, formatCompactBytes(p.EstBytes))
	}
	return fmt.Sprintf("%.0f%% no-TTL, %d est keys, %s", p.NoTTLPct, p.EstKeys, formatCompactBytes(p.EstBytes))
}

func formatCompactBytes(b int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.1f GB", float64(b)/gb)
	case b >= mb:
		return fmt.Sprintf("%.1f MB", float64(b)/mb)
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/kb)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func isNotablePrefix(p model.PrefixStat, otherTotalKeys, maxTotalKeys int64) bool {
	return p.MemorySharePct >= prefixOnlyMinShare ||
		p.EstKeys >= prefixOnlyMinEstKeys ||
		(otherTotalKeys == 0 && p.EstKeys >= 1) ||
		(maxTotalKeys <= smallDatasetMaxKeys && p.EstKeys >= smallDatasetMinEstKeys)
}

func sortDiffs(diffs []ItemDiff) {
	slices.SortFunc(diffs, func(a, b ItemDiff) int {
		if c := cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Category, b.Category); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})
}

func severityRank(s Severity) int {
	switch s {
	case SeverityBreaking:
		return 0
	case SeverityWarning:
		return 1
	default:
		return 2
	}
}
