// Package config manages saved Valkey and Redis connection profiles, environment variable
// overrides, URL parsing, and cross-origin credential isolation.
package config

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GBerghoff/keystat/internal/exitcode"
	"github.com/GBerghoff/keystat/internal/redact"
)

// DefaultAddr is used when no profile, env var, or CLI flag specifies an endpoint.
const DefaultAddr = "127.0.0.1:6379"

// Profile stores a named connection profile in config.yaml.
type Profile struct {
	URL            string `yaml:"url,omitempty" json:"url,omitempty"`
	User           string `yaml:"user,omitempty" json:"user,omitempty"`
	Password       string `yaml:"password,omitempty" json:"password,omitempty"`
	PasswordEnv    string `yaml:"password_env,omitempty" json:"password_env,omitempty"`
	DB             int    `yaml:"db,omitempty" json:"db,omitempty"`
	TLS            bool   `yaml:"tls,omitempty" json:"tls,omitempty"`
	CACert         string `yaml:"cacert,omitempty" json:"cacert,omitempty"`
	Cert           string `yaml:"cert,omitempty" json:"cert,omitempty"`
	Key            string `yaml:"key,omitempty" json:"key,omitempty"`
	ServerName     string `yaml:"sni,omitempty" json:"sni,omitempty"`
	Insecure       bool   `yaml:"insecure,omitempty" json:"insecure,omitempty"`
	Cluster        bool   `yaml:"cluster,omitempty" json:"cluster,omitempty"`
	SentinelMaster string `yaml:"sentinel_master,omitempty" json:"sentinel_master,omitempty"`
	AWSIAM         bool   `yaml:"aws_iam,omitempty" json:"aws_iam,omitempty"`
	AWSRegion      string `yaml:"aws_region,omitempty" json:"aws_region,omitempty"`
	AWSCacheName   string `yaml:"aws_cache_name,omitempty" json:"aws_cache_name,omitempty"`
	AWSUser        string `yaml:"aws_user,omitempty" json:"aws_user,omitempty"`
	AWSProfile     string `yaml:"aws_profile,omitempty" json:"aws_profile,omitempty"`
	AWSService     string `yaml:"aws_service,omitempty" json:"aws_service,omitempty"`
}

// EffectiveDB returns p.DB when positive, or the DB encoded in p.URL (0 otherwise).
func (p Profile) EffectiveDB() int {
	if p.DB > 0 {
		return p.DB
	}
	if p.URL != "" {
		if ep, err := ParseEndpoint(p.URL); err == nil && ep.HasDB {
			return ep.DB
		}
	}
	return 0
}

// Redacted returns a shallow copy of Profile with inline secrets masked.
func (p Profile) Redacted() Profile {
	cp := p
	if cp.URL != "" {
		cp.URL = redact.RedactURL(cp.URL)
	}
	if cp.Password != "" {
		cp.Password = redact.RedactedPlaceholder
	}
	return cp
}

// File represents ~/.config/keystat/config.yaml.
type File struct {
	ActiveProfile string             `yaml:"active_profile,omitempty" json:"active_profile,omitempty"`
	Profiles      map[string]Profile `yaml:"profiles,omitempty" json:"profiles,omitempty"`
}

// Overrides captures CLI flags supplied for a single invocation.
type Overrides struct {
	ProfileName        string
	URL                string
	Host               string
	Port               int
	User               string
	Password           string
	HasPassword        bool
	DB                 int
	HasDB              bool
	TLS                bool
	HasTLS             bool
	CACert             string
	Cert               string
	Key                string
	ServerName         string
	Insecure           bool
	HasInsecure        bool
	Cluster            bool
	HasCluster         bool
	SentinelMaster     string
	AWSIAM             bool
	HasAWSIAM          bool
	AWSRegion          string
	AWSCacheName       string
	AWSUser            string
	AWSProfile         string
	AWSService         string
	Timeout            time.Duration
	AllowWrite         bool
	AllowCleartextAuth bool
}

// ResolvedTarget holds the concrete connection parameters used by client packages.
type ResolvedTarget struct {
	ProfileName        string
	Scheme             string // "valkey", "valkeys", "redis", "rediss", "unix", or ""
	Network            string // "tcp" or "unix"
	Addr               string // "host:port" or socket path
	DisplayURL         string // redacted display identifier
	User               string
	Password           string
	MissingPasswordEnv string // set when profile password_env was configured but unset/empty
	DB                 int
	TLS                bool
	CACert             string
	Cert               string
	Key                string
	ServerName         string
	ExplicitSNI        bool
	Insecure           bool
	Cluster            bool
	SentinelMaster     string
	AWSIAM             bool
	AWSRegion          string
	AWSCacheName       string
	AWSUser            string
	AWSProfile         string
	AWSService         string
	Timeout            time.Duration
	AllowWrite         bool
}

// DefaultPath returns the default config.yaml path (~/.config/keystat/config.yaml).
func DefaultPath() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("KEYSTAT_CONFIG")); custom != "" {
		return expandTilde(custom)
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "keystat", "config.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", exitcode.New(exitcode.BadRequest, "cannot determine user home directory", err)
	}
	return filepath.Join(home, ".config", "keystat", "config.yaml"), nil
}

// HistoryPath returns the sibling history.jsonl path in the config directory.
func HistoryPath(cfgPath string) (string, error) {
	if cfgPath == "" {
		var err error
		cfgPath, err = DefaultPath()
		if err != nil {
			return "", err
		}
	}
	return filepath.Join(filepath.Dir(cfgPath), "history.jsonl"), nil
}

func expandTilde(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", exitcode.New(exitcode.BadRequest, "cannot expand '~' without HOME", err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

// Load reads config.yaml, returning an empty File when the path does not exist.
func Load(path string) (*File, error) {
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return nil, err
		}
	} else {
		var err error
		path, err = expandTilde(path)
		if err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &File{Profiles: map[string]Profile{}}, nil
		}
		return nil, exitcode.New(exitcode.BadRequest, "read config file", err)
	}
	var cfg File
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, exitcode.New(exitcode.BadRequest, "parse config file", err)
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]Profile{}
	}
	return &cfg, nil
}

// Save writes File atomically with 0600 permissions while preserving symlinks.
func Save(path string, cfg *File) error {
	if cfg == nil {
		return exitcode.New(exitcode.BadRequest, "nil config", nil)
	}
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return err
		}
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return exitcode.New(exitcode.BadRequest, "marshal config", err)
	}
	return WriteAtomic0600(path, data)
}

// WriteAtomic0600 writes data to path atomically with 0600 permissions while preserving symlinks.
func WriteAtomic0600(path string, data []byte) error {
	if strings.TrimSpace(path) == "" {
		return exitcode.New(exitcode.BadRequest, "empty file path", nil)
	}
	expanded, err := expandTilde(path)
	if err != nil {
		return err
	}
	targetPath, err := resolveSymlinkTarget(expanded)
	if err != nil {
		return exitcode.New(exitcode.BadRequest, "resolve file path", err)
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return exitcode.New(exitcode.BadRequest, "create directory", err)
	}

	tmp, err := os.CreateTemp(dir, ".keystat-*.tmp")
	if err != nil {
		return exitcode.New(exitcode.BadRequest, "create temp file", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return exitcode.New(exitcode.BadRequest, "chmod temp file", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return exitcode.New(exitcode.BadRequest, "write temp file", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return exitcode.New(exitcode.BadRequest, "sync temp file", err)
	}
	if err := tmp.Close(); err != nil {
		return exitcode.New(exitcode.BadRequest, "close temp file", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return exitcode.New(exitcode.BadRequest, "replace target file", err)
	}
	cleanup = false
	return nil
}

func resolveSymlinkTarget(p string) (string, error) {
	cur := p
	for range 16 {
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return cur, nil
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return cur, nil
		}
		link, err := os.Readlink(cur)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(link) {
			link = filepath.Join(filepath.Dir(cur), link)
		}
		cur = link
	}
	return "", fmt.Errorf("too many symlink hops for %s", p)
}

// SortedNames returns profile names in deterministic alphabetical order.
func (f *File) SortedNames() []string {
	if f == nil || len(f.Profiles) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(f.Profiles))
}

// ValidateNewProfile ensures a profile to be saved has a valid URL without inline credentials.
func ValidateNewProfile(name string, p Profile) error {
	if strings.TrimSpace(name) == "" {
		return exitcode.New(exitcode.BadRequest, "profile name cannot be empty", nil)
	}
	if strings.ContainsAny(name, " \t\r\n/\\:") {
		return exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid profile name %q", name), nil)
	}
	ep, err := ParseEndpoint(p.URL)
	if err != nil {
		return err
	}
	if ep.HasInlinePassword {
		return exitcode.New(exitcode.BadRequest, "refusing to store inline URL password on disk; use --password-env instead", nil)
	}
	return nil
}

// ParsedEndpoint holds components extracted from a Valkey/Redis URL or host:port string.
type ParsedEndpoint struct {
	Scheme            string
	Network           string
	Addr              string
	TLS               bool
	User              string
	Password          string
	HasInlinePassword bool
	DB                int
	HasDB             bool
	ServerName        string
	SentinelMaster    string
}

// ParseEndpoint parses redis://, rediss://, valkey://, valkeys://, *-sentinel://, unix://, or host[:port].
func ParseEndpoint(raw string) (*ParsedEndpoint, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return &ParsedEndpoint{Network: "tcp", Addr: DefaultAddr}, nil
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return nil, exitcode.New(exitcode.BadRequest, "endpoint contains invalid control characters", nil)
	}

	if !strings.Contains(s, "://") {
		addr, host, err := normalizeHostPort(s, "6379")
		if err != nil {
			return nil, err
		}
		return &ParsedEndpoint{Network: "tcp", Addr: addr, ServerName: sniHost(host)}, nil
	}

	u, err := url.Parse(s)
	if err != nil {
		return nil, exitcode.New(exitcode.BadRequest, "invalid endpoint URL", err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "unix":
		sock := u.Path
		if sock == "" {
			sock = u.Opaque
		}
		if strings.TrimSpace(sock) == "" {
			return nil, exitcode.New(exitcode.BadRequest, "unix:// URL requires a socket path", nil)
		}
		return &ParsedEndpoint{Scheme: "unix", Network: "unix", Addr: sock}, nil

	case "redis", "rediss", "valkey", "valkeys":
		useTLS := scheme == "rediss" || scheme == "valkeys"
		if u.Host == "" {
			return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("%s:// URL is missing host", scheme), nil)
		}
		addr, host, err := normalizeHostPort(u.Host, "6379")
		if err != nil {
			return nil, err
		}
		ep := &ParsedEndpoint{
			Scheme:     scheme,
			Network:    "tcp",
			Addr:       addr,
			TLS:        useTLS,
			ServerName: sniHost(host),
		}
		if u.User != nil {
			ep.User = u.User.Username()
			if pw, ok := u.User.Password(); ok {
				ep.Password = pw
				ep.HasInlinePassword = true
			}
		}
		path := strings.Trim(u.Path, "/")
		if path != "" {
			db, convErr := strconv.Atoi(path)
			if convErr != nil || db < 0 {
				return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid database index %q in URL path", path), nil)
			}
			ep.DB = db
			ep.HasDB = true
		}
		if qdb := u.Query().Get("db"); qdb != "" && !ep.HasDB {
			db, convErr := strconv.Atoi(qdb)
			if convErr != nil || db < 0 {
				return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid db query parameter %q", qdb), nil)
			}
			ep.DB = db
			ep.HasDB = true
		}
		return ep, nil

	case "redis-sentinel", "rediss-sentinel", "valkey-sentinel", "valkeys-sentinel":
		return parseSentinelEndpoint(scheme, u)

	default:
		return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("unsupported endpoint scheme %q (expected valkey://, valkeys://, redis://, rediss://, valkey-sentinel://, redis-sentinel://, or unix://)", u.Scheme), nil)
	}
}

func parseSentinelEndpoint(scheme string, u *url.URL) (*ParsedEndpoint, error) {
	useTLS := scheme == "rediss-sentinel" || scheme == "valkeys-sentinel"
	if u.Host == "" {
		return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("%s:// URL is missing host", scheme), nil)
	}
	addr, host, err := normalizeHostPort(u.Host, "26379")
	if err != nil {
		return nil, err
	}
	ep := &ParsedEndpoint{
		Scheme:     scheme,
		Network:    "tcp",
		Addr:       addr,
		TLS:        useTLS,
		ServerName: sniHost(host),
	}
	if u.User != nil {
		ep.User = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			ep.Password = pw
			ep.HasInlinePassword = true
		}
	}
	path := strings.Trim(u.Path, "/")
	if path != "" {
		master, rest, hasSecond := strings.Cut(path, "/")
		ep.SentinelMaster = strings.TrimSpace(master)
		if hasSecond && rest != "" {
			db, convErr := strconv.Atoi(rest)
			if convErr != nil || db < 0 {
				return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid database index %q in sentinel URL path", rest), nil)
			}
			ep.DB = db
			ep.HasDB = true
		}
	}
	q := u.Query()
	if ep.SentinelMaster == "" {
		if m := strings.TrimSpace(q.Get("master")); m != "" {
			ep.SentinelMaster = m
		} else if m := strings.TrimSpace(q.Get("service")); m != "" {
			ep.SentinelMaster = m
		}
	}
	if qdb := q.Get("db"); qdb != "" && !ep.HasDB {
		db, convErr := strconv.Atoi(qdb)
		if convErr != nil || db < 0 {
			return nil, exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid db query parameter %q", qdb), nil)
		}
		ep.DB = db
		ep.HasDB = true
	}
	return ep, nil
}

func normalizeHostPort(hostPort, defaultPort string) (addr, host string, err error) {
	if h, p, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
		if h == "" {
			h = "127.0.0.1"
		}
		portNum, pErr := strconv.Atoi(p)
		if pErr != nil || portNum <= 0 || portNum > 65535 {
			return "", "", exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid port %q", p), nil)
		}
		return net.JoinHostPort(h, p), h, nil
	}
	trimmed := strings.Trim(hostPort, "[]")
	if trimmed == "" {
		return "", "", exitcode.New(exitcode.BadRequest, "empty endpoint host", nil)
	}
	if strings.Contains(hostPort, ":") && !strings.HasPrefix(hostPort, "[") {
		if net.ParseIP(trimmed) == nil {
			return "", "", exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid host:port %q", hostPort), nil)
		}
	}
	return net.JoinHostPort(trimmed, defaultPort), trimmed, nil
}

func sniHost(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

// Resolve merges CLI flags, environment variables, and profile defaults with cross-origin credential isolation.
func Resolve(cfg *File, ov Overrides) (*ResolvedTarget, error) {
	return ResolveWithLookup(cfg, ov, os.LookupEnv)
}

// ResolveWithLookup resolves target parameters using a caller-supplied env lookup function.
func ResolveWithLookup(cfg *File, ov Overrides, lookup func(string) (string, bool)) (*ResolvedTarget, error) {
	timeout := ov.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	selectedName, prof, cliExplicitProfile, err := selectProfile(cfg, ov.ProfileName, lookup)
	if err != nil {
		return nil, err
	}

	envURL := firstEnv(lookup, "KEYSTAT_URL", "VALKEY_URL", "REDIS_URL")
	cliEndpoint := buildCLIEndpoint(ov)

	// Enforce cross-origin credential and --insecure isolation whenever endpoint or TLS mode diverges.
	selectedName, prof = isolateCrossOriginProfile(selectedName, prof, cliExplicitProfile, cliEndpoint, envURL, ov)

	rawURL := prof.URL
	if envURL != "" {
		rawURL = envURL
	}
	if cliEndpoint != "" {
		rawURL = cliEndpoint
	}

	ep, err := ParseEndpoint(rawURL)
	if err != nil {
		return nil, err
	}

	res := &ResolvedTarget{
		ProfileName:    selectedName,
		Scheme:         ep.Scheme,
		Network:        ep.Network,
		Addr:           ep.Addr,
		User:           prof.User,
		DB:             prof.DB,
		TLS:            prof.TLS || ep.TLS,
		CACert:         prof.CACert,
		Cert:           prof.Cert,
		Key:            prof.Key,
		ServerName:     prof.ServerName,
		ExplicitSNI:    strings.TrimSpace(prof.ServerName) != "",
		Insecure:       prof.Insecure,
		Cluster:        prof.Cluster,
		SentinelMaster: prof.SentinelMaster,
		AWSIAM:         prof.AWSIAM,
		AWSRegion:      prof.AWSRegion,
		AWSCacheName:   prof.AWSCacheName,
		AWSUser:        prof.AWSUser,
		AWSProfile:     prof.AWSProfile,
		AWSService:     prof.AWSService,
		Timeout:        timeout,
		AllowWrite:     ov.AllowWrite,
	}

	if res.ServerName == "" {
		res.ServerName = ep.ServerName
	}

	// Profile secret resolution
	res.Password = prof.Password
	var missingPasswordEnv string
	if prof.PasswordEnv != "" {
		if v, ok := lookup(prof.PasswordEnv); ok && v != "" {
			res.Password = v
		} else if res.Password == "" {
			missingPasswordEnv = prof.PasswordEnv
		}
	}

	// URL inline credentials override profile when URL came from env or CLI (or profile itself)
	if ep.User != "" {
		res.User = ep.User
	}
	if ep.HasInlinePassword {
		res.Password = ep.Password
	}
	if ep.HasDB {
		res.DB = ep.DB
	}
	if ep.SentinelMaster != "" {
		res.SentinelMaster = ep.SentinelMaster
	}

	// Environment variable layer
	if err := applyEnvLayer(res, selectedName, prof, cliEndpoint, ep, ov, lookup); err != nil {
		return nil, err
	}

	// Explicit CLI flags win over all other layers
	if err := applyCLILayer(res, ov); err != nil {
		return nil, err
	}

	if res.Password == "" && missingPasswordEnv != "" {
		res.MissingPasswordEnv = missingPasswordEnv
	}

	res.DisplayURL = formatDisplayURL(res)
	return res, nil
}

func selectProfile(cfg *File, cliProfile string, lookup func(string) (string, bool)) (name string, p Profile, cliExplicit bool, err error) {
	if cfg == nil {
		cfg = &File{Profiles: map[string]Profile{}}
	}
	name = strings.TrimSpace(cliProfile)
	cliExplicit = name != ""
	requested := cliExplicit
	if !cliExplicit {
		if envP := firstEnv(lookup, "KEYSTAT_PROFILE"); envP != "" {
			name = envP
			requested = true
		}
	}
	if name == "" {
		name = strings.TrimSpace(cfg.ActiveProfile)
	}
	if name == "" {
		return "", Profile{}, false, nil
	}
	p, ok := cfg.Profiles[name]
	if !ok {
		if requested {
			return "", Profile{}, cliExplicit, exitcode.New(exitcode.BadRequest, fmt.Sprintf("profile %q not found", name), nil)
		}
		return "", Profile{}, false, nil
	}
	return name, p, cliExplicit, nil
}

func buildCLIEndpoint(ov Overrides) string {
	if strings.TrimSpace(ov.URL) != "" {
		return strings.TrimSpace(ov.URL)
	}
	if strings.TrimSpace(ov.Host) != "" || ov.Port > 0 {
		h := strings.TrimSpace(ov.Host)
		if h == "" {
			h = "127.0.0.1"
		}
		p := ov.Port
		if p <= 0 {
			p = 6379
		}
		return net.JoinHostPort(h, strconv.Itoa(p))
	}
	return ""
}

func isolateCrossOriginProfile(selectedName string, prof Profile, cliExplicit bool, cliEndpoint, envURL string, ov Overrides) (string, Profile) {
	if selectedName == "" {
		return "", prof
	}
	overrideRaw := cliEndpoint
	if overrideRaw == "" {
		overrideRaw = envURL
	}
	crossOrigin := false
	if overrideRaw != "" {
		crossOrigin = !sameOrigin(prof, overrideRaw, ov)
	} else if ov.HasTLS && !ov.TLS {
		crossOrigin = !sameOrigin(prof, prof.URL, ov)
	}
	if !crossOrigin {
		return selectedName, prof
	}
	if !cliExplicit {
		return "", Profile{}
	}
	prof.Password = ""
	prof.PasswordEnv = ""
	prof.Insecure = false
	prof.Cert = ""
	prof.Key = ""
	prof.AWSIAM = false
	return selectedName, prof
}

func sameOrigin(prof Profile, overrideRaw string, ov Overrides) bool {
	ea, errA := ParseEndpoint(prof.URL)
	eb, errB := ParseEndpoint(overrideRaw)
	if errA != nil || errB != nil {
		return false
	}
	profTLS := ea.TLS || prof.TLS
	ovEffectiveTLS := eb.TLS
	if ov.HasTLS {
		ovEffectiveTLS = ov.TLS
	}
	return ea.Network == eb.Network && strings.EqualFold(ea.Addr, eb.Addr) && profTLS == ovEffectiveTLS
}

func applyEnvLayer(
	res *ResolvedTarget,
	selectedName string,
	prof Profile,
	cliEndpoint string,
	ep *ParsedEndpoint,
	ov Overrides,
	lookup func(string) (string, bool),
) error {
	if u := firstEnv(lookup, "KEYSTAT_USER", "VALKEY_USER", "REDIS_USER"); u != "" {
		res.User = u
	}
	if pw, ok := firstEnvOK(lookup, "KEYSTAT_PASSWORD", "VALKEY_PASSWORD", "REDIS_PASSWORD", "REDISCLI_AUTH"); ok {
		res.Password = pw
	}
	if dbStr := firstEnv(lookup, "KEYSTAT_DB", "VALKEY_DB", "REDIS_DB"); dbStr != "" {
		if db, err := strconv.Atoi(dbStr); err == nil && db >= 0 {
			res.DB = db
		}
	}
	if err := applyEnvTLS(res, selectedName, prof, cliEndpoint, ep, ov, lookup); err != nil {
		return err
	}
	if ca := firstEnv(lookup, "KEYSTAT_CACERT", "VALKEY_CACERT", "REDIS_CACERT"); ca != "" {
		res.CACert = ca
	}
	if cert := firstEnv(lookup, "KEYSTAT_CERT", "VALKEY_CERT", "REDIS_CERT"); cert != "" {
		res.Cert = cert
	}
	if key := firstEnv(lookup, "KEYSTAT_KEY", "VALKEY_KEY", "REDIS_KEY"); key != "" {
		res.Key = key
	}
	if sni := firstEnv(lookup, "KEYSTAT_SNI", "VALKEY_SNI", "REDIS_SNI"); sni != "" {
		res.ServerName = sni
		res.ExplicitSNI = true
	}
	if ins := firstEnv(lookup, "KEYSTAT_INSECURE", "VALKEY_INSECURE", "REDIS_INSECURE"); ins != "" {
		if b, err := strconv.ParseBool(ins); err == nil {
			res.Insecure = b
		}
	}
	if reg := firstEnv(lookup, "KEYSTAT_AWS_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"); reg != "" && res.AWSRegion == "" {
		res.AWSRegion = reg
	}
	if svc := firstEnv(lookup, "KEYSTAT_AWS_SERVICE"); svc != "" {
		res.AWSService = svc
	}
	return nil
}

func applyEnvTLS(
	res *ResolvedTarget,
	selectedName string,
	prof Profile,
	cliEndpoint string,
	ep *ParsedEndpoint,
	ov Overrides,
	lookup func(string) (string, bool),
) error {
	envKey, tlsStr := firstEnvWithKey(lookup, "KEYSTAT_TLS", "VALKEY_TLS", "REDIS_TLS")
	if tlsStr == "" {
		return nil
	}
	b, err := strconv.ParseBool(tlsStr)
	if err != nil {
		return nil
	}
	if !b && isUnsafeEnvTLSDowngrade(res, selectedName, prof, cliEndpoint, ep, ov) {
		return exitcode.New(
			exitcode.BadRequest,
			fmt.Sprintf(
				"refusing to downgrade TLS profile %q to plaintext via %s while credentials are configured; unset %s, pass --tls, or pass an explicit non-TLS --url",
				selectedName, envKey, envKey,
			),
			nil,
		)
	}
	res.TLS = b
	return nil
}

func isUnsafeEnvTLSDowngrade(
	res *ResolvedTarget,
	selectedName string,
	prof Profile,
	cliEndpoint string,
	ep *ParsedEndpoint,
	ov Overrides,
) bool {
	if selectedName == "" || ov.AllowCleartextAuth {
		return false
	}
	if ov.HasTLS && ov.TLS {
		return false
	}
	if cliEndpoint != "" && ep != nil && !ep.TLS {
		return false
	}
	profTLS := prof.TLS
	if !profTLS && prof.URL != "" {
		if pep, err := ParseEndpoint(prof.URL); err == nil {
			profTLS = pep.TLS
		}
	}
	if !profTLS {
		return false
	}
	hasCreds := res.Password != "" || prof.Password != "" || prof.PasswordEnv != "" || res.AWSIAM || prof.AWSIAM
	return hasCreds
}

func applyCLILayer(res *ResolvedTarget, ov Overrides) error {
	if ov.User != "" {
		res.User = ov.User
	}
	if ov.HasPassword {
		res.Password = ov.Password
	}
	if ov.HasDB {
		if ov.DB < 0 {
			return exitcode.New(exitcode.BadRequest, fmt.Sprintf("invalid database index %d", ov.DB), nil)
		}
		res.DB = ov.DB
	}
	if ov.HasTLS {
		res.TLS = ov.TLS
	}
	if ov.CACert != "" {
		res.CACert = ov.CACert
	}
	if ov.Cert != "" {
		res.Cert = ov.Cert
	}
	if ov.Key != "" {
		res.Key = ov.Key
	}
	if ov.ServerName != "" {
		res.ServerName = ov.ServerName
		res.ExplicitSNI = true
	}
	if ov.HasInsecure {
		res.Insecure = ov.Insecure
	}
	if ov.HasCluster {
		res.Cluster = ov.Cluster
	}
	if ov.SentinelMaster != "" {
		res.SentinelMaster = ov.SentinelMaster
	}
	applyCLIAWSOverrides(res, ov)
	if err := expandTLSPaths(res); err != nil {
		return err
	}
	return validateResolvedTarget(res)
}

func applyCLIAWSOverrides(res *ResolvedTarget, ov Overrides) {
	if ov.HasAWSIAM {
		res.AWSIAM = ov.AWSIAM
	}
	if ov.AWSRegion != "" {
		res.AWSRegion = ov.AWSRegion
	}
	if ov.AWSCacheName != "" {
		res.AWSCacheName = ov.AWSCacheName
	}
	if ov.AWSUser != "" {
		res.AWSUser = ov.AWSUser
	}
	if ov.AWSProfile != "" {
		res.AWSProfile = ov.AWSProfile
	}
	if ov.AWSService != "" {
		res.AWSService = ov.AWSService
	}
}

func validateResolvedTarget(res *ResolvedTarget) error {
	if (res.Cert != "") != (res.Key != "") {
		return exitcode.New(exitcode.BadRequest, "mTLS requires both --cert and --key", nil)
	}
	if res.AWSIAM {
		res.TLS = true
		if res.AWSRegion == "" {
			return exitcode.New(exitcode.BadRequest, "--aws-iam requires --aws-region (or AWS_REGION)", nil)
		}
		if res.AWSCacheName == "" {
			return exitcode.New(exitcode.BadRequest, "--aws-iam requires --aws-cache-name (ElastiCache replication group or serverless cache ID)", nil)
		}
	}
	return nil
}

func expandTLSPaths(res *ResolvedTarget) error {
	for _, field := range []*string{&res.CACert, &res.Cert, &res.Key} {
		if *field == "" {
			continue
		}
		exp, err := expandTilde(*field)
		if err != nil {
			return err
		}
		*field = exp
	}
	return nil
}

func formatDisplayURL(res *ResolvedTarget) string {
	if res.Network == "unix" {
		return "unix://" + redact.SanitizeInline(res.Addr)
	}
	isSentinelScheme := strings.HasSuffix(res.Scheme, "-sentinel")
	isValkey := strings.HasPrefix(res.Scheme, "valkey")
	scheme := "redis"
	switch {
	case isSentinelScheme && isValkey && res.TLS:
		scheme = "valkeys-sentinel"
	case isSentinelScheme && isValkey:
		scheme = "valkey-sentinel"
	case isSentinelScheme && res.TLS:
		scheme = "rediss-sentinel"
	case isSentinelScheme:
		scheme = "redis-sentinel"
	case isValkey && res.TLS:
		scheme = "valkeys"
	case isValkey:
		scheme = "valkey"
	case res.TLS:
		scheme = "rediss"
	}
	if isSentinelScheme && res.SentinelMaster != "" {
		master := redact.SanitizeInline(res.SentinelMaster)
		if res.DB > 0 {
			return fmt.Sprintf("%s://%s/%s/%d", scheme, redact.SanitizeInline(res.Addr), master, res.DB)
		}
		return fmt.Sprintf("%s://%s/%s", scheme, redact.SanitizeInline(res.Addr), master)
	}
	if res.DB > 0 {
		return fmt.Sprintf("%s://%s/%d", scheme, redact.SanitizeInline(res.Addr), res.DB)
	}
	return fmt.Sprintf("%s://%s", scheme, redact.SanitizeInline(res.Addr))
}

func firstEnv(lookup func(string) (string, bool), keys ...string) string {
	_, v := firstEnvWithKey(lookup, keys...)
	return v
}

func firstEnvWithKey(lookup func(string) (string, bool), keys ...string) (string, string) {
	for _, k := range keys {
		if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
			return k, strings.TrimSpace(v)
		}
	}
	return "", ""
}

func firstEnvOK(lookup func(string) (string, bool), keys ...string) (string, bool) {
	for _, k := range keys {
		if v, ok := lookup(k); ok && v != "" {
			return v, true
		}
	}
	return "", false
}
