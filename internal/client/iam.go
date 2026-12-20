package client

import (
	"bufio"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
)

const (
	awsElastiCacheService     = "elasticache"
	awsMemoryDBService        = "memorydb"
	awsSigV4Algorithm         = "AWS4-HMAC-SHA256"
	awsIAMExpirySec           = "900"
	emptyPayloadSHA256        = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	containerCredsTimeout     = 2 * time.Second
	maxContainerCredsBytes    = 1 << 20
	ecsMetadataEndpointOrigin = "http://169.254.170.2"
)

// AWSCredentials holds AWS access credentials used for SigV4 IAM token generation.
type AWSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// ResolveAWSCredentials loads AWS credentials from environment variables or shared
// ~/.aws/credentials and ~/.aws/config files for the requested profile.
func ResolveAWSCredentials(profile string) (AWSCredentials, error) {
	home, _ := os.UserHomeDir()
	return resolveAWSCredentialsWith(profile, os.LookupEnv, home)
}

func resolveAWSCredentialsWith(profile string, lookup func(string) (string, bool), homeDir string) (AWSCredentials, error) {
	profile = strings.TrimSpace(profile)

	if profile == "" {
		ak := envVal(lookup, "AWS_ACCESS_KEY_ID")
		sk := envVal(lookup, "AWS_SECRET_ACCESS_KEY")
		if ak != "" && sk != "" {
			return AWSCredentials{
				AccessKeyID:     ak,
				SecretAccessKey: sk,
				SessionToken:    envVal(lookup, "AWS_SESSION_TOKEN"),
			}, nil
		}
		profile = envVal(lookup, "AWS_PROFILE")
		if profile == "" {
			profile = envVal(lookup, "AWS_DEFAULT_PROFILE")
		}
		if profile == "" && hasContainerCredentialsEnv(lookup) {
			return resolveContainerCredentials(lookup)
		}
		if profile == "" {
			profile = "default"
		}
	}

	dynamicProfile := false
	credFile := envVal(lookup, "AWS_SHARED_CREDENTIALS_FILE")
	if credFile == "" && homeDir != "" {
		credFile = filepath.Join(homeDir, ".aws", "credentials")
	}
	if credFile != "" {
		creds, ok, dyn := loadAWSINIProfile(credFile, profile, false)
		if ok {
			return creds, nil
		}
		dynamicProfile = dynamicProfile || dyn
	}

	cfgFile := envVal(lookup, "AWS_CONFIG_FILE")
	if cfgFile == "" && homeDir != "" {
		cfgFile = filepath.Join(homeDir, ".aws", "config")
	}
	if cfgFile != "" {
		creds, ok, dyn := loadAWSINIProfile(cfgFile, profile, true)
		if ok {
			return creds, nil
		}
		dynamicProfile = dynamicProfile || dyn
	}

	if dynamicProfile {
		return AWSCredentials{}, exitcode.New(
			exitcode.Auth,
			fmt.Sprintf("AWS profile %q uses dynamic SSO/assumed-role credentials; export temporary env credentials first with: eval \"$(aws configure export-credentials --profile %s --format env)\"", profile, profile),
			nil,
		)
	}

	return AWSCredentials{}, exitcode.New(
		exitcode.Auth,
		fmt.Sprintf("unable to resolve AWS credentials for profile %q (set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or configure ~/.aws/credentials)", profile),
		nil,
	)
}

func hasContainerCredentialsEnv(lookup func(string) (string, bool)) bool {
	return envVal(lookup, "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") != "" ||
		envVal(lookup, "AWS_CONTAINER_CREDENTIALS_FULL_URI") != ""
}

func resolveContainerCredentials(lookup func(string) (string, bool)) (AWSCredentials, error) {
	endpoint, err := containerCredentialsURL(lookup)
	if err != nil {
		return AWSCredentials{}, err
	}
	authHeader, err := containerAuthorizationHeader(lookup)
	if err != nil {
		return AWSCredentials{}, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), containerCredsTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return AWSCredentials{}, exitcode.New(exitcode.Auth, "build AWS container credentials request", err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	httpClient := &http.Client{
		Timeout: containerCredsTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return AWSCredentials{}, exitcode.New(exitcode.Auth, "fetch AWS container credentials", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return AWSCredentials{}, exitcode.New(
			exitcode.Auth,
			fmt.Sprintf("AWS container credentials endpoint returned HTTP %d", resp.StatusCode),
			nil,
		)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxContainerCredsBytes))
	if err != nil {
		return AWSCredentials{}, exitcode.New(exitcode.Auth, "read AWS container credentials response", err)
	}
	var payload struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return AWSCredentials{}, exitcode.New(exitcode.Auth, "decode AWS container credentials response", err)
	}
	if strings.TrimSpace(payload.AccessKeyID) == "" || strings.TrimSpace(payload.SecretAccessKey) == "" {
		return AWSCredentials{}, exitcode.New(exitcode.Auth, "AWS container credentials response missing AccessKeyId or SecretAccessKey", nil)
	}
	return AWSCredentials{
		AccessKeyID:     strings.TrimSpace(payload.AccessKeyID),
		SecretAccessKey: strings.TrimSpace(payload.SecretAccessKey),
		SessionToken:    strings.TrimSpace(payload.Token),
	}, nil
}

func containerCredentialsURL(lookup func(string) (string, bool)) (string, error) {
	if rel := envVal(lookup, "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); rel != "" {
		if !strings.HasPrefix(rel, "/") {
			rel = "/" + rel
		}
		return validateContainerCredsURL(ecsMetadataEndpointOrigin + rel)
	}
	full := envVal(lookup, "AWS_CONTAINER_CREDENTIALS_FULL_URI")
	return validateContainerCredsURL(full)
}

func validateContainerCredsURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", exitcode.New(exitcode.Auth, "invalid AWS container credentials URI", err)
	}
	switch strings.ToLower(u.Hostname()) {
	case "169.254.170.2", "169.254.170.23", "127.0.0.1", "::1", "localhost":
		return u.String(), nil
	default:
		return "", exitcode.New(
			exitcode.Auth,
			fmt.Sprintf("refusing AWS container credentials URI on disallowed host %q", u.Hostname()),
			nil,
		)
	}
}

func containerAuthorizationHeader(lookup func(string) (string, bool)) (string, error) {
	if tokenFile := envVal(lookup, "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", exitcode.New(exitcode.Auth, "read AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", err)
		}
		return strings.TrimSpace(string(data)), nil
	}
	return envVal(lookup, "AWS_CONTAINER_AUTHORIZATION_TOKEN"), nil
}

func envVal(lookup func(string) (string, bool), key string) string {
	v, ok := lookup(key)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func loadAWSINIProfile(path, profile string, isConfigFile bool) (AWSCredentials, bool, bool) {
	f, err := os.Open(path)
	if err != nil {
		return AWSCredentials{}, false, false
	}
	defer func() { _ = f.Close() }()

	wantSection := profile
	if isConfigFile && profile != "default" {
		wantSection = "profile " + profile
	}

	var creds AWSCredentials
	inSection := false
	dynamic := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			inSection = sec == wantSection
			continue
		}
		if !inSection {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "aws_access_key_id":
			creds.AccessKeyID = v
		case "aws_secret_access_key":
			creds.SecretAccessKey = v
		case "aws_session_token":
			creds.SessionToken = v
		case "sso_start_url", "sso_session", "role_arn", "web_identity_token_file":
			if v != "" {
				dynamic = true
			}
		}
	}
	if creds.AccessKeyID != "" && creds.SecretAccessKey != "" {
		return creds, true, false
	}
	return AWSCredentials{}, false, dynamic
}

// GenerateElastiCacheIAMToken constructs a SigV4 presigned authentication token for
// AWS ElastiCache IAM auth without a scheme prefix.
func GenerateElastiCacheIAMToken(cacheName, awsUser, region string, creds AWSCredentials, now time.Time) (string, error) {
	return GenerateIAMToken(creds, region, awsElastiCacheService, cacheName, awsUser, now)
}

// GenerateIAMToken constructs a SigV4 presigned authentication token for AWS ElastiCache
// or MemoryDB IAM auth without a scheme prefix.
func GenerateIAMToken(creds AWSCredentials, region, service, cacheName, userName string, now time.Time) (string, error) {
	cacheName = strings.TrimSpace(cacheName)
	userName = strings.TrimSpace(userName)
	region = strings.TrimSpace(region)
	service = strings.ToLower(strings.TrimSpace(service))
	if service == "" {
		service = awsElastiCacheService
	}

	if cacheName == "" {
		return "", exitcode.New(exitcode.BadRequest, "AWS IAM auth requires cache name", nil)
	}
	if userName == "" {
		return "", exitcode.New(exitcode.BadRequest, "AWS IAM auth requires user name", nil)
	}
	if region == "" {
		return "", exitcode.New(exitcode.BadRequest, "AWS IAM auth requires AWS region", nil)
	}
	if strings.TrimSpace(creds.AccessKeyID) == "" || strings.TrimSpace(creds.SecretAccessKey) == "" {
		return "", exitcode.New(exitcode.Auth, "AWS IAM auth requires non-empty access key and secret key", nil)
	}

	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	dateStamp := utc.Format("20060102")
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)

	params := [][2]string{
		{"Action", "connect"},
		{"User", userName},
		{"X-Amz-Algorithm", awsSigV4Algorithm},
		{"X-Amz-Credential", creds.AccessKeyID + "/" + credentialScope},
		{"X-Amz-Date", amzDate},
		{"X-Amz-Expires", awsIAMExpirySec},
		{"X-Amz-SignedHeaders", "host"},
	}
	if creds.SessionToken != "" {
		params = append(params, [2]string{"X-Amz-Security-Token", creds.SessionToken})
	}
	slices.SortFunc(params, func(a, b [2]string) int {
		return cmp.Compare(a[0], b[0])
	})

	canonicalQuery := buildCanonicalQuery(params)
	hostHeader := strings.ToLower(strings.TrimSpace(cacheName))
	canonicalHeaders := "host:" + hostHeader + "\n"
	canonicalRequest := strings.Join([]string{
		"GET",
		"/",
		canonicalQuery,
		canonicalHeaders,
		"host",
		emptyPayloadSHA256,
	}, "\n")

	reqHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		awsSigV4Algorithm,
		amzDate,
		credentialScope,
		hex.EncodeToString(reqHash[:]),
	}, "\n")

	signingKey := deriveSigningKey(creds.SecretAccessKey, dateStamp, region, service)
	sig := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	return fmt.Sprintf("%s/?%s&X-Amz-Signature=%s", cacheName, canonicalQuery, sig), nil
}

func buildCanonicalQuery(params [][2]string) string {
	parts := make([]string, len(params))
	for i, p := range params {
		parts[i] = awsPercentEncode(p[0]) + "=" + awsPercentEncode(p[1])
	}
	return strings.Join(parts, "&")
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsPercentEncode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}
