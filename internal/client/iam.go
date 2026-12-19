package client

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/GBerghoff/keystat/internal/exitcode"
)

const (
	awsElastiCacheService = "elasticache"
	awsSigV4Algorithm     = "AWS4-HMAC-SHA256"
	awsIAMExpirySec       = "900"
	emptyPayloadSHA256    = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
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
		if profile == "" {
			profile = "default"
		}
	}

	credFile := envVal(lookup, "AWS_SHARED_CREDENTIALS_FILE")
	if credFile == "" && homeDir != "" {
		credFile = filepath.Join(homeDir, ".aws", "credentials")
	}
	if credFile != "" {
		if creds, ok := loadAWSINIProfile(credFile, profile, false); ok {
			return creds, nil
		}
	}

	cfgFile := envVal(lookup, "AWS_CONFIG_FILE")
	if cfgFile == "" && homeDir != "" {
		cfgFile = filepath.Join(homeDir, ".aws", "config")
	}
	if cfgFile != "" {
		if creds, ok := loadAWSINIProfile(cfgFile, profile, true); ok {
			return creds, nil
		}
	}

	return AWSCredentials{}, exitcode.New(
		exitcode.Auth,
		fmt.Sprintf("unable to resolve AWS credentials for profile %q (set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or configure ~/.aws/credentials)", profile),
		nil,
	)
}

func envVal(lookup func(string) (string, bool), key string) string {
	v, ok := lookup(key)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func loadAWSINIProfile(path, profile string, isConfigFile bool) (AWSCredentials, bool) {
	f, err := os.Open(path)
	if err != nil {
		return AWSCredentials{}, false
	}
	defer func() { _ = f.Close() }()

	wantSection := profile
	if isConfigFile && profile != "default" {
		wantSection = "profile " + profile
	}

	var creds AWSCredentials
	inSection := false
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
		}
	}
	if creds.AccessKeyID != "" && creds.SecretAccessKey != "" {
		return creds, true
	}
	return AWSCredentials{}, false
}

// GenerateElastiCacheIAMToken constructs a SigV4 presigned authentication token for
// AWS ElastiCache and MemoryDB IAM auth without a scheme prefix.
func GenerateElastiCacheIAMToken(cacheName, awsUser, region string, creds AWSCredentials, now time.Time) (string, error) {
	cacheName = strings.TrimSpace(cacheName)
	awsUser = strings.TrimSpace(awsUser)
	region = strings.TrimSpace(region)

	if cacheName == "" {
		return "", exitcode.New(exitcode.BadRequest, "AWS IAM auth requires cache name", nil)
	}
	if awsUser == "" {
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
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, awsElastiCacheService)

	params := [][2]string{
		{"Action", "connect"},
		{"User", awsUser},
		{"X-Amz-Algorithm", awsSigV4Algorithm},
		{"X-Amz-Credential", creds.AccessKeyID + "/" + credentialScope},
		{"X-Amz-Date", amzDate},
		{"X-Amz-Expires", awsIAMExpirySec},
		{"X-Amz-SignedHeaders", "host"},
	}
	if creds.SessionToken != "" {
		params = append(params, [2]string{"X-Amz-Security-Token", creds.SessionToken})
	}
	sort.Slice(params, func(i, j int) bool {
		return params[i][0] < params[j][0]
	})

	canonicalQuery := buildCanonicalQuery(params)
	canonicalHeaders := "host:" + cacheName + "\n"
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

	signingKey := deriveSigningKey(creds.SecretAccessKey, dateStamp, region)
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

func deriveSigningKey(secretKey, dateStamp, region string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, awsElastiCacheService)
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
