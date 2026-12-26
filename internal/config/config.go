package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

var knownWeakSecrets = map[string]struct{}{
	"4MqUawV3XQUNLNa575gC": {},
	"changeme":             {},
	"secret":               {},
	"dev-secret":           {},
}

// Config holds runtime configuration loaded from environment variables.
type Config struct {
	AppEnv string
	Port   int
	// MetricsPort serves internal health/prometheus endpoints off the public ingress.
	MetricsPort int

	DatabaseURL  string
	ServerSecret string

	APIEndpoint string
	WSEndpoint  string
	FrontendURL string

	S3Endpoint        string
	S3Region          string
	S3Bucket          string
	S3AccessKeyID     string
	S3SecretAccessKey string
	S3PathStyle       bool

	GitHubClientID     string
	GitHubClientSecret string

	CookieName             string
	CookieDomain           string
	MobileOAuthRedirectURI string
	RegistrationEnabled    bool
	OAuthAllowLocalhost    bool
	TrustedProxyHeader     string

	MapboxToken string
	StunURL     string
	TurnURL     string
	TurnSecret  string

	MaxUploadBytes int64
}

// Load reads Config from environment variables and validates security invariants.
func Load() (*Config, error) {
	cfg := &Config{
		AppEnv:                 getEnv("APP_ENV", "development"),
		Port:                   getEnvInt("PORT", 3112),
		MetricsPort:            getEnvInt("METRICS_PORT", 9090),
		DatabaseURL:            getEnv("DATABASE_URL", "postgres://connect:connect@localhost:5432/connect?sslmode=disable"),
		ServerSecret:           os.Getenv("SERVER_SECRET"),
		APIEndpoint:            strings.TrimRight(getEnv("API_ENDPOINT", "http://localhost:3112"), "/"),
		WSEndpoint:             strings.TrimRight(getEnv("WS_ENDPOINT", "ws://localhost:3112"), "/"),
		FrontendURL:            strings.TrimRight(getEnv("FRONTEND_URL", "http://localhost:5173"), "/"),
		S3Endpoint:             strings.TrimRight(os.Getenv("S3_ENDPOINT"), "/"),
		S3Region:               getEnv("S3_REGION", "us-east-1"),
		S3Bucket:               getEnv("S3_BUCKET", "openpilot"),
		S3AccessKeyID:          os.Getenv("S3_ACCESS_KEY_ID"),
		S3SecretAccessKey:      os.Getenv("S3_SECRET_ACCESS_KEY"),
		S3PathStyle:            getEnvBool("S3_PATH_STYLE", true),
		GitHubClientID:         os.Getenv("GITHUB_CLIENT_ID"),
		GitHubClientSecret:     os.Getenv("GITHUB_CLIENT_SECRET"),
		CookieName:             getEnv("COOKIE_NAME", "jwt"),
		CookieDomain:           strings.TrimSpace(os.Getenv("COOKIE_DOMAIN")),
		MobileOAuthRedirectURI: strings.TrimSpace(getEnv("MOBILE_OAUTH_REDIRECT_URI", "connect://auth")),
		RegistrationEnabled:    getEnvBool("REGISTRATION_ENABLED", true),
		OAuthAllowLocalhost:    getEnvBool("OAUTH_ALLOW_LOCALHOST", false),
		TrustedProxyHeader:     strings.TrimSpace(os.Getenv("TRUSTED_PROXY_HEADER")),
		MapboxToken:            strings.TrimSpace(os.Getenv("MAPBOX_TOKEN")),
		StunURL:                getEnv("STUN_URL", "stun:stun.l.google.com:19302"),
		TurnURL:                strings.TrimSpace(os.Getenv("TURN_URL")),
		TurnSecret:             strings.TrimSpace(os.Getenv("TURN_SECRET")),
		MaxUploadBytes:         getEnvInt64("MAX_UPLOAD_BYTES", 500*1024*1024),
	}

	if cfg.AppEnv != "test" {
		if err := ValidateServerSecret(cfg.ServerSecret); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// ValidateServerSecret enforces non-default secrets with at least 32 bytes of entropy.
func ValidateServerSecret(secret string) error {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return errors.New("SERVER_SECRET must be set")
	}
	if _, weak := knownWeakSecrets[trimmed]; weak {
		return errors.New("SERVER_SECRET must not use a known default or weak value")
	}
	entropyLen := len(trimmed)
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) > 0 {
		entropyLen = len(decoded)
	}
	if entropyLen < 32 {
		return fmt.Errorf("SERVER_SECRET must provide at least 32 bytes of entropy (got %d)", entropyLen)
	}
	return nil
}

// AllowedOrigins returns explicit CORS origins derived from configured endpoints.
func (c *Config) AllowedOrigins() []string {
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range []string{c.FrontendURL, c.APIEndpoint} {
		norm := strings.TrimRight(strings.TrimSpace(raw), "/")
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

// IsAllowedOAuthRedirect validates that an OAuth redirect authority matches FRONTEND_URL
// (or localhost/127.0.0.1 only when OAuthAllowLocalhost is enabled).
func (c *Config) IsAllowedOAuthRedirect(rawHost string) bool {
	authority, ok := extractAuthority(rawHost)
	if !ok {
		return false
	}
	hostOnly := authority
	if h, _, found := strings.Cut(authority, ":"); found {
		hostOnly = h
	}
	if c.OAuthAllowLocalhost && (strings.EqualFold(hostOnly, "localhost") || hostOnly == "127.0.0.1") {
		return true
	}
	if allowed, ok := extractAuthority(c.FrontendURL); ok && strings.EqualFold(allowed, authority) {
		return true
	}
	return false
}

// BuildOAuthRedirectURL parses a "service,<host>" or "service,<host>,<nonce>" state string
// and returns the safe redirect URL.
func (c *Config) BuildOAuthRedirectURL(state, code string) (string, bool) {
	parts := strings.Split(state, ",")
	if (len(parts) != 2 && len(parts) != 3) || parts[0] != "service" {
		return "", false
	}
	authority, ok := extractAuthority(parts[1])
	if !ok || !c.IsAllowedOAuthRedirect(authority) {
		return "", false
	}
	var nonce string
	if len(parts) == 3 {
		nonce = parts[2]
		if !isSafeOAuthNonce(nonce) {
			return "", false
		}
	}
	scheme := "https"
	if strings.HasPrefix(authority, "localhost") || strings.HasPrefix(authority, "127.0.0.1") {
		scheme = "http"
	}
	u := url.URL{
		Scheme: scheme,
		Host:   authority,
		Path:   "/auth/",
	}
	q := u.Query()
	q.Set("provider", "h")
	q.Set("code", code)
	if nonce != "" {
		q.Set("nonce", nonce)
	}
	u.RawQuery = q.Encode()
	return u.String(), true
}

func isSafeOAuthNonce(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func extractAuthority(raw string) (string, bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", false
	}
	candidate := trimmed
	if !strings.Contains(trimmed, "://") {
		if strings.ContainsAny(trimmed, "/\\@?# \t\r\n") {
			return "", false
		}
		candidate = "https://" + trimmed
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return "", false
	}
	if parsed.User != nil || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	host := parsed.Hostname()
	if host == "" {
		return "", false
	}
	if port := parsed.Port(); port != "" {
		return host + ":" + port, true
	}
	return host, true
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvInt64(key string, fallback int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return fallback
	}
}
