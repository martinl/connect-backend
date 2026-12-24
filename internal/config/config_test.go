package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestValidateServerSecret(t *testing.T) {
	valid32Raw := "raw-secret-with-32-bytes-length!"
	valid32B64 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	shortB64 := base64.StdEncoding.EncodeToString([]byte("too-short"))

	tests := []struct {
		name    string
		secret  string
		wantErr bool
	}{
		{name: "empty", secret: "", wantErr: true},
		{name: "known legacy default", secret: "4MqUawV3XQUNLNa575gC", wantErr: true},
		{name: "short raw", secret: "short-secret", wantErr: true},
		{name: "short base64", secret: shortB64, wantErr: true},
		{name: "valid 32-byte raw", secret: valid32Raw, wantErr: false},
		{name: "valid 32-byte base64", secret: valid32B64, wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateServerSecret(tc.secret)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateServerSecret(%q) err = %v, wantErr %v", tc.secret, err, tc.wantErr)
			}
		})
	}
}

func TestOAuthRedirectAllowlist(t *testing.T) {
	cfg := &Config{
		FrontendURL:         "https://connect.example.com",
		OAuthAllowLocalhost: false,
	}

	if !cfg.IsAllowedOAuthRedirect("connect.example.com") {
		t.Fatal("expected configured frontend host to be allowed")
	}
	if cfg.IsAllowedOAuthRedirect("evil.example.com") {
		t.Fatal("expected unknown host to be rejected")
	}
	if cfg.IsAllowedOAuthRedirect("connect.example.com@evil.com") {
		t.Fatal("expected userinfo confusion host to be rejected")
	}
	if cfg.IsAllowedOAuthRedirect("connect.example.com/evil") {
		t.Fatal("expected path-injected host to be rejected")
	}
	if cfg.IsAllowedOAuthRedirect("localhost:5173") {
		t.Fatal("expected localhost to be rejected when disabled")
	}

	url, ok := cfg.BuildOAuthRedirectURL("service,connect.example.com", "abc123")
	if !ok || url != "https://connect.example.com/auth/?code=abc123&provider=h" {
		t.Fatalf("unexpected redirect URL: ok=%v url=%q", ok, url)
	}
	nonceURL, ok := cfg.BuildOAuthRedirectURL("service,connect.example.com,nonce_123-abc.def", "abc123")
	if !ok || nonceURL != "https://connect.example.com/auth/?code=abc123&nonce=nonce_123-abc.def&provider=h" {
		t.Fatalf("unexpected nonce redirect URL: ok=%v url=%q", ok, nonceURL)
	}
	for _, badState := range []string{
		"service,connect.example.com,",
		"service,connect.example.com,bad/nonce",
		"service,connect.example.com,bad?nonce",
		"service,connect.example.com,a,extra",
	} {
		if _, ok := cfg.BuildOAuthRedirectURL(badState, "abc123"); ok {
			t.Fatalf("expected invalid state %q to be rejected", badState)
		}
	}
	if _, ok := cfg.BuildOAuthRedirectURL("service,evil.com", "abc123"); ok {
		t.Fatal("expected open redirect state to be rejected")
	}

	cfg.OAuthAllowLocalhost = true
	if !cfg.IsAllowedOAuthRedirect("localhost:5173") {
		t.Fatal("expected localhost to be allowed when enabled")
	}
	localURL, ok := cfg.BuildOAuthRedirectURL("service,localhost:5173", "xyz")
	if !ok || localURL != "http://localhost:5173/auth/?code=xyz&provider=h" {
		t.Fatalf("unexpected localhost redirect URL: ok=%v url=%q", ok, localURL)
	}
}
