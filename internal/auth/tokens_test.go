package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestRegisterAndPairTokenVerification(t *testing.T) {
	ts := NewTokenService("super-secret-key-with-at-least-32-bytes!!")

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	regTok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, RegisterClaims{
		Register: true,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}).SignedString(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.VerifyRegisterToken(regTok, pubPEM); err != nil {
		t.Fatalf("expected valid register_token, got %v", err)
	}

	// Forged key must be rejected.
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	forgedTok, _ := jwt.NewWithClaims(jwt.SigningMethodRS256, RegisterClaims{
		Register: true,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}).SignedString(otherKey)
	if err := ts.VerifyRegisterToken(forgedTok, pubPEM); err == nil {
		t.Fatal("expected forged register_token to fail")
	}

	// ECDSA pair_token must verify and fail if dongle lookup fails.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}))
	dongle := GenerateDongleID("imei", "imei2", "serial", ecPEM)

	pairTok, _ := jwt.NewWithClaims(jwt.SigningMethodES256, PairClaims{
		Identity: dongle,
		Pair:     true,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}).SignedString(ecKey)

	claims, err := ts.VerifyPairToken(pairTok, func(id string) (string, error) {
		if id != dongle {
			t.Fatalf("unexpected dongle lookup: %s", id)
		}
		return ecPEM, nil
	})
	if err != nil || claims.Identity != dongle {
		t.Fatalf("expected valid pair_token, got claims=%v err=%v", claims, err)
	}
}

func TestScopeAllowsPath(t *testing.T) {
	if !ScopeAllowsPath("", "/v1/me") {
		t.Fatal("unscoped token should pass path check")
	}
	const scope = "media:1d3dc3e03047b0c7|2024-02-05--16-22-28"
	if !ScopeAllowsPath(scope, "/connectdata/1d3dc3e03047b0c7/2024-02-05--16-22-28/0/qcamera.ts") {
		t.Fatal("media token should allow matching connectdata route path")
	}
	if !ScopeAllowsPath(scope, "/connectdata/download/1d3dc3e03047b0c7/2024-02-05--16-22-28/fcamera") {
		t.Fatal("media token should allow matching stitched download route path")
	}
	if !ScopeAllowsPath(scope, "/v1/route/1d3dc3e03047b0c7|2024-02-05--16-22-28/qcamera.m3u8") {
		t.Fatal("media token should allow matching playlist path")
	}
	if !ScopeAllowsPath(scope, "/v1/route/1d3dc3e03047b0c7%7C2024-02-05--16-22-28/qcamera.m3u8") {
		t.Fatal("media token should allow encoded pipe playlist path")
	}
	for _, denied := range []string{
		"/v1/me",
		"/v1/route/1d3dc3e03047b0c7|2024-02-05--16-22-28",
		"/connectdata/delete/1d3dc3e03047b0c7/2024-02-05--16-22-28",
		"/connectdata/1d3dc3e03047b0c7/2024-02-05--17-00-00/0/qcamera.ts",
		"/connectdata/download/1d3dc3e03047b0c7/2024-02-05--17-00-00/fcamera",
		"/v1/route/1d3dc3e03047b0c7|2024-02-05--17-00-00/qcamera.m3u8",
		"/connectdata/aaaaaaaaaaaaaaaa/2024-02-05--16-22-28/0/qcamera.ts",
	} {
		if ScopeAllowsPath(scope, denied) {
			t.Fatalf("media token must NOT allow %s", denied)
		}
	}
	// Dongle-only media scope must fail closed.
	if ScopeAllowsPath("media:1d3dc3e03047b0c7", "/connectdata/1d3dc3e03047b0c7/2024-02-05--16-22-28/0/qcamera.ts") {
		t.Fatal("dongle-only media scope must be rejected")
	}
	if !ScopeAllowsPath("upload:1d3dc3e03047b0c7", "/connectincoming/1d3dc3e03047b0c7/boot/a.bz2") {
		t.Fatal("upload token should allow matching connectincoming path")
	}
	if ScopeAllowsPath("upload:1d3dc3e03047b0c7", "/connectincoming/aaaaaaaaaaaaaaaa/boot/a.bz2") {
		t.Fatal("upload token must NOT allow other dongle")
	}
}

func TestGenerateTURNCredentials(t *testing.T) {
	u, c := GenerateTURNCredentials("secret", "user-1", time.Hour)
	if u == "" || c == "" {
		t.Fatal("expected non-empty TURN username and credential")
	}
}

func TestExtractTokenPrecedence(t *testing.T) {
	p := NewPolicy(nil, nil, "jwt")

	// Explicit Authorization header overrides stale cookie.
	req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	req.AddCookie(&http.Cookie{Name: "jwt", Value: "stale-cookie"})
	req.Header.Set("Authorization", "Bearer header-tok")
	if got := p.extractToken(req); got != "header-tok" {
		t.Fatalf("got %q, want header-tok", got)
	}

	// "JWT null" falls back to cookie cleanly.
	reqNull := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	reqNull.AddCookie(&http.Cookie{Name: "jwt", Value: "cookie-tok"})
	reqNull.Header.Set("Authorization", "JWT null")
	if got := p.extractToken(reqNull); got != "cookie-tok" {
		t.Fatalf("got %q, want cookie-tok", got)
	}

	// Pasting "JWT <tok>" into a Bearer field still extracts <tok>.
	reqDouble := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	reqDouble.Header.Set("Authorization", "Bearer JWT pasted-tok")
	if got := p.extractToken(reqDouble); got != "pasted-tok" {
		t.Fatalf("got %q, want pasted-tok", got)
	}
}
