package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/config"
	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/storage"
)

func TestLogoutRevokesUserJWT(t *testing.T) {
	env := setupTestEnv(t)

	if rec := env.do(http.MethodGet, "/v1/me", env.ownerToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 before logout, got %d", rec.Code)
	} else if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /v1/me, got %q", got)
	}

	if rec := env.do(http.MethodPost, "/auth/logout", env.ownerToken, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on logout, got %d", rec.Code)
	}

	if rec := env.do(http.MethodGet, "/v1/me", env.ownerToken, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout revocation, got %d (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestMapsProxyHardening(t *testing.T) {
	store := db.NewMemoryStore()
	objects := storage.NewMemoryStore()
	tokens := auth.NewTokenService(testSecret)
	cfg := &config.Config{
		AppEnv:      "test",
		APIEndpoint: "https://api.example.com",
		FrontendURL: "https://connect.example.com",
		CookieName:  "jwt",
		MapboxToken: "pk.test-token",
	}
	srv := NewServer(cfg, store, objects, tokens, nil, nil)
	router := srv.Router()

	email := "user@example.com"
	u := store.SeedUser(db.User{Name: "u", Email: &email})
	tok, _ := tokens.IssueUserSession(u.ID.String(), 3600e9)

	doReq := func(method, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.Header.Set("Authorization", "JWT "+tok)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	if rec := doReq(http.MethodPost, "/maps/styles/v1/commaai/dark"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /maps/*, got %d", rec.Code)
	}
	for _, bad := range []string{
		"/maps/tokens/v2/me",
		"/maps/@evil.example.com/foo",
		"/maps/styles/v1/../../../tokens/v2",
		"/maps/styles/v1/foo%5cbar",
	} {
		if rec := doReq(http.MethodGet, bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (body=%s)", bad, rec.Code, rec.Body.String())
		}
	}

	if _, ok := sanitizeMapboxPath("/maps/styles/v1/commaai/dark/tiles/256/0/0/0"); !ok {
		t.Fatalf("expected valid /styles/ path to be allowed")
	}
	if _, ok := sanitizeMapboxPath("/maps/geocoding/v5/mapbox.places/tallinn.json"); !ok {
		t.Fatalf("expected valid /geocoding/ path to be allowed")
	}
}

func TestIPRateLimiterTrustedProxyHeader(t *testing.T) {
	req1 := httptest.NewRequest(http.MethodPost, "/v2/pilotauth", nil)
	req1.RemoteAddr = "10.0.0.1:12345"
	req1.Header.Set("CF-Connecting-IP", "203.0.113.10")

	// When unset, proxy headers are ignored (prevents spoofing).
	untrusted := newIPRateLimiter(1, 1, "")
	if got := untrusted.clientIP(req1); got != "10.0.0.1" {
		t.Fatalf("expected RemoteAddr host 10.0.0.1 when header unset, got %q", got)
	}

	// When configured, valid IP from header is used; invalid values fall back to RemoteAddr.
	trusted := newIPRateLimiter(1, 1, "CF-Connecting-IP")
	if got := trusted.clientIP(req1); got != "203.0.113.10" {
		t.Fatalf("expected 203.0.113.10 from trusted header, got %q", got)
	}

	reqSpoof := httptest.NewRequest(http.MethodPost, "/v2/pilotauth", nil)
	reqSpoof.RemoteAddr = "10.0.0.1:12345"
	reqSpoof.Header.Set("CF-Connecting-IP", "not-an-ip")
	if got := trusted.clientIP(reqSpoof); got != "10.0.0.1" {
		t.Fatalf("expected fallback 10.0.0.1 for invalid IP header, got %q", got)
	}
}

func TestPublicRouteMediaTokenCannotAccessPrivateRoute(t *testing.T) {
	env := setupTestEnv(t)
	pubFull := env.dongle + "|" + env.pubRouteID
	privFull := env.dongle + "|" + env.privRouteID

	// Anonymous caller fetches share_signature for a public route.
	rec := env.do(http.MethodGet, "/v1/route/"+pubFull+"/share_signature", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("public share_signature status = %d, want 200", rec.Code)
	}
	var sigResp struct {
		Sig string `json:"sig"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sigResp); err != nil || sigResp.Sig == "" {
		t.Fatalf("invalid share_signature response: %s", rec.Body.String())
	}

	// Token must work on the public route itself.
	if r := env.do(http.MethodGet, "/v1/route/"+pubFull+"/qcamera.m3u8?sig="+sigResp.Sig, "", ""); r.Code != http.StatusOK {
		t.Fatalf("public playlist with pub sig = %d, want 200", r.Code)
	}

	// Same token must NOT grant access to any private route on the same dongle.
	for _, target := range []string{
		"/connectdata/" + env.dongle + "/" + env.privRouteID + "/0/coords.json?sig=" + sigResp.Sig,
		"/connectdata/" + env.dongle + "/" + env.privRouteID + "/0/qcamera.ts?sig=" + sigResp.Sig,
		"/v1/route/" + privFull + "/qcamera.m3u8?sig=" + sigResp.Sig,
	} {
		if r := env.do(http.MethodGet, target, "", ""); r.Code != http.StatusUnauthorized {
			t.Fatalf("public route sig on private target %s: got %d, want 401 (body=%s)", target, r.Code, r.Body.String())
		}
	}
}
