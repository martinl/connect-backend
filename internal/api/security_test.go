package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHubOAuthPKCEFlow(t *testing.T) {
	env := setupTestEnv(t)
	env.srv.cfg.GitHubClientID = "gh-client-1"
	env.srv.cfg.GitHubClientSecret = "gh-secret-1"
	env.srv.cfg.APIEndpoint = "https://api.example.com"
	env.srv.cfg.FrontendURL = "https://connect.example.com"

	var capturedVerifier string
	env.srv.oauthClient = &http.Client{
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/login/oauth/access_token":
				b, _ := io.ReadAll(r.Body)
				vals, _ := url.ParseQuery(string(b))
				capturedVerifier = vals.Get("code_verifier")
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"gho_test_token"}`)),
				}, nil
			case "/user":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"id":4242,"login":"alice","email":"alice@example.com"}`)),
				}, nil
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
		}),
	}

	// Open-redirect attempts on return_to must be rejected.
	for _, badReturn := range []string{"//evil.com", "https://evil.com/x", `/\evil.com`} {
		rec := env.do(http.MethodGet, "/v2/auth/h/login?return_to="+url.QueryEscape(badReturn), "", "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for return_to=%q, got %d", badReturn, rec.Code)
		}
	}

	// Valid login start sets oauth_tx cookie and redirects to GitHub with PKCE S256.
	loginRec := env.do(http.MethodGet, "/v2/auth/h/login?return_to="+url.QueryEscape("/jwt"), "", "")
	if loginRec.Code != http.StatusFound {
		t.Fatalf("GET /v2/auth/h/login = %d, want 302 (%s)", loginRec.Code, loginRec.Body.String())
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	state := q.Get("state")
	challenge := q.Get("code_challenge")
	if state == "" || challenge == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE/state params in redirect: %s", loc.String())
	}
	var txCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == oauthTxCookieName {
			txCookie = c
		}
	}
	if txCookie == nil || !txCookie.HttpOnly || !txCookie.Secure {
		t.Fatalf("expected HttpOnly+Secure oauth_tx cookie, got %+v", txCookie)
	}

	// Missing cookie or mismatched state must fail.
	noCookie := env.do(http.MethodGet, "/v2/auth/h/redirect?code=abc&state="+url.QueryEscape(state), "", "")
	if noCookie.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without oauth_tx cookie, got %d", noCookie.Code)
	}
	badStateReq := httptest.NewRequest(http.MethodGet, "/v2/auth/h/redirect?code=abc&state=wrong-state", nil)
	badStateReq.AddCookie(txCookie)
	badStateRec := httptest.NewRecorder()
	env.router.ServeHTTP(badStateRec, badStateReq)
	if badStateRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on state mismatch, got %d", badStateRec.Code)
	}

	// Valid callback exchanges code + verifier, sets HttpOnly session cookie, redirects to FRONTEND_URL/jwt.
	cbReq := httptest.NewRequest(http.MethodGet, "/v2/auth/h/redirect?code=gh_code_1&state="+url.QueryEscape(state), nil)
	cbReq.AddCookie(txCookie)
	cbRec := httptest.NewRecorder()
	env.router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("GET /v2/auth/h/redirect = %d, want 302 (%s)", cbRec.Code, cbRec.Body.String())
	}
	if gotLoc := cbRec.Header().Get("Location"); gotLoc != "https://connect.example.com/jwt" {
		t.Fatalf("unexpected redirect location: %q", gotLoc)
	}
	sum := sha256.Sum256([]byte(capturedVerifier))
	if wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:]); wantChallenge != challenge {
		t.Fatalf("PKCE verifier mismatch: sha256(%q)=%q, want %q", capturedVerifier, wantChallenge, challenge)
	}

	var sessionCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == env.srv.cfg.CookieName && c.Value != "" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || !sessionCookie.Secure {
		t.Fatalf("expected HttpOnly+Secure session cookie, got %+v", sessionCookie)
	}

	// Session cookie authenticates /v1/me.
	meReq := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	meReq.AddCookie(sessionCookie)
	meRec := httptest.NewRecorder()
	env.router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), `"alice"`) {
		t.Fatalf("GET /v1/me with session cookie = %d body=%s", meRec.Code, meRec.Body.String())
	}
}

func TestDownloadDerivedBootlog(t *testing.T) {
	env := setupTestEnv(t)
	key, err := storage.BootlogDerivedDownloadKey(env.dongle, "00000069--0b1011f343.unlog")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.objects.Put(t.Context(), key, bytes.NewReader([]byte("boot line 1\n")), 12, "text/plain; charset=utf-8"); err != nil {
		t.Fatal(err)
	}

	ok := env.do(http.MethodGet, "/connectdata/bootlog/"+env.dongle+"/derived/00000069--0b1011f343.unlog", env.ownerToken, "")
	if ok.Code != http.StatusOK || ok.Body.String() != "boot line 1\n" {
		t.Fatalf("GET derived bootlog = %d body=%q", ok.Code, ok.Body.String())
	}
	if ct := ok.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("expected text/plain Content-Type, got %q", ct)
	}

	// Non-.unlog or traversal paths must be rejected with 400.
	bad := env.do(http.MethodGet, "/connectdata/bootlog/"+env.dongle+"/derived/00000069--0b1011f343.zst", env.ownerToken, "")
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-.unlog derived bootlog, got %d", bad.Code)
	}
}

func TestGitHubMobileOAuthFlow(t *testing.T) {
	env := setupTestEnv(t)
	env.srv.cfg.GitHubClientID = "gh-client-1"
	env.srv.cfg.GitHubClientSecret = "gh-secret-1"
	env.srv.cfg.APIEndpoint = "https://api.example.com"
	env.srv.cfg.FrontendURL = "https://connect.example.com"
	env.srv.cfg.MobileOAuthRedirectURI = "connect://auth"

	env.srv.oauthClient = &http.Client{
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/login/oauth/access_token":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"gho_mobile_tok"}`)),
				}, nil
			case "/user":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"id":5150,"login":"bob","email":"bob@example.com"}`)),
				}, nil
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
		}),
	}

	appVerifier := "app-pkce-verifier-0123456789abcdef0123456789abcdef"
	appSum := sha256.Sum256([]byte(appVerifier))
	appChallenge := base64.RawURLEncoding.EncodeToString(appSum[:])

	// Non-allowlisted custom scheme and missing PKCE challenge must be rejected.
	if bad := env.do(http.MethodGet, "/v2/auth/h/login?return_to="+url.QueryEscape("evil://auth"), "", ""); bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-allowlisted scheme, got %d", bad.Code)
	}
	if noPKCE := env.do(http.MethodGet, "/v2/auth/h/login?return_to="+url.QueryEscape("connect://auth"), "", ""); noPKCE.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when mobile login omits code_challenge, got %d", noPKCE.Code)
	}

	// Allowlisted mobile return_to + S256 code_challenge starts OAuth flow.
	loginPath := "/v2/auth/h/login?return_to=" + url.QueryEscape("connect://auth") +
		"&code_challenge=" + url.QueryEscape(appChallenge) + "&code_challenge_method=S256"
	loginRec := env.do(http.MethodGet, loginPath, "", "")
	if loginRec.Code != http.StatusFound {
		t.Fatalf("GET %s = %d, want 302 (%s)", loginPath, loginRec.Code, loginRec.Body.String())
	}
	ghLoc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := ghLoc.Query().Get("state")
	var txCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == oauthTxCookieName {
			txCookie = c
		}
	}

	// Callback redirects to connect://auth?code=<one_time_code> without setting a session cookie.
	cbReq := httptest.NewRequest(http.MethodGet, "/v2/auth/h/redirect?code=gh_mobile_code&state="+url.QueryEscape(state), nil)
	cbReq.AddCookie(txCookie)
	cbRec := httptest.NewRecorder()
	env.router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("GET /v2/auth/h/redirect mobile = %d, want 302 (%s)", cbRec.Code, cbRec.Body.String())
	}
	mobLoc, err := url.Parse(cbRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if mobLoc.Scheme != "connect" || mobLoc.Host != "auth" {
		t.Fatalf("unexpected mobile redirect: %s", mobLoc.String())
	}
	oneTimeCode := mobLoc.Query().Get("code")
	if oneTimeCode == "" {
		t.Fatalf("expected one-time code in mobile redirect: %s", mobLoc.String())
	}
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == env.srv.cfg.CookieName && c.Value != "" {
			t.Fatalf("mobile redirect should not set session cookie")
		}
	}

	// Wrong code_verifier consumes the code and fails with 401.
	badVerifier := env.do(http.MethodPost, "/v2/auth/mobile/exchange", "", `{"code":"`+oneTimeCode+`","code_verifier":"wrong-pkce-verifier-0123456789abcdef0123456789abcdef"}`)
	if badVerifier.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong code_verifier, got %d (%s)", badVerifier.Code, badVerifier.Body.String())
	}

	// Fresh callback for valid exchange.
	loginRec2 := env.do(http.MethodGet, loginPath, "", "")
	ghLoc2, _ := url.Parse(loginRec2.Header().Get("Location"))
	var txCookie2 *http.Cookie
	for _, c := range loginRec2.Result().Cookies() {
		if c.Name == oauthTxCookieName {
			txCookie2 = c
		}
	}
	cbReq2 := httptest.NewRequest(http.MethodGet, "/v2/auth/h/redirect?code=gh_mobile_code_2&state="+url.QueryEscape(ghLoc2.Query().Get("state")), nil)
	cbReq2.AddCookie(txCookie2)
	cbRec2 := httptest.NewRecorder()
	env.router.ServeHTTP(cbRec2, cbReq2)
	mobLoc2, _ := url.Parse(cbRec2.Header().Get("Location"))
	oneTimeCode2 := mobLoc2.Query().Get("code")

	// Exchange one-time code + matching code_verifier for JWT.
	exRec := env.do(http.MethodPost, "/v2/auth/mobile/exchange", "", `{"code":"`+oneTimeCode2+`","code_verifier":"`+appVerifier+`"}`)
	if exRec.Code != http.StatusOK {
		t.Fatalf("POST /v2/auth/mobile/exchange = %d, want 200 (%s)", exRec.Code, exRec.Body.String())
	}
	var exBody struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(exRec.Body.Bytes(), &exBody); err != nil || exBody.AccessToken == "" {
		t.Fatalf("invalid exchange response: %s", exRec.Body.String())
	}

	// Replaying the same code must fail with 401.
	replay := env.do(http.MethodPost, "/v2/auth/mobile/exchange", "", `{"code":"`+oneTimeCode2+`","code_verifier":"`+appVerifier+`"}`)
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on code replay, got %d", replay.Code)
	}

	// Exchanged JWT authenticates /v1/me.
	me := env.do(http.MethodGet, "/v1/me", exBody.AccessToken, "")
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), `"bob"`) {
		t.Fatalf("GET /v1/me with mobile token = %d body=%s", me.Code, me.Body.String())
	}
}
