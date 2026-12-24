package api

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/config"
	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/storage"
)

const testSecret = "0123456789abcdef0123456789abcdef"

type testEnv struct {
	srv          *Server
	router       http.Handler
	store        *db.MemoryStore
	objects      *storage.MemoryStore
	tokens       *auth.TokenService
	dongle       string
	otherDongle  string
	pubRouteID   string
	privRouteID  string
	ownerToken   string
	guestToken   string
	adminToken   string
	deviceToken  string
	otherDevTok  string
	mediaToken   string
	uploadToken  string
	deviceKey    *rsa.PrivateKey
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	store := db.NewMemoryStore()
	objects := storage.NewMemoryStore()
	tokens := auth.NewTokenService(testSecret)
	cfg := &config.Config{
		AppEnv:              "test",
		APIEndpoint:         "https://api.example.com",
		WSEndpoint:          "wss://athena.example.com",
		FrontendURL:         "https://connect.example.com",
		CookieName:          "jwt",
		RegistrationEnabled: true,
		StunURL:             "stun:stun.l.google.com:19302",
		MaxUploadBytes:      1024, // small cap to test 413 cleanly
	}
	srv := NewServer(cfg, store, objects, tokens, NewAthenaHub(store, slog.New(slog.NewTextHandler(io.Discard, nil))), slog.New(slog.NewTextHandler(io.Discard, nil)))

	ownerEmail := "owner@example.com"
	guestEmail := "guest@example.com"
	adminEmail := "admin@example.com"
	owner := store.SeedUser(db.User{Name: "owner", Email: &ownerEmail})
	guest := store.SeedUser(db.User{Name: "guest", Email: &guestEmail})
	admin := store.SeedUser(db.User{Name: "admin", Email: &adminEmail, IsSuperuser: true})

	devKey, pubPEM, otherKey, otherPubPEM := cachedTestKeys(t)
	dongle := "1111111111111111"
	otherDongle := "2222222222222222"

	if _, err := store.RegisterDevice(ctx, dongle, "i1", "s1", pubPEM); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PairDevice(ctx, dongle, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterDevice(ctx, otherDongle, "i2", "s2", otherPubPEM); err != nil {
		t.Fatal(err)
	}

	pubRouteID := "2024-02-05--16-00-00"
	privRouteID := "2024-02-05--17-00-00"
	pubRT, _ := store.EnsureRoute(ctx, dongle, pubRouteID)
	isPub := true
	_, _ = store.PatchRoute(ctx, pubRT.Fullname, db.RoutePatch{IsPublic: &isPub})
	_, _ = store.EnsureRoute(ctx, dongle, privRouteID)

	for _, rt := range []string{pubRouteID, privRouteID} {
		for _, f := range []string{"coords.json", "events.json", "sprite.jpg"} {
			k, _ := storage.DerivedSegmentKey(dongle, rt, "0", f)
			_ = objects.Put(ctx, k, bytes.NewReader([]byte("{}")), 2, storage.ContentTypeForFile(f))
		}
		rk, _, _ := storage.RawSegmentKey(dongle, rt, "0", "qcamera.ts")
		_ = objects.Put(ctx, rk, bytes.NewReader([]byte("0123456789")), 10, "video/mp2t")
		_, _ = store.UpsertSegmentFile(ctx, dongle+"|"+rt, 0, "qcam_key", rk)
	}

	signDev := func(key *rsa.PrivateKey, id string) string {
		tok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, auth.DeviceClaims{
			Identity: id,
			RegisteredClaims: jwt.RegisteredClaims{
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
		}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	ownerTok, _ := tokens.IssueUserSession(owner.ID.String(), time.Hour)
	guestTok, _ := tokens.IssueUserSession(guest.ID.String(), time.Hour)
	adminTok, _ := tokens.IssueUserSession(admin.ID.String(), time.Hour)
	mediaTok, _ := tokens.IssueScopedToken(owner.ID.String(), "media:"+dongle, time.Hour)
	uploadTok, _ := tokens.IssueScopedToken(dongle, "upload:"+dongle, time.Hour)

	return &testEnv{
		srv:         srv,
		router:      srv.Router(),
		store:       store,
		objects:     objects,
		tokens:      tokens,
		dongle:      dongle,
		otherDongle: otherDongle,
		pubRouteID:  pubRouteID,
		privRouteID: privRouteID,
		ownerToken:  ownerTok,
		guestToken:  guestTok,
		adminToken:  adminTok,
		deviceToken: signDev(devKey, dongle),
		otherDevTok: signDev(otherKey, otherDongle),
		mediaToken:  mediaTok,
		uploadToken: uploadTok,
		deviceKey:   devKey,
	}
}

var (
	testKeyOnce     sync.Once
	cachedDevKey    *rsa.PrivateKey
	cachedDevPEM    string
	cachedOtherKey  *rsa.PrivateKey
	cachedOtherPEM  string
)

func genRSAKeyPEM(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func cachedTestKeys(t *testing.T) (*rsa.PrivateKey, string, *rsa.PrivateKey, string) {
	t.Helper()
	testKeyOnce.Do(func() {
		cachedDevKey, cachedDevPEM = genRSAKeyPEM(t)
		cachedOtherKey, cachedOtherPEM = genRSAKeyPEM(t)
	})
	return cachedDevKey, cachedDevPEM, cachedOtherKey, cachedOtherPEM
}

func (e *testEnv) do(method, target, token, body string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = bytes.NewBufferString(body)
	}
	req := httptest.NewRequest(method, target, r)
	if token != "" {
		req.Header.Set("Authorization", "JWT "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func TestAuthZMatrix(t *testing.T) {
	env := setupTestEnv(t)
	privFull := env.dongle + "|" + env.privRouteID
	pubFull := env.dongle + "|" + env.pubRouteID

	type caseSpec struct {
		name      string
		method    string
		path      string
		body      string
		anon      int
		guest     int
		otherDev  int
		owner     int
		admin     int
		mediaTok  int
	}

	cases := []caseSpec{
		{
			name: "user session /v1/me", method: "GET", path: "/v1/me",
			anon: 401, guest: 200, otherDev: 401, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "admin stats /v1/admin/stats", method: "GET", path: "/v1/admin/stats",
			anon: 401, guest: 403, otherDev: 401, owner: 403, admin: 200, mediaTok: 401,
		},
		{
			name: "admin users /v1/admin/users", method: "GET", path: "/v1/admin/users",
			anon: 401, guest: 403, otherDev: 401, owner: 403, admin: 200, mediaTok: 401,
		},
		{
			name: "device info", method: "GET", path: "/v1/devices/" + env.dongle,
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device nav next", method: "GET", path: "/v1/navigation/" + env.dongle + "/next",
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device preserved routes", method: "GET", path: "/v1/devices/" + env.dongle + "/routes/preserved",
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private route info", method: "GET", path: "/v1/route/" + privFull,
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private route files", method: "GET", path: "/v1/route/" + privFull + "/files",
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private route patch (NEVER guest/otherDev/mediaTok)", method: "PATCH", path: "/v1/route/" + privFull,
			body: `{"is_public":true}`,
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "public route patch (NEVER non-owner)", method: "PATCH", path: "/v1/route/" + pubFull,
			body: `{"is_public":false}`,
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private derived coords.json", method: "GET", path: "/connectdata/" + env.dongle + "/" + env.privRouteID + "/0/coords.json",
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "public derived coords.json", method: "GET", path: "/connectdata/" + env.dongle + "/" + env.pubRouteID + "/0/coords.json",
			anon: 200, guest: 200, otherDev: 200, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "private qcamera.ts", method: "GET", path: "/connectdata/" + env.dongle + "/" + env.privRouteID + "/0/qcamera.ts",
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "private qcamera.m3u8", method: "GET", path: "/v1/route/" + privFull + "/qcamera.m3u8",
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "delete route (non-owner rejected)", method: "DELETE", path: "/connectdata/delete/" + env.dongle + "/" + env.pubRouteID,
			anon: 401, guest: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			principals := []struct {
				label string
				tok   func(e *testEnv) string
				want  int
			}{
				{"anon", func(*testEnv) string { return "" }, tc.anon},
				{"guest", func(e *testEnv) string { return e.guestToken }, tc.guest},
				{"other_device", func(e *testEnv) string { return e.otherDevTok }, tc.otherDev},
				{"media_token", func(e *testEnv) string { return e.mediaToken }, tc.mediaTok},
				{"admin", func(e *testEnv) string { return e.adminToken }, tc.admin},
				{"owner", func(e *testEnv) string { return e.ownerToken }, tc.owner},
			}
			for _, pr := range principals {
				// Fresh environment per principal so mutating endpoints (PATCH/DELETE)
				// never pollute subsequent assertions.
				subEnv := setupTestEnv(t)
				rec := subEnv.do(tc.method, tc.path, pr.tok(subEnv), tc.body)
				if rec.Code != pr.want {
					t.Fatalf("[%s] %s %s: got %d, want %d (body=%s)", pr.label, tc.method, tc.path, rec.Code, pr.want, rec.Body.String())
				}
				// Verify baseline security headers on every response.
				if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
					t.Fatalf("missing nosniff header on %s", tc.path)
				}
				if rec.Header().Get("X-Frame-Options") != "DENY" {
					t.Fatalf("missing X-Frame-Options DENY header on %s", tc.path)
				}
			}
		})
	}
}

func TestStreamingUploadPolicies(t *testing.T) {
	env := setupTestEnv(t)
	uploadPath := "/connectincoming/" + env.dongle + "/2024-02-05--18-00-00/0/qlog.zst"

	// Valid upload with scoped upload:<dongle> token succeeds.
	rec := env.do("PUT", uploadPath, env.uploadToken, "small-qlog-bytes")
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid upload, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Valid upload with device asymmetric JWT also succeeds.
	rec = env.do("PUT", uploadPath, env.deviceToken, "device-qlog-bytes")
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for device JWT upload, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Non-matching device must be rejected.
	rec = env.do("PUT", uploadPath, env.otherDevTok, "evil")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-device upload, got %d", rec.Code)
	}

	// User session cannot upload as device.
	rec = env.do("PUT", uploadPath, env.ownerToken, "nope")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user upload, got %d", rec.Code)
	}

	// Devices cannot overwrite server-derived assets.
	derivedUpload := "/connectincoming/" + env.dongle + "/2024-02-05--18-00-00/0/coords.json"
	rec = env.do("PUT", derivedUpload, env.uploadToken, "{}")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for derived file upload, got %d", rec.Code)
	}

	// Oversized payload (> MaxUploadBytes=1024 in test config) must return 413.
	big := string(bytes.Repeat([]byte("x"), 2048))
	rec = env.do("PUT", uploadPath, env.uploadToken, big)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized upload, got %d", rec.Code)
	}
}

func TestRangeDownloadOnMedia(t *testing.T) {
	env := setupTestEnv(t)
	req := httptest.NewRequest("GET", "/connectdata/"+env.dongle+"/"+env.pubRouteID+"/0/qcamera.ts", nil)
	req.Header.Set("Range", "bytes=2-5")
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("expected 206, got %d", rec.Code)
	}
	if rec.Body.String() != "2345" || rec.Header().Get("Content-Range") != "bytes 2-5/10" {
		t.Fatalf("unexpected range response: body=%q range=%q", rec.Body.String(), rec.Header().Get("Content-Range"))
	}
	if rec.Header().Get("Cache-Control") != "private, max-age=31536000" {
		t.Fatalf("unexpected cache-control: %q", rec.Header().Get("Cache-Control"))
	}
}
