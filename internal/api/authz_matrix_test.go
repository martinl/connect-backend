package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"capnproto.org/go/capnp/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/klauspost/compress/zstd"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/cereal"
	"github.com/martinl/connect-backend/internal/config"
	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/storage"
)

const testSecret = "0123456789abcdef0123456789abcdef"

type testEnv struct {
	srv         *Server
	router      http.Handler
	store       *db.MemoryStore
	objects     *storage.MemoryStore
	tokens      *auth.TokenService
	dongle      string
	otherDongle string
	pubRouteID  string
	privRouteID string
	ownerToken  string
	viewerToken string
	guestToken  string
	adminToken  string
	deviceToken string
	otherDevTok string
	mediaToken  string
	uploadToken string
	deviceKey   *rsa.PrivateKey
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
	viewerEmail := "viewer@example.com"
	guestEmail := "guest@example.com"
	adminEmail := "admin@example.com"
	owner := store.SeedUser(db.User{Name: "owner", Email: &ownerEmail})
	viewer := store.SeedUser(db.User{Name: "viewer", Email: &viewerEmail})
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
	if err := store.AddDeviceShare(ctx, dongle, viewer.ID, "viewer"); err != nil {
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

	qlogBytes := buildTestQLogZst(t)
	for _, rt := range []string{pubRouteID, privRouteID} {
		for _, f := range []string{"coords.json", "events.json", "sprite.jpg"} {
			k, _ := storage.DerivedSegmentKey(dongle, rt, "0", f)
			_ = objects.Put(ctx, k, bytes.NewReader([]byte("{}")), 2, storage.ContentTypeForFile(f))
		}
		rk, _, _ := storage.RawSegmentKey(dongle, rt, "0", "qcamera.ts")
		_ = objects.Put(ctx, rk, bytes.NewReader([]byte("0123456789")), 10, "video/mp2t")
		_, _ = store.UpsertSegmentFile(ctx, dongle+"|"+rt, 0, "qcam_key", rk)

		qk, _, _ := storage.RawSegmentKey(dongle, rt, "0", "qlog.zst")
		_ = objects.Put(ctx, qk, bytes.NewReader(qlogBytes), int64(len(qlogBytes)), "application/octet-stream")
		_, _ = store.UpsertSegmentFile(ctx, dongle+"|"+rt, 0, "qlog_key", qk)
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
	viewerTok, _ := tokens.IssueUserSession(viewer.ID.String(), time.Hour)
	guestTok, _ := tokens.IssueUserSession(guest.ID.String(), time.Hour)
	adminTok, _ := tokens.IssueUserSession(admin.ID.String(), time.Hour)
	mediaTok, _ := tokens.IssueScopedToken(owner.ID.String(), "media:"+dongle+"|"+privRouteID, time.Hour)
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
		viewerToken: viewerTok,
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
	testQLogOnce    sync.Once
	cachedQLogBytes []byte
)

func buildTestQLogZst(t *testing.T) []byte {
	t.Helper()
	testQLogOnce.Do(func() {
		var raw bytes.Buffer
		enc := capnp.NewEncoder(&raw)

		msg1, seg1 := capnp.NewSingleSegmentMessage(nil)
		ev1, err := cereal.NewRootEvent(seg1)
		if err != nil {
			t.Fatal(err)
		}
		ev1.SetLogMonoTime(1000)
		ds, err := ev1.NewDeviceState()
		if err != nil {
			t.Fatal(err)
		}
		ds.SetStarted(true)
		if err := enc.Encode(msg1); err != nil {
			t.Fatal(err)
		}

		msg2, seg2 := capnp.NewSingleSegmentMessage(nil)
		ev2, err := cereal.NewRootEvent(seg2)
		if err != nil {
			t.Fatal(err)
		}
		ev2.SetLogMonoTime(2000)
		cp, err := ev2.NewCarParams()
		if err != nil {
			t.Fatal(err)
		}
		if err := cp.SetCarFingerprint("TOYOTA_COROLLA_TSS2"); err != nil {
			t.Fatal(err)
		}
		if err := enc.Encode(msg2); err != nil {
			t.Fatal(err)
		}

		var compressed bytes.Buffer
		zw, err := zstd.NewWriter(&compressed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(raw.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		cachedQLogBytes = compressed.Bytes()
	})
	return cachedQLogBytes
}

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
		name     string
		method   string
		path     string
		body     string
		anon     int
		guest    int
		viewer   int
		otherDev int
		owner    int
		admin    int
		mediaTok int
	}

	cases := []caseSpec{
		{
			name: "public /openapi.json", method: "GET", path: "/openapi.json",
			anon: 200, guest: 200, viewer: 200, otherDev: 200, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "public /", method: "GET", path: "/",
			anon: 200, guest: 200, viewer: 200, otherDev: 200, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "public /v2/auth/h/login (unconfigured)", method: "GET", path: "/v2/auth/h/login",
			anon: 503, guest: 503, viewer: 503, otherDev: 503, owner: 503, admin: 503, mediaTok: 503,
		},
		{
			name: "public /v2/auth/h/redirect (unconfigured)", method: "GET", path: "/v2/auth/h/redirect",
			anon: 503, guest: 503, viewer: 503, otherDev: 503, owner: 503, admin: 503, mediaTok: 503,
		},
		{
			name: "public /v2/auth/mobile/exchange (invalid code)", method: "POST", path: "/v2/auth/mobile/exchange",
			body: `{"code":"invalid","code_verifier":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
			anon: 401, guest: 401, viewer: 401, otherDev: 401, owner: 401, admin: 401, mediaTok: 401,
		},
		{
			name: "user session /v1/me", method: "GET", path: "/v1/me",
			anon: 401, guest: 200, viewer: 200, otherDev: 401, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "user session /v1/me/turn", method: "GET", path: "/v1/me/turn",
			anon: 401, guest: 200, viewer: 200, otherDev: 401, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "admin stats /v1/admin/stats", method: "GET", path: "/v1/admin/stats",
			anon: 401, guest: 403, viewer: 403, otherDev: 401, owner: 403, admin: 200, mediaTok: 401,
		},
		{
			name: "admin users /v1/admin/users", method: "GET", path: "/v1/admin/users",
			anon: 401, guest: 403, viewer: 403, otherDev: 401, owner: 403, admin: 200, mediaTok: 401,
		},
		{
			name: "device info", method: "GET", path: "/v1/devices/" + env.dongle,
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device bootlog derived download (missing -> 404)", method: "GET", path: "/connectdata/bootlog/" + env.dongle + "/derived/00000001--abc.unlog",
			anon: 401, guest: 403, viewer: 404, otherDev: 403, owner: 404, admin: 404, mediaTok: 401,
		},
		{
			name: "device patch v1.1 (owner only)", method: "PATCH", path: "/v1.1/devices/" + env.dongle,
			body: `{"alias":"Updated"}`,
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device unpair (owner only)", method: "POST", path: "/v1/devices/" + env.dongle + "/unpair",
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device add_user (owner only)", method: "POST", path: "/v1/devices/" + env.dongle + "/add_user",
			body: `{"email":"guest@example.com","permission":"owner"}`,
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device del_user (owner only)", method: "POST", path: "/v1/devices/" + env.dongle + "/del_user",
			body: `{"email":"viewer@example.com"}`,
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device athena offline queue (owner only)", method: "GET", path: "/v1/devices/" + env.dongle + "/athena_offline_queue",
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "athena command POST (owner only, offline 404)", method: "POST", path: "/" + env.dongle,
			body: `{"id":1,"jsonrpc":"2.0","method":"getNetworkMetered"}`,
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 404, admin: 404, mediaTok: 401,
		},
		{
			name: "delete device data (owner only)", method: "DELETE", path: "/connectdata/delete/" + env.dongle,
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device nav next (owner/device only — destructive pop)", method: "GET", path: "/v1/navigation/" + env.dongle + "/next",
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device nav delete next (owner/device only)", method: "DELETE", path: "/v1/navigation/" + env.dongle + "/next",
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device routes segments", method: "GET", path: "/v1/devices/" + env.dongle + "/routes_segments",
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "device preserved routes", method: "GET", path: "/v1/devices/" + env.dongle + "/routes/preserved",
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private route info", method: "GET", path: "/v1/route/" + privFull,
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private route segments", method: "GET", path: "/v1/route/" + privFull + "/segments",
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private route qlog inspector", method: "GET", path: "/v1/route/" + privFull + "/qlog?segment=0",
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "public route qlog inspector (NEVER anon/scoped)", method: "GET", path: "/v1/route/" + pubFull + "/qlog?segment=0",
			anon: 401, guest: 200, viewer: 200, otherDev: 200, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private route files", method: "GET", path: "/v1/route/" + privFull + "/files",
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private route patch (NEVER viewer/guest/otherDev/mediaTok)", method: "PATCH", path: "/v1/route/" + privFull,
			body: `{"is_public":true}`,
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "public route patch (NEVER non-owner)", method: "PATCH", path: "/v1/route/" + pubFull,
			body: `{"is_public":false}`,
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "public route preserve POST (NEVER public/viewer/scoped)", method: "POST", path: "/v1/route/" + pubFull + "/preserve",
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "public route preserve DELETE (NEVER public/viewer/scoped)", method: "DELETE", path: "/v1/route/" + pubFull + "/preserve",
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
		},
		{
			name: "private derived coords.json", method: "GET", path: "/connectdata/" + env.dongle + "/" + env.privRouteID + "/0/coords.json",
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "public derived coords.json", method: "GET", path: "/connectdata/" + env.dongle + "/" + env.pubRouteID + "/0/coords.json",
			anon: 200, guest: 200, viewer: 200, otherDev: 200, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "private qcamera.ts", method: "GET", path: "/connectdata/" + env.dongle + "/" + env.privRouteID + "/0/qcamera.ts",
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "private qcamera.m3u8", method: "GET", path: "/v1/route/" + privFull + "/qcamera.m3u8",
			anon: 401, guest: 403, viewer: 200, otherDev: 403, owner: 200, admin: 200, mediaTok: 200,
		},
		{
			name: "delete route (non-owner rejected)", method: "DELETE", path: "/connectdata/delete/" + env.dongle + "/" + env.pubRouteID,
			anon: 401, guest: 403, viewer: 403, otherDev: 403, owner: 200, admin: 200, mediaTok: 401,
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
				{"viewer", func(e *testEnv) string { return e.viewerToken }, tc.viewer},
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
				csp := rec.Header().Get("Content-Security-Policy")
				if tc.path == "/" {
					if !strings.Contains(csp, "frame-ancestors 'none'") {
						t.Fatalf("missing frame-ancestors 'none' in CSP header on %s: %q", tc.path, csp)
					}
				} else if csp != "default-src 'none'; frame-ancestors 'none'" {
					t.Fatalf("missing CSP header on %s", tc.path)
				}
				if rec.Header().Get("Strict-Transport-Security") != "max-age=31536000; includeSubDomains" {
					t.Fatalf("missing HSTS header on %s", tc.path)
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

func TestFrontendContractCompat(t *testing.T) {
	env := setupTestEnv(t)
	pubFull := env.dongle + "|" + env.pubRouteID
	privFull := env.dongle + "|" + env.privRouteID

	// 1. Authorization: JWT null must be treated as unauthenticated on public routes, 401 on private.
	for _, p := range []string{
		"/v1/route/" + pubFull + "/",
		"/v1/route/" + pubFull + "/share_signature",
		"/v1/route/" + pubFull + "/files",
	} {
		rec := env.do("GET", p, "null", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("JWT null on public %s: got %d, want 200 (%s)", p, rec.Code, rec.Body.String())
		}
	}
	if rec := env.do("GET", "/v1/route/"+privFull+"/", "null", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("JWT null on private route: got %d, want 401", rec.Code)
	}

	// 2. Trailing slashes route cleanly.
	for _, p := range []string{
		"/v1/me/",
		"/v1/me/devices/",
		"/v1.1/devices/" + env.dongle + "/",
		"/v1/route/" + pubFull + "/",
	} {
		if rec := env.do("GET", p, env.ownerToken, ""); rec.Code != http.StatusOK {
			t.Fatalf("trailing slash %s: got %d (%s)", p, rec.Code, rec.Body.String())
		}
	}

	// 3. offset pagination on /v1/devices/{dongle}/routes.
	r0 := env.do("GET", "/v1/devices/"+env.dongle+"/routes?limit=1&offset=0", env.ownerToken, "")
	r1 := env.do("GET", "/v1/devices/"+env.dongle+"/routes?limit=1&offset=1", env.ownerToken, "")
	r2 := env.do("GET", "/v1/devices/"+env.dongle+"/routes?limit=1&offset=2", env.ownerToken, "")
	var page0, page1, page2 []map[string]any
	_ = json.Unmarshal(r0.Body.Bytes(), &page0)
	_ = json.Unmarshal(r1.Body.Bytes(), &page1)
	_ = json.Unmarshal(r2.Body.Bytes(), &page2)
	if len(page0) != 1 || len(page1) != 1 || len(page2) != 0 {
		t.Fatalf("unexpected pagination lengths: %d, %d, %d", len(page0), len(page1), len(page2))
	}
	if page0[0]["fullname"] == page1[0]["fullname"] {
		t.Fatalf("offset=0 and offset=1 returned duplicate route %v", page0[0]["fullname"])
	}
	if _, ok := page0[0]["share_exp"].(string); !ok {
		t.Fatalf("expected string share_exp on route, got %#v", page0[0]["share_exp"])
	}
	if _, ok := page0[0]["share_expiry"].(float64); !ok {
		t.Fatalf("expected numeric share_expiry on route, got %#v", page0[0]["share_expiry"])
	}

	// 4. POST /v1/{dongle}/upload_urls/ includes headers map.
	upRec := env.do("POST", "/v1/"+env.dongle+"/upload_urls/", env.ownerToken, `{"paths":["2024-02-05--16-00-00--0/qlog.zst"]}`)
	if upRec.Code != http.StatusOK {
		t.Fatalf("upload_urls status: %d (%s)", upRec.Code, upRec.Body.String())
	}
	var upItems []map[string]any
	_ = json.Unmarshal(upRec.Body.Bytes(), &upItems)
	if len(upItems) != 1 {
		t.Fatalf("expected 1 upload url, got %d", len(upItems))
	}
	hdrs, ok := upItems[0]["headers"].(map[string]any)
	if !ok || hdrs["Content-Type"] != "application/octet-stream" {
		t.Fatalf("expected headers with Content-Type, got %#v", upItems[0]["headers"])
	}

	// 5. Athena offline queueing with future expiry returns exact string; without expiry returns 404.
	if rec := env.do("POST", "/"+env.dongle, env.ownerToken, `{"id":1,"jsonrpc":"2.0","method":"getNetworkMetered"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("offline RPC without expiry: got %d, want 404", rec.Code)
	}
	expiry := time.Now().UTC().Add(time.Hour).Unix()
	qBody, _ := json.Marshal(map[string]any{
		"id":      2,
		"jsonrpc": "2.0",
		"method":  "uploadFilesToUrls",
		"expiry":  expiry,
		"params": []map[string]any{
			{"fn": "rlog.zst", "url": "https://example.com/put", "headers": map[string]string{}, "allow_cellular": false},
		},
	})
	qRec := env.do("POST", "/"+env.dongle, env.ownerToken, string(qBody))
	if qRec.Code != http.StatusOK || !strings.Contains(qRec.Body.String(), `"Device offline, message queued"`) {
		t.Fatalf("offline RPC with expiry: status=%d body=%s", qRec.Code, qRec.Body.String())
	}
	queueRec := env.do("GET", "/v1/devices/"+env.dongle+"/athena_offline_queue", env.ownerToken, "")
	if queueRec.Code != http.StatusOK {
		t.Fatalf("athena_offline_queue status: %d", queueRec.Code)
	}
	var queued []map[string]any
	_ = json.Unmarshal(queueRec.Body.Bytes(), &queued)
	if len(queued) != 1 || queued[0]["method"] != "uploadFilesToUrls" {
		t.Fatalf("unexpected offline queue: %s", queueRec.Body.String())
	}

	// 6. GET /v1/me/turn returns {"iceServers": [{"urls": [...]}]}.
	turnRec := env.do("GET", "/v1/me/turn", env.ownerToken, "")
	if turnRec.Code != http.StatusOK {
		t.Fatalf("turn status: %d (%s)", turnRec.Code, turnRec.Body.String())
	}
	var turnResp struct {
		ICEServers []struct {
			URLs []string `json:"urls"`
		} `json:"iceServers"`
	}
	if err := json.Unmarshal(turnRec.Body.Bytes(), &turnResp); err != nil || len(turnResp.ICEServers) == 0 || len(turnResp.ICEServers[0].URLs) == 0 {
		t.Fatalf("unexpected /v1/me/turn payload: %s", turnRec.Body.String())
	}

	// 7. POST /v2/pilotpair/ for unregistered device returns 404.
	unregTok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, auth.PairClaims{
		Identity: "9999999999999999",
		Pair:     true,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).SignedString(env.deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	pairForm := url.Values{"pair_token": {unregTok}}.Encode()
	pairReq := httptest.NewRequest("POST", "/v2/pilotpair/", strings.NewReader(pairForm))
	pairReq.Header.Set("Authorization", "JWT "+env.ownerToken)
	pairReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pairRec := httptest.NewRecorder()
	env.router.ServeHTTP(pairRec, pairReq)
	if pairRec.Code != http.StatusNotFound {
		t.Fatalf("pilotpair unregistered device: got %d, want 404 (%s)", pairRec.Code, pairRec.Body.String())
	}
}

func TestRouteQLogInspector(t *testing.T) {
	env := setupTestEnv(t)
	privFull := env.dongle + "|" + env.privRouteID

	// Summary mode.
	rec := env.do("GET", "/v1/route/"+privFull+"/qlog?segment=0", env.ownerToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("qlog summary status: %d (%s)", rec.Code, rec.Body.String())
	}
	var summary struct {
		TotalMessages int            `json:"total_messages"`
		EventTypes    []string       `json:"event_types"`
		EventCounts   map[string]int `json:"event_counts"`
		Events        []any          `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.TotalMessages != 2 || summary.EventCounts["carParams"] != 1 || summary.EventCounts["deviceState"] != 1 || len(summary.Events) != 0 {
		t.Fatalf("unexpected qlog summary: %+v", summary)
	}

	// Filtered mode.
	frec := env.do("GET", "/v1/route/"+privFull+"/qlog?segment=0&event=carParams&limit=10&offset=0", env.ownerToken, "")
	if frec.Code != http.StatusOK {
		t.Fatalf("qlog filtered status: %d (%s)", frec.Code, frec.Body.String())
	}
	if !strings.Contains(frec.Body.String(), "TOYOTA_COROLLA_TSS2") {
		t.Fatalf("expected carParams text to contain TOYOTA_COROLLA_TSS2, got %s", frec.Body.String())
	}

	// Validation & missing segment.
	if bad := env.do("GET", "/v1/route/"+privFull+"/qlog?segment=-1", env.ownerToken, ""); bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative segment, got %d", bad.Code)
	}
	if bad := env.do("GET", "/v1/route/"+privFull+"/qlog?segment=abc", env.ownerToken, ""); bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid segment, got %d", bad.Code)
	}
	if miss := env.do("GET", "/v1/route/"+privFull+"/qlog?segment=99", env.ownerToken, ""); miss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing segment, got %d", miss.Code)
	}
}
