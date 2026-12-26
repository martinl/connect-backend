package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openIsolatedTestDB(t *testing.T) (*pgxpool.Pool, *PostgresStore) {
	t.Helper()
	rawURL := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if rawURL == "" {
		t.Skip("set TEST_DATABASE_URL to run live Postgres integration tests")
	}

	ctx := context.Background()
	adminPool, err := Connect(ctx, rawURL)
	if err != nil {
		t.Fatalf("connect admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)

	schema := "test_connect_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	if _, err := adminPool.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA "%s"`, schema)); err != nil {
		t.Fatalf("create schema %s: %v", schema, err)
	}
	t.Cleanup(func() {
		_, _ = adminPool.Exec(context.Background(), fmt.Sprintf(`DROP SCHEMA IF EXISTS "%s" CASCADE`, schema))
	})

	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse TEST_DATABASE_URL: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	pool, err := Connect(ctx, u.String())
	if err != nil {
		t.Fatalf("connect schema pool: %v", err)
	}
	t.Cleanup(pool.Close)

	// Run migrations twice to verify both application and idempotency.
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("first Migrate: %v", err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("second Migrate (idempotency): %v", err)
	}
	return pool, NewPostgresStore(pool)
}

func TestPostgresStoreLiveIntegration(t *testing.T) {
	_, st := openIsolatedTestDB(t)
	ctx := context.Background()

	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Users CRUD + email backfill on conflict.
	ghID := int64(42)
	u, err := st.UpsertOAuthUser(ctx, &ghID, "gh_owner", nil)
	if err != nil {
		t.Fatalf("UpsertOAuthUser: %v", err)
	}
	email := "owner@example.com"
	u2, err := st.UpsertOAuthUser(ctx, &ghID, "gh_owner", &email)
	if err != nil || u2.ID != u.ID || u2.Email == nil || *u2.Email != email {
		t.Fatalf("UpsertOAuthUser backfill failed: u2=%+v err=%v", u2, err)
	}
	if got, err := st.GetUserByID(ctx, u.ID); err != nil || got.ID != u.ID {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got, err := st.GetUserByEmail(ctx, strings.ToUpper(email)); err != nil || got.ID != u.ID {
		t.Fatalf("GetUserByEmail case-insensitive: %v", err)
	}
	guestEmail := "guest@example.com"
	guest, err := st.UpsertOAuthUser(ctx, nil, "gh_guest", &guestEmail)
	if err != nil {
		t.Fatalf("UpsertOAuthUser guest: %v", err)
	}
	if users, err := st.ListUsers(ctx); err != nil || len(users) != 2 {
		t.Fatalf("ListUsers: len=%d err=%v", len(users), err)
	}

	// Devices & sharing.
	dongle := "1d3dc3e03047b0c7"
	if _, err := st.RegisterDevice(ctx, dongle, "imei1", "ser1", "pk1"); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if ok, err := st.PairDevice(ctx, dongle, u.ID); err != nil || !ok {
		t.Fatalf("first PairDevice: ok=%v err=%v", ok, err)
	}
	if _, err := st.PairDevice(ctx, dongle, guest.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on second PairDevice, got %v", err)
	}
	if _, err := st.UpdateDeviceAlias(ctx, dongle, "My C3X"); err != nil {
		t.Fatalf("UpdateDeviceAlias: %v", err)
	}
	if _, err := st.UpdateDeviceFirehose(ctx, dongle, true); err != nil {
		t.Fatalf("UpdateDeviceFirehose: %v", err)
	}
	if err := st.AddDeviceStorage(ctx, dongle, 2048); err != nil {
		t.Fatalf("AddDeviceStorage: %v", err)
	}
	if err := st.SetDeviceOnline(ctx, dongle, true); err != nil {
		t.Fatalf("SetDeviceOnline: %v", err)
	}
	if err := st.UpdateDeviceLocation(ctx, dongle, json.RawMessage(`{"lat":59.437,"lng":24.7536,"time":1700000000000,"accuracy":5,"speed":0,"bearing":0}`)); err != nil {
		t.Fatalf("UpdateDeviceLocation: %v", err)
	}
	if err := st.UpdateSavedLocations(ctx, dongle, json.RawMessage(`[{"id":1,"place_name":"Home"}]`)); err != nil {
		t.Fatalf("UpdateSavedLocations: %v", err)
	}
	if err := st.UpdateDeviceMetadata(ctx, dongle, "tizi", "0.9.8"); err != nil {
		t.Fatalf("UpdateDeviceMetadata: %v", err)
	}
	if _, err := st.EnsureUserDeviceAccess(ctx, u.ID, dongle); err != nil {
		t.Fatalf("owner access denied: %v", err)
	}
	if _, err := st.EnsureUserDeviceAccess(ctx, guest.ID, dongle); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for guest, got %v", err)
	}
	if err := st.AddDeviceShare(ctx, dongle, guest.ID, "viewer"); err != nil {
		t.Fatalf("AddDeviceShare: %v", err)
	}
	if shares, err := st.ListDeviceShares(ctx, dongle); err != nil || len(shares) != 1 {
		t.Fatalf("ListDeviceShares: %v err=%v", shares, err)
	}
	if _, err := st.EnsureUserDeviceAccess(ctx, guest.ID, dongle); err != nil {
		t.Fatalf("shared guest access denied: %v", err)
	}
	if _, err := st.EnsureUserDeviceOwner(ctx, u.ID, dongle); err != nil {
		t.Fatalf("owner check denied for owner: %v", err)
	}
	if _, err := st.EnsureUserDeviceOwner(ctx, guest.ID, dongle); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for viewer on EnsureUserDeviceOwner, got %v", err)
	}
	if err := st.RevokeUserTokens(ctx, guest.ID, time.Now().UTC()); err != nil {
		t.Fatalf("RevokeUserTokens: %v", err)
	}
	if got, err := st.GetUserByID(ctx, guest.ID); err != nil || got.TokenValidAfter == nil {
		t.Fatalf("expected TokenValidAfter to be persisted, got %+v err=%v", got, err)
	}
	if err := st.CreateOAuthCode(ctx, "hash-1", u.ID, "challenge-1", time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatalf("CreateOAuthCode: %v", err)
	}
	if uid, ch, err := st.ConsumeOAuthCode(ctx, "hash-1"); err != nil || uid != u.ID || ch != "challenge-1" {
		t.Fatalf("ConsumeOAuthCode: uid=%v ch=%q err=%v", uid, ch, err)
	}
	if _, _, err := st.ConsumeOAuthCode(ctx, "hash-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on OAuth code replay, got %v", err)
	}
	if devs, err := st.ListUserDevices(ctx, guest.ID); err != nil || len(devs) != 1 {
		t.Fatalf("ListUserDevices guest: len=%d err=%v", len(devs), err)
	}
	if all, err := st.ListAllDevices(ctx); err != nil || len(all) != 1 {
		t.Fatalf("ListAllDevices: len=%d err=%v", len(all), err)
	}
	if err := st.ResetAllDevicesOffline(ctx); err != nil {
		t.Fatalf("ResetAllDevicesOffline: %v", err)
	}
	if d, err := st.GetDevice(ctx, dongle); err != nil || d.IsOnline || d.DeviceType != "tizi" || d.OpenpilotVer != "0.9.8" {
		t.Fatalf("GetDevice mismatch: %+v err=%v", d, err)
	}
	if err := st.RemoveDeviceShare(ctx, dongle, guest.ID); err != nil {
		t.Fatalf("RemoveDeviceShare: %v", err)
	}

	// Routes, segments, and concurrent FOR UPDATE summary recomputation.
	routeID := "2024-02-05--16-22-28"
	rt, err := st.EnsureRoute(ctx, dongle, routeID)
	if err != nil {
		t.Fatalf("EnsureRoute: %v", err)
	}
	pub, pres := true, true
	if rt, err = st.PatchRoute(ctx, rt.Fullname, RoutePatch{IsPublic: &pub, IsPreserved: &pres}); err != nil || !rt.IsPublic || !rt.IsPreserved {
		t.Fatalf("PatchRoute: %+v err=%v", rt, err)
	}
	if isPub, err := st.IsRoutePublic(ctx, rt.Fullname); err != nil || !isPub {
		t.Fatalf("IsRoutePublic: %v err=%v", isPub, err)
	}
	if rts, err := st.ListDeviceRoutes(ctx, dongle, true, 10, 0); err != nil || len(rts) != 1 {
		t.Fatalf("ListDeviceRoutes preserved: len=%d err=%v", len(rts), err)
	}

	qlogKey := "devices/" + dongle + "/routes/" + routeID + "/segments/0000/raw/qlog.zst"
	if _, err := st.UpsertSegmentFile(ctx, rt.Fullname, 0, "qlog_key", qlogKey); err != nil {
		t.Fatalf("UpsertSegmentFile: %v", err)
	}
	if err := st.UpdateSegmentQCamDuration(ctx, rt.Fullname, 0, 59.8); err != nil {
		t.Fatalf("UpdateSegmentQCamDuration: %v", err)
	}

	t0 := time.Date(2024, 2, 5, 16, 22, 28, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)
	t2 := t0.Add(119 * time.Second)
	lat0, lng0 := 59.437, 24.7536
	lat1, lng1 := 59.440, 24.7600

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = st.UpdateSegmentIngest(ctx, rt.Fullname, 1, SegmentIngestUpdate{
			HasCoords: true, HasEvents: true, HasGPS: true,
			StartTime: &t1, EndTime: &t2, StartLat: &lat1, StartLng: &lng1, EndLat: &lat1, EndLng: &lng1, DistanceMeters: 200,
		})
		_ = st.RecomputeRouteSummary(ctx, rt.Fullname, &RouteMetadataUpdate{GitBranch: "release3"})
	}()
	go func() {
		defer wg.Done()
		_ = st.UpdateSegmentIngest(ctx, rt.Fullname, 0, SegmentIngestUpdate{
			HasCoords: true, HasEvents: true, HasSprite: true, HasGPS: true,
			StartTime: &t0, EndTime: &t1, StartLat: &lat0, StartLng: &lng0, EndLat: &lat1, EndLng: &lng1, DistanceMeters: 150,
		})
		_ = st.RecomputeRouteSummary(ctx, rt.Fullname, &RouteMetadataUpdate{CarFingerprint: "SUBARU_OUTBACK", Version: "0.9.8"})
	}()
	wg.Wait()

	// Final deterministic recompute after both segment writes finished.
	if err := st.RecomputeRouteSummary(ctx, rt.Fullname, nil); err != nil {
		t.Fatalf("RecomputeRouteSummary: %v", err)
	}
	gotRT, err := st.GetRoute(ctx, rt.Fullname)
	if err != nil {
		t.Fatalf("GetRoute: %v", err)
	}
	if gotRT.DistanceMeters != 350 || gotRT.MaxSegment != 1 || gotRT.CarFingerprint != "SUBARU_OUTBACK" || gotRT.GitBranch != "release3" {
		t.Fatalf("unexpected route summary: %+v", gotRT)
	}
	if segs, err := st.ListRouteSegments(ctx, rt.Fullname); err != nil || len(segs) != 2 {
		t.Fatalf("ListRouteSegments: len=%d err=%v", len(segs), err)
	}
	if stats, err := st.GetDeviceStats(ctx, dongle); err != nil || stats.AllRoutes != 1 || stats.StorageBytes != 2048 {
		t.Fatalf("GetDeviceStats: %+v err=%v", stats, err)
	}

	// Device logs.
	rawBoot := "devices/" + dongle + "/boot/b1.zst"
	unlogBoot := "devices/" + dongle + "/boot/derived/b1.unlog"
	if _, err := st.CreateDeviceLog(ctx, &DeviceLog{DongleID: dongle, Kind: "boot", RawKey: rawBoot}); err != nil {
		t.Fatalf("CreateDeviceLog: %v", err)
	}
	if err := st.UpdateDeviceLogUnlog(ctx, dongle, rawBoot, unlogBoot, &t0); err != nil {
		t.Fatalf("UpdateDeviceLogUnlog: %v", err)
	}
	if logs, err := st.ListDeviceLogs(ctx, dongle, "boot", 10); err != nil || len(logs) != 1 || logs[0].UnlogKey == nil || *logs[0].UnlogKey != unlogBoot {
		t.Fatalf("ListDeviceLogs: %+v err=%v", logs, err)
	}

	// Device messages FIFO SKIP LOCKED.
	if _, err := st.EnqueueDeviceMessage(ctx, dongle, json.RawMessage(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnqueueDeviceMessage(ctx, dongle, json.RawMessage(`{"n":2}`)); err != nil {
		t.Fatal(err)
	}
	if pending, err := st.ListPendingDeviceMessages(ctx, dongle); err != nil || len(pending) != 2 {
		t.Fatalf("ListPendingDeviceMessages: len=%d err=%v", len(pending), err)
	}
	var p1, p2 struct {
		N int `json:"n"`
	}
	if m1, err := st.PopNextDeviceMessage(ctx, dongle); err != nil || json.Unmarshal(m1.Payload, &p1) != nil || p1.N != 1 {
		t.Fatalf("PopNextDeviceMessage 1: %+v err=%v", m1, err)
	}
	if m2, err := st.PopNextDeviceMessage(ctx, dongle); err != nil || json.Unmarshal(m2.Payload, &p2) != nil || p2.N != 2 {
		t.Fatalf("PopNextDeviceMessage 2: %+v err=%v", m2, err)
	}
	if _, err := st.PopNextDeviceMessage(ctx, dongle); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound draining messages, got %v", err)
	}

	// Ingest jobs lifecycle (retry backoff + max attempts -> failed).
	j, err := st.EnqueueIngestJob(ctx, "segment_log", json.RawMessage(`{"test":1}`))
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := st.ClaimNextIngestJob(ctx)
	if err != nil || claimed.ID != j.ID || claimed.Attempts != 1 {
		t.Fatalf("ClaimNextIngestJob: %+v err=%v", claimed, err)
	}
	if err := st.FailIngestJob(ctx, j.ID, "boom", time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := st.ClaimNextIngestJob(ctx)
	if err != nil || reclaimed.ID != j.ID || reclaimed.Attempts != 2 {
		t.Fatalf("reclaim failed: %+v err=%v", reclaimed, err)
	}
	if err := st.CompleteIngestJob(ctx, j.ID); err != nil {
		t.Fatal(err)
	}

	// Verify 5th failure transitions job to 'failed'.
	jf, _ := st.EnqueueIngestJob(ctx, "bootlog", json.RawMessage(`{"fail":true}`))
	for i := 1; i <= 5; i++ {
		cj, err := st.ClaimNextIngestJob(ctx)
		if err != nil || cj.ID != jf.ID {
			t.Fatalf("attempt %d claim failed: %+v err=%v", i, cj, err)
		}
		if err := st.FailIngestJob(ctx, jf.ID, "still failing", time.Now().UTC().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.ClaimNextIngestJob(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected failed job not reclaimable, got %v", err)
	}

	if sys, err := st.GetSystemStats(ctx); err != nil || sys.TotalUsers != 2 || sys.TotalDevices != 1 || sys.TotalRoutes != 1 {
		t.Fatalf("GetSystemStats: %+v err=%v", sys, err)
	}

	// DeleteRoute, UnpairDevice, ResetDeviceData.
	if err := st.DeleteRoute(ctx, rt.Fullname); err != nil {
		t.Fatalf("DeleteRoute: %v", err)
	}
	if err := st.UnpairDevice(ctx, dongle); err != nil {
		t.Fatalf("UnpairDevice: %v", err)
	}
	if err := st.ResetDeviceData(ctx, dongle); err != nil {
		t.Fatalf("ResetDeviceData: %v", err)
	}
	if d, err := st.GetDevice(ctx, dongle); err != nil || d.StorageBytes != 0 || d.OwnerID != nil {
		t.Fatalf("post-reset device mismatch: %+v err=%v", d, err)
	}
}
