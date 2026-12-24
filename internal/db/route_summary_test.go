package db

import (
	"context"
	"testing"
	"time"
)

func TestComputeRouteSummaryOutOfOrderAndNonDestructiveMeta(t *testing.T) {
	t0 := time.Date(2024, 2, 5, 16, 22, 28, 0, time.UTC)
	t1Start := t0.Add(1 * time.Minute)
	t1End := t0.Add(119 * time.Second)
	t2End := t0.Add(170 * time.Second)
	lat1, lng1 := 59.438, 24.7536
	lat2, lng2 := 59.440, 24.7600

	segs := []Segment{
		{SegmentNum: 0, HasGPS: false, DistanceMeters: 10},
		{SegmentNum: 1, HasGPS: true, StartTime: &t1Start, EndTime: &t1End, StartLat: &lat1, StartLng: &lng1, EndLat: &lat1, EndLng: &lng1, DistanceMeters: 200},
		{SegmentNum: 2, HasGPS: true, EndTime: &t2End, EndLat: &lat2, EndLng: &lng2, DistanceMeters: 150},
	}

	rt := Route{
		MaxSegment:     0,
		CarFingerprint: "TOYOTA_COROLLA",
		GitBranch:      "release3",
		GitCommit:      "abc123",
		GitRemote:      "https://example.com/openpilot.git",
		Version:        "0.9.8",
	}

	// Empty metadata fields must NOT clobber existing values.
	got := computeRouteSummary(rt, segs, &RouteMetadataUpdate{GitBranch: ""})
	if got.MaxSegment != 2 {
		t.Fatalf("expected MaxSegment=2, got %d", got.MaxSegment)
	}
	if got.DistanceMeters != 360 {
		t.Fatalf("expected DistanceMeters=360, got %f", got.DistanceMeters)
	}
	if got.StartTime == nil || !got.StartTime.Equal(t0) {
		t.Fatalf("expected back-calculated StartTime=%v, got %v", t0, got.StartTime)
	}
	if got.EndTime == nil || !got.EndTime.Equal(t2End) {
		t.Fatalf("expected EndTime=%v, got %v", t2End, got.EndTime)
	}
	if got.StartLat == nil || *got.StartLat != lat1 || got.EndLat == nil || *got.EndLat != lat2 {
		t.Fatalf("unexpected lat bounds: start=%v end=%v", got.StartLat, got.EndLat)
	}
	if got.CarFingerprint != "TOYOTA_COROLLA" || got.GitBranch != "release3" || got.Version != "0.9.8" {
		t.Fatalf("existing metadata was clobbered: %+v", got)
	}
}

func TestComputeRouteSummaryNoGPSFallback(t *testing.T) {
	t0 := time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC)
	seg1Start := t0.Add(1 * time.Minute)
	seg1End := t0.Add(90 * time.Second)
	segs := []Segment{
		{SegmentNum: 1, HasGPS: false, StartTime: &seg1Start, EndTime: &seg1End, DistanceMeters: 0},
	}
	got := computeRouteSummary(Route{MaxSegment: -1}, segs, &RouteMetadataUpdate{CarFingerprint: "HONDA_CIVIC"})
	if got.StartTime == nil || !got.StartTime.Equal(t0) {
		t.Fatalf("expected fallback StartTime=%v, got %v", t0, got.StartTime)
	}
	if got.EndTime == nil || !got.EndTime.Equal(seg1End) {
		t.Fatalf("expected fallback EndTime=%v, got %v", seg1End, got.EndTime)
	}
	if got.CarFingerprint != "HONDA_CIVIC" {
		t.Fatalf("expected CarFingerprint set, got %q", got.CarFingerprint)
	}
}

func TestMemoryStoreGetDeviceStatsIncludesMinutes(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	dongle := "1111111111111111"
	_, _ = m.RegisterDevice(ctx, dongle, "i", "s", "pk")
	_ = m.AddDeviceStorage(ctx, dongle, 4096)

	now := time.Now().UTC()
	recentStart := now.Add(-15 * time.Minute)
	recentEnd := now
	oldStart := now.Add(-14 * 24 * time.Hour)
	oldEnd := oldStart.Add(30 * time.Minute)

	r1, _ := m.EnsureRoute(ctx, dongle, "2024-02-01--00-00-00")
	r2, _ := m.EnsureRoute(ctx, dongle, "2024-02-02--00-00-00")
	_ = m.UpdateSegmentIngest(ctx, r1.Fullname, 0, SegmentIngestUpdate{HasGPS: true, StartTime: &recentStart, EndTime: &recentEnd, DistanceMeters: 1609.344})
	_ = m.RecomputeRouteSummary(ctx, r1.Fullname, nil)
	_ = m.UpdateSegmentIngest(ctx, r2.Fullname, 0, SegmentIngestUpdate{HasGPS: true, StartTime: &oldStart, EndTime: &oldEnd, DistanceMeters: 3218.688})
	_ = m.RecomputeRouteSummary(ctx, r2.Fullname, nil)

	st, err := m.GetDeviceStats(ctx, dongle)
	if err != nil {
		t.Fatal(err)
	}
	if st.AllRoutes != 2 || st.WeekRoutes != 1 {
		t.Fatalf("unexpected route counts: %+v", st)
	}
	if st.AllMinutes != 45 || st.WeekMinutes != 15 {
		t.Fatalf("unexpected minutes: %+v", st)
	}
	if st.StorageBytes != 4096 {
		t.Fatalf("expected storage=4096, got %d", st.StorageBytes)
	}
}
