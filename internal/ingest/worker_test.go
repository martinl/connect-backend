package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"image/color"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/martinl/connect-backend/internal/cereal"
	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/storage"
)

func TestWorkerProcessesOutOfOrderQLogsAndBootlog(t *testing.T) {
	ctx := context.Background()
	store := db.NewMemoryStore()
	objects := storage.NewMemoryStore()
	worker := NewWorker(store, objects, slog.New(slog.NewTextHandler(io.Discard, nil)))

	const (
		dongleID = "1d3dc3e03047b0c7"
		routeID  = "2024-02-05--16-22-28"
		fullname = dongleID + "|" + routeID
	)
	if _, err := store.RegisterDevice(ctx, dongleID, "imei", "serial", "pk"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsureRoute(ctx, dongleID, routeID); err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2024, 2, 5, 16, 22, 28, 0, time.UTC)
	thumb := makeTestJPEG(t, 160, 120, color.RGBA{R: 10, G: 200, B: 30, A: 255})

	// Segment 1 arrives FIRST (with GPS + no InitData/CarParams metadata).
	seg1Raw := encodeEvents(t,
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(61_000_000_000)
			ds, err := ev.NewDeviceState()
			if err != nil {
				return err
			}
			ds.SetStarted(true)
			ds.SetStartedMonoTime(1_000_000_000)
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(62_000_000_000)
			g, err := ev.NewGpsLocationExternal()
			if err != nil {
				return err
			}
			g.SetHasFix(true)
			g.SetLatitude(59.4380)
			g.SetLongitude(24.7536)
			g.SetUnixTimestampMillis(baseTime.Add(60 * time.Second).UnixMilli())
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(120_000_000_000)
			g, err := ev.NewGpsLocationExternal()
			if err != nil {
				return err
			}
			g.SetHasFix(true)
			g.SetLatitude(59.4400)
			g.SetLongitude(24.7536)
			g.SetUnixTimestampMillis(baseTime.Add(119 * time.Second).UnixMilli())
			return nil
		},
	)
	seg1Key, _, _ := storage.RawSegmentKey(dongleID, routeID, "1", "qlog.zst")
	seg1Comp := compressZstd(t, seg1Raw)
	_ = objects.Put(ctx, seg1Key, bytes.NewReader(seg1Comp), int64(len(seg1Comp)), "application/octet-stream")
	_, _ = store.UpsertSegmentFile(ctx, fullname, 1, "qlog_key", seg1Key)

	// Segment 0 arrives SECOND (with metadata, GPS, thumbnail, and state).
	seg0Raw := encodeEvents(t,
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(1_000_000_000)
			id, err := ev.NewInitData()
			if err != nil {
				return err
			}
			id.SetDeviceType(cereal.InitData_DeviceType_tizi)
			_ = id.SetVersion("0.9.8")
			_ = id.SetGitBranch("main")
			_ = id.SetGitCommit("deadbeef")
			return id.SetGitRemote("https://example.com/openpilot.git")
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(1_100_000_000)
			cp, err := ev.NewCarParams()
			if err != nil {
				return err
			}
			return cp.SetCarFingerprint("SUBARU_OUTBACK")
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(1_200_000_000)
			ds, err := ev.NewDeviceState()
			if err != nil {
				return err
			}
			ds.SetStarted(true)
			ds.SetStartedMonoTime(1_000_000_000)
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(2_000_000_000)
			g, err := ev.NewGpsLocationExternal()
			if err != nil {
				return err
			}
			g.SetHasFix(true)
			g.SetLatitude(59.4370)
			g.SetLongitude(24.7536)
			g.SetUnixTimestampMillis(baseTime.UnixMilli())
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(3_000_000_000)
			g, err := ev.NewGpsLocationExternal()
			if err != nil {
				return err
			}
			g.SetHasFix(true)
			g.SetLatitude(59.4380)
			g.SetLongitude(24.7536)
			g.SetUnixTimestampMillis(baseTime.Add(59 * time.Second).UnixMilli())
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(4_000_000_000)
			ss, err := ev.NewSelfdriveState()
			if err != nil {
				return err
			}
			ss.SetEnabled(true)
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(5_000_000_000)
			th, err := ev.NewThumbnail()
			if err != nil {
				return err
			}
			return th.SetThumbnail(thumb)
		},
	)
	seg0Key, _, _ := storage.RawSegmentKey(dongleID, routeID, "0", "qlog.zst")
	seg0Comp := compressZstd(t, seg0Raw)
	_ = objects.Put(ctx, seg0Key, bytes.NewReader(seg0Comp), int64(len(seg0Comp)), "application/octet-stream")
	_, _ = store.UpsertSegmentFile(ctx, fullname, 0, "qlog_key", seg0Key)

	// Process segment 1 first, then segment 0.
	for _, item := range []struct {
		seg int
		key string
	}{
		{1, seg1Key},
		{0, seg0Key},
	} {
		payload, _ := json.Marshal(SegmentJobPayload{
			DongleID: dongleID,
			RouteID:  routeID,
			Segment:  item.seg,
			Key:      item.key,
			Filename: "qlog.zst",
		})
		if err := worker.process(ctx, &db.IngestJob{Kind: "segment_log", Payload: payload}); err != nil {
			t.Fatalf("process seg %d failed: %v", item.seg, err)
		}
	}

	// Process segment 1 rlog.zst — must validate header and NOT clobber derived files or route metadata.
	rlogKey, _, _ := storage.RawSegmentKey(dongleID, routeID, "0", "rlog.zst")
	rlogComp := compressZstd(t, seg0Raw)
	_ = objects.Put(ctx, rlogKey, bytes.NewReader(rlogComp), int64(len(rlogComp)), "application/octet-stream")
	rlogPayload, _ := json.Marshal(SegmentJobPayload{
		DongleID: dongleID,
		RouteID:  routeID,
		Segment:  0,
		Key:      rlogKey,
		Filename: "rlog.zst",
	})
	if err := worker.process(ctx, &db.IngestJob{Kind: "segment_log", Payload: rlogPayload}); err != nil {
		t.Fatalf("process rlog failed: %v", err)
	}

	// Verify derived assets exist under derived/ prefix.
	for _, name := range []string{"coords.json", "events.json", "sprite.jpg"} {
		dKey, _ := storage.DerivedSegmentKey(dongleID, routeID, "0", name)
		obj, err := objects.Get(ctx, dKey, "")
		if err != nil {
			t.Fatalf("missing derived object %s: %v", dKey, err)
		}
		_ = obj.Body.Close()
	}

	// Verify segment flags.
	segs, err := store.ListRouteSegments(ctx, fullname)
	if err != nil || len(segs) != 2 {
		t.Fatalf("expected 2 segments, got %d err=%v", len(segs), err)
	}
	if !segs[0].HasCoords || !segs[0].HasEvents || !segs[0].HasSprite || !segs[0].HasGPS {
		t.Fatalf("unexpected seg0 flags: %+v", segs[0])
	}
	if !segs[1].HasCoords || !segs[1].HasEvents || segs[1].HasSprite || !segs[1].HasGPS {
		t.Fatalf("unexpected seg1 flags: %+v", segs[1])
	}

	// Verify route summary aggregated accurately despite out-of-order arrival.
	rt, err := store.GetRoute(ctx, fullname)
	if err != nil {
		t.Fatal(err)
	}
	if rt.MaxSegment != 1 {
		t.Fatalf("expected MaxSegment=1, got %d", rt.MaxSegment)
	}
	if rt.CarFingerprint != "SUBARU_OUTBACK" || rt.GitBranch != "main" || rt.Version != "0.9.8" {
		t.Fatalf("unexpected route metadata: %+v", rt)
	}
	if rt.StartLat == nil || *rt.StartLat != 59.4370 || rt.EndLat == nil || *rt.EndLat != 59.4400 {
		t.Fatalf("unexpected route coords: start=%v end=%v", rt.StartLat, rt.EndLat)
	}
	if rt.DistanceMeters < 320 || rt.DistanceMeters > 350 {
		t.Fatalf("expected ~333m total route distance, got %f", rt.DistanceMeters)
	}
	if rt.StartTime == nil || !rt.StartTime.Equal(baseTime) {
		t.Fatalf("expected startTime=%v, got %v", baseTime, rt.StartTime)
	}
	if rt.EndTime == nil || !rt.EndTime.Equal(baseTime.Add(119*time.Second)) {
		t.Fatalf("expected endTime=%v, got %v", baseTime.Add(119*time.Second), rt.EndTime)
	}

	// Verify device metadata and last_location updated (preserving newest timestamp despite out-of-order segments).
	dev, err := store.GetDevice(ctx, dongleID)
	if err != nil {
		t.Fatal(err)
	}
	if dev.DeviceType != "tizi" || dev.OpenpilotVer != "0.9.8" {
		t.Fatalf("unexpected device metadata: %+v", dev)
	}
	var lastLoc DeviceLocation
	if err := json.Unmarshal(dev.LastLocation, &lastLoc); err != nil {
		t.Fatalf("expected valid device LastLocation, got %q err=%v", string(dev.LastLocation), err)
	}
	if lastLoc.Lat != 59.4400 || lastLoc.Lng != 24.7536 || lastLoc.Time != baseTime.Add(119*time.Second).UnixMilli() {
		t.Fatalf("expected newest seg1 LastLocation (59.4400), got %+v", lastLoc)
	}

	// Process bootlog job.
	bootFile := "2024-02-05--16-20-00.zst"
	bootKey, _ := storage.BootlogKey(dongleID, bootFile)
	bootRaw := encodeEvents(t, func(ev cereal.Event) error {
		b, err := ev.NewBoot()
		if err != nil {
			return err
		}
		if err := b.SetLaunchLog("boot ok"); err != nil {
			return err
		}
		cmds, err := b.NewCommands()
		if err != nil {
			return err
		}
		return setMapEntries(b.Segment(), cmds, map[string][]byte{
			"log": []byte("logs end at Mon 2024-02-05 16:20:00 UTC."),
		})
	})
	bootComp := compressZstd(t, bootRaw)
	_ = objects.Put(ctx, bootKey, bytes.NewReader(bootComp), int64(len(bootComp)), "application/octet-stream")
	_, _ = store.CreateDeviceLog(ctx, &db.DeviceLog{DongleID: dongleID, Kind: "boot", RawKey: bootKey})

	bootPayload, _ := json.Marshal(SegmentJobPayload{DongleID: dongleID, Key: bootKey, Filename: bootFile})
	if err := worker.process(ctx, &db.IngestJob{Kind: "bootlog", Payload: bootPayload}); err != nil {
		t.Fatalf("process bootlog failed: %v", err)
	}

	derivedBootKey, _ := storage.BootlogDerivedKey(dongleID, bootFile)
	bootObj, err := objects.Get(ctx, derivedBootKey, "")
	if err != nil {
		t.Fatalf("missing derived bootlog %s: %v", derivedBootKey, err)
	}
	bootText, _ := io.ReadAll(bootObj.Body)
	_ = bootObj.Body.Close()
	if !bytes.Contains(bootText, []byte("boot ok")) {
		t.Fatalf("unexpected bootlog unlog text: %q", string(bootText))
	}

	logs, err := store.ListDeviceLogs(ctx, dongleID, "boot", 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 bootlog row, got %d err=%v", len(logs), err)
	}
	if logs[0].UnlogKey == nil || *logs[0].UnlogKey != derivedBootKey {
		t.Fatalf("expected UnlogKey=%q, got %v", derivedBootKey, logs[0].UnlogKey)
	}
	wantRecorded := time.Date(2024, 2, 5, 16, 20, 0, 0, time.UTC)
	if logs[0].RecordedAt == nil || !logs[0].RecordedAt.Equal(wantRecorded) {
		t.Fatalf("expected RecordedAt=%v, got %v", wantRecorded, logs[0].RecordedAt)
	}
}
