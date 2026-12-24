package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"testing"
	"time"

	"capnproto.org/go/capnp/v3"
	"github.com/klauspost/compress/zstd"

	"github.com/martinl/connect-backend/internal/cereal"
)

func encodeEvents(t *testing.T, builders ...func(cereal.Event) error) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := capnp.NewEncoder(&buf)
	for i, fn := range builders {
		msg, seg := capnp.NewSingleSegmentMessage(nil)
		ev, err := cereal.NewRootEvent(seg)
		if err != nil {
			t.Fatalf("event %d: NewRootEvent: %v", i, err)
		}
		if err := fn(ev); err != nil {
			t.Fatalf("event %d: build: %v", i, err)
		}
		if err := enc.Encode(msg); err != nil {
			t.Fatalf("event %d: encode: %v", i, err)
		}
	}
	return buf.Bytes()
}

func makeTestJPEG(t *testing.T, w, h int, c color.RGBA) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85}); err != nil {
		t.Fatalf("encode test jpeg: %v", err)
	}
	return buf.Bytes()
}

func compressZstd(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseQLogGPSAndMetadata(t *testing.T) {
	const onroadNS uint64 = 1_000_000_000_000
	t0 := time.Date(2024, 2, 5, 16, 22, 28, 0, time.UTC).UnixMilli()
	thumb := makeTestJPEG(t, 160, 120, color.RGBA{R: 255, G: 0, B: 0, A: 255})

	raw := encodeEvents(t,
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS)
			id, err := ev.NewInitData()
			if err != nil {
				return err
			}
			id.SetDeviceType(cereal.InitData_DeviceType_tizi)
			_ = id.SetVersion("0.9.8")
			_ = id.SetGitBranch("release3")
			_ = id.SetGitCommit("abcdef1234567890")
			return id.SetGitRemote("https://github.com/commaai/openpilot.git")
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 100_000_000)
			cp, err := ev.NewCarParams()
			if err != nil {
				return err
			}
			return cp.SetCarFingerprint("TOYOTA_COROLLA_TSS2")
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 200_000_000)
			ds, err := ev.NewDeviceState()
			if err != nil {
				return err
			}
			ds.SetStarted(true)
			ds.SetStartedMonoTime(onroadNS)
			return nil
		},
		// No-fix GPS reading should not set HasGPS or distance, only fallback start/end time.
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 500_000_000)
			gps, err := ev.NewGpsLocationExternal()
			if err != nil {
				return err
			}
			gps.SetFlags(0)
			gps.SetHasFix(false)
			gps.SetLatitude(0)
			gps.SetLongitude(0)
			gps.SetUnixTimestampMillis(t0)
			return nil
		},
		// NaN coordinate must be rejected safely.
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 750_000_000)
			gps, err := ev.NewGpsLocationExternal()
			if err != nil {
				return err
			}
			gps.SetHasFix(true)
			gps.SetLatitude(math.NaN())
			gps.SetLongitude(24.7536)
			gps.SetUnixTimestampMillis(t0 + 250)
			return nil
		},
		// First valid fix (via flags%2 == 1).
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 1_000_000_000)
			gps, err := ev.NewGpsLocationExternal()
			if err != nil {
				return err
			}
			gps.SetFlags(1)
			gps.SetLatitude(59.4370)
			gps.SetLongitude(24.7536)
			gps.SetSpeed(10.0)
			gps.SetUnixTimestampMillis(t0 + 1000)
			return nil
		},
		// Second valid fix (via HasFix() == true) 10s later.
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 11_000_000_000)
			gps, err := ev.NewGpsLocation()
			if err != nil {
				return err
			}
			gps.SetHasFix(true)
			gps.SetLatitude(59.4380)
			gps.SetLongitude(24.7536)
			gps.SetSpeed(12.5)
			gps.SetUnixTimestampMillis(t0 + 11000)
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 12_000_000_000)
			th, err := ev.NewThumbnail()
			if err != nil {
				return err
			}
			return th.SetThumbnail(thumb)
		},
	)

	res, err := ParseQLog(raw, 0)
	if err != nil {
		t.Fatalf("ParseQLog failed: %v", err)
	}
	if res.ReadableMessages != 8 {
		t.Fatalf("expected 8 messages, got %d", res.ReadableMessages)
	}
	if !res.HasGPS {
		t.Fatal("expected HasGPS=true")
	}
	if res.CarFingerprint != "TOYOTA_COROLLA_TSS2" || res.GitBranch != "release3" ||
		res.GitCommit != "abcdef1234567890" || res.Version != "0.9.8" || res.DeviceType != "tizi" {
		t.Fatalf("unexpected metadata: %+v", res)
	}
	if res.StartTime == nil || res.StartTime.UnixMilli() != t0+1000 {
		t.Fatalf("expected first fix startTime=%d, got %v", t0+1000, res.StartTime)
	}
	if res.EndTime == nil || res.EndTime.UnixMilli() != t0+11000 {
		t.Fatalf("expected endTime=%d, got %v", t0+11000, res.EndTime)
	}
	if len(res.Coords) != 1 {
		t.Fatalf("expected 1 coord point, got %d", len(res.Coords))
	}
	if res.Coords[0].T != 11 || res.Coords[0].Speed != 12.5 {
		t.Fatalf("unexpected coord[0]: %+v", res.Coords[0])
	}
	if res.DistanceMeters < 100 || res.DistanceMeters > 120 {
		t.Fatalf("expected ~111m distance, got %f", res.DistanceMeters)
	}
	if len(res.Thumbnails) != 1 {
		t.Fatalf("expected 1 thumbnail, got %d", len(res.Thumbnails))
	}

	// Verify coords.json field names match frontend expectations.
	b, err := json.Marshal(res.Coords)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"t", "lat", "lng", "speed", "dist"} {
		if _, ok := decoded[0][k]; !ok {
			t.Fatalf("missing key %q in coords.json: %s", k, string(b))
		}
	}
}

func TestParseQLogStateTransitionsAndBookmarks(t *testing.T) {
	const onroadNS uint64 = 1_000_000_000_000

	raw := encodeEvents(t,
		// 1. Bookmark arriving 120ms into route BEFORE the first DeviceState frame.
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 120_000_000)
			_, err := ev.NewUserBookmark()
			return err
		},
		// 2. DeviceState frame arriving at +500ms reporting startedMonoTime = onroadNS.
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 500_000_000)
			ds, err := ev.NewDeviceState()
			if err != nil {
				return err
			}
			ds.SetStarted(true)
			ds.SetStartedMonoTime(onroadNS)
			return nil
		},
		// 3. Enabled state at +5s, repeated at +6s (should collapse into one event with end_route_offset_millis=6000).
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 5_000_000_000)
			ss, err := ev.NewSelfdriveState()
			if err != nil {
				return err
			}
			ss.SetEnabled(true)
			ss.SetEngageable(true)
			ss.SetAlertStatus(cereal.SelfdriveState_AlertStatus_normal)
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 6_000_000_000)
			ss, err := ev.NewSelfdriveState()
			if err != nil {
				return err
			}
			ss.SetEnabled(true)
			ss.SetEngageable(true)
			ss.SetAlertStatus(cereal.SelfdriveState_AlertStatus_normal)
			return nil
		},
		// 4. Alert escalation when alertSize != none && !engageable.
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 8_000_000_000)
			ss, err := ev.NewSelfdriveState()
			if err != nil {
				return err
			}
			ss.SetEnabled(false)
			ss.SetEngageable(false)
			ss.SetAlertStatus(cereal.SelfdriveState_AlertStatus_normal)
			ss.SetAlertSize(cereal.SelfdriveState_AlertSize_mid)
			return nil
		},
		// 5. BookmarkButton followed 15ms later by UserBookmark (should dedupe).
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 12_500_000_000)
			_, err := ev.NewBookmarkButton()
			return err
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 12_515_000_000)
			_, err := ev.NewUserBookmark()
			return err
		},
		// 6. Standalone BookmarkButton at +30s.
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(onroadNS + 30_000_000_000)
			_, err := ev.NewBookmarkButton()
			return err
		},
	)

	res, err := ParseQLog(raw, 0)
	if err != nil {
		t.Fatalf("ParseQLog failed: %v", err)
	}
	if len(res.Events) != 5 {
		t.Fatalf("expected 5 events, got %d: %+v", len(res.Events), res.Events)
	}

	want := []struct {
		typ    string
		offset uint64
	}{
		{"user_bookmark", 120},
		{"state", 5000},
		{"state", 8000},
		{"user_bookmark", 12515},
		{"user_bookmark", 30000},
	}
	for i, w := range want {
		if res.Events[i].Type != w.typ || res.Events[i].RouteOffsetMillis != w.offset {
			t.Fatalf("event[%d]: got (%s, %d), want (%s, %d)", i, res.Events[i].Type, res.Events[i].RouteOffsetMillis, w.typ, w.offset)
		}
	}

	firstState := res.Events[1].Data
	if firstState["state"] != "enabled" || firstState["enabled"] != true || firstState["alertStatus"] != 0 {
		t.Fatalf("unexpected first state data: %+v", firstState)
	}
	if firstState["end_route_offset_millis"] != uint64(8000) {
		t.Fatalf("expected end_route_offset_millis=8000, got %v", firstState["end_route_offset_millis"])
	}

	secondState := res.Events[2].Data
	if secondState["state"] != "disabled" || secondState["enabled"] != false || secondState["alertStatus"] != 1 {
		t.Fatalf("expected escalated alertStatus=1, got %+v", secondState)
	}
}

func TestBuildSpriteJPEG(t *testing.T) {
	if out, err := BuildSpriteJPEG(nil); err != nil || out != nil {
		t.Fatalf("expected (nil, nil) for empty input, got len=%d err=%v", len(out), err)
	}
	if out, err := BuildSpriteJPEG([][]byte{[]byte("not-a-jpeg"), {}}); err != nil || out != nil {
		t.Fatalf("expected (nil, nil) for corrupt input, got len=%d err=%v", len(out), err)
	}

	thumbs := [][]byte{
		makeTestJPEG(t, 160, 120, color.RGBA{R: 255, A: 255}),
		[]byte("corrupt"),
		makeTestJPEG(t, 320, 200, color.RGBA{G: 255, A: 255}),
		makeTestJPEG(t, 64, 40, color.RGBA{B: 255, A: 255}),
	}
	sprite, err := BuildSpriteJPEG(thumbs)
	if err != nil {
		t.Fatalf("BuildSpriteJPEG failed: %v", err)
	}
	img, err := jpeg.Decode(bytes.NewReader(sprite))
	if err != nil {
		t.Fatalf("decode sprite failed: %v", err)
	}
	b := img.Bounds()
	if b.Dx() != 3*spriteTileWidth || b.Dy() != spriteTileHeight {
		t.Fatalf("expected %dx%d sprite, got %dx%d", 3*spriteTileWidth, spriteTileHeight, b.Dx(), b.Dy())
	}
}

func TestParseQLogEmptyAndTruncatedZstd(t *testing.T) {
	if _, err := ParseQLog(nil, 0); !errors.Is(err, ErrEmptyLog) {
		t.Fatalf("expected ErrEmptyLog for nil data, got %v", err)
	}
	if _, err := ParseQLog([]byte("not capnp"), 0); !errors.Is(err, ErrEmptyLog) {
		t.Fatalf("expected ErrEmptyLog for garbage data, got %v", err)
	}

	// Empty payload must marshal coords/events as [] not null.
	emptyRes, err := ParseQLog(encodeEvents(t, func(ev cereal.Event) error {
		ev.SetLogMonoTime(123)
		_, err := ev.NewDeviceState()
		return err
	}), 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cb, _ := json.Marshal(emptyRes.Coords)
	eb, _ := json.Marshal(emptyRes.Events)
	if string(cb) != "[]" || string(eb) != "[]" {
		t.Fatalf("expected empty JSON arrays, got coords=%s events=%s", string(cb), string(eb))
	}

	// Truncated zstd stream should recover partial decoded bytes via DecompressBoundedPartial.
	raw := encodeEvents(t, func(ev cereal.Event) error {
		ev.SetLogMonoTime(100)
		cp, err := ev.NewCarParams()
		if err != nil {
			return err
		}
		return cp.SetCarFingerprint("HONDA_CIVIC")
	})
	compressed := compressZstd(t, append(raw, bytes.Repeat([]byte{0}, 4096)...))
	trunc := compressed[:len(compressed)-3]
	decoded, truncated, err := DecompressBoundedPartial(bytes.NewReader(trunc), "qlog.zst", DefaultMaxDecompressedBytes)
	if err != nil {
		t.Fatalf("expected partial recovery, got err=%v", err)
	}
	if !truncated {
		t.Fatal("expected truncated=true")
	}
	if len(decoded) > 0 {
		if parsed, err := ParseQLog(decoded, 0); err == nil && parsed.CarFingerprint != "HONDA_CIVIC" {
			t.Fatalf("unexpected recovered fingerprint %q", parsed.CarFingerprint)
		}
	}
}
