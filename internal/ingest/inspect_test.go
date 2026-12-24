package ingest

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/martinl/connect-backend/internal/cereal"
)

func TestInspectQLogSummaryAndPagination(t *testing.T) {
	thumbBytes := bytes.Repeat([]byte{0xFF, 0xD8, 0xAA, 0xBB}, 256)
	raw := encodeEvents(t,
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(100)
			ds, err := ev.NewDeviceState()
			if err != nil {
				return err
			}
			ds.SetStarted(true)
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(200)
			cp, err := ev.NewCarParams()
			if err != nil {
				return err
			}
			return cp.SetCarFingerprint("TOYOTA_COROLLA_TSS2")
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(300)
			ds, err := ev.NewDeviceState()
			if err != nil {
				return err
			}
			ds.SetStarted(false)
			return nil
		},
		func(ev cereal.Event) error {
			ev.SetLogMonoTime(400)
			th, err := ev.NewThumbnail()
			if err != nil {
				return err
			}
			return th.SetThumbnail(thumbBytes)
		},
	)

	// Summary mode (no event filter).
	summary, err := InspectQLog(raw, "", 0, -5)
	if err != nil {
		t.Fatalf("InspectQLog summary failed: %v", err)
	}
	if summary.TotalMessages != 4 {
		t.Fatalf("expected 4 messages, got %d", summary.TotalMessages)
	}
	if summary.Limit != DefaultInspectLimit || summary.Offset != 0 {
		t.Fatalf("expected normalized limit=%d offset=0, got %d/%d", DefaultInspectLimit, summary.Limit, summary.Offset)
	}
	if strings.Join(summary.EventTypes, ",") != "carParams,deviceState,thumbnail" {
		t.Fatalf("unexpected event_types: %v", summary.EventTypes)
	}
	if summary.EventCounts["deviceState"] != 2 || summary.EventCounts["carParams"] != 1 || summary.EventCounts["thumbnail"] != 1 {
		t.Fatalf("unexpected event_counts: %v", summary.EventCounts)
	}
	if len(summary.Events) != 0 {
		t.Fatalf("expected empty events in summary mode, got %d", len(summary.Events))
	}

	// Filtered + paginated mode.
	page, err := InspectQLog(raw, "deviceState", 1, 1)
	if err != nil {
		t.Fatalf("InspectQLog filtered failed: %v", err)
	}
	if page.MatchedCount != 2 || len(page.Events) != 1 {
		t.Fatalf("expected matched=2 len=1, got matched=%d len=%d", page.MatchedCount, len(page.Events))
	}
	if page.Events[0].Index != 2 || page.Events[0].LogMonoTime != 300 || page.Events[0].Type != "deviceState" {
		t.Fatalf("unexpected event[0]: %+v", page.Events[0])
	}
	if page.Events[0].Text == "" {
		t.Fatal("expected non-empty rendered Cap'n Proto text")
	}

	// Thumbnail must be summarized rather than dumping raw bytes.
	thRes, err := InspectQLog(raw, "thumbnail", 9999, 0)
	if err != nil {
		t.Fatalf("InspectQLog thumbnail failed: %v", err)
	}
	if thRes.Limit != MaxInspectLimit {
		t.Fatalf("expected clamped limit=%d, got %d", MaxInspectLimit, thRes.Limit)
	}
	if !strings.Contains(thRes.Events[0].Text, "1024 bytes") {
		t.Fatalf("expected summarized thumbnail byte count, got %q", thRes.Events[0].Text)
	}
}

func TestInspectQLogEmptyAndCorrupt(t *testing.T) {
	if _, err := InspectQLog(nil, "", 10, 0); !errors.Is(err, ErrEmptyLog) {
		t.Fatalf("expected ErrEmptyLog for nil, got %v", err)
	}
	if _, err := InspectQLog([]byte("garbage"), "", 10, 0); !errors.Is(err, ErrEmptyLog) {
		t.Fatalf("expected ErrEmptyLog for garbage, got %v", err)
	}
}
