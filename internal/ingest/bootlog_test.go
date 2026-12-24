package ingest

import (
	"errors"
	"strings"
	"testing"
	"time"

	"capnproto.org/go/capnp/v3"

	"github.com/martinl/connect-backend/internal/cereal"
)

func setMapEntries(seg *capnp.Segment, m cereal.Map, kv map[string][]byte) error {
	entries, err := m.NewEntries(int32(len(kv)))
	if err != nil {
		return err
	}
	i := 0
	for k, v := range kv {
		e := entries.At(i)
		kt, err := capnp.NewText(seg, k)
		if err != nil {
			return err
		}
		if err := e.SetKey(kt.ToPtr()); err != nil {
			return err
		}
		vd, err := capnp.NewData(seg, v)
		if err != nil {
			return err
		}
		if err := e.SetValue(vd.ToPtr()); err != nil {
			return err
		}
		i++
	}
	return nil
}

func TestParseBootlogExtractsTextAndDate(t *testing.T) {
	raw := encodeEvents(t,
		func(ev cereal.Event) error {
			b, err := ev.NewBoot()
			if err != nil {
				return err
			}
			b.SetWallTimeNanos(uint64(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()))
			if err := b.SetLaunchLog("starting openpilot manager"); err != nil {
				return err
			}
			pstore, err := b.NewPstore()
			if err != nil {
				return err
			}
			if err := setMapEntries(b.Segment(), pstore, map[string][]byte{
				"console-ramoops": []byte("kernel boot ok"),
			}); err != nil {
				return err
			}
			cmds, err := b.NewCommands()
			if err != nil {
				return err
			}
			return setMapEntries(b.Segment(), cmds, map[string][]byte{
				"uptime": []byte("logs end at Tue 2024-02-05 16:22:28 UTC."),
			})
		},
		func(ev cereal.Event) error {
			id, err := ev.NewInitData()
			if err != nil {
				return err
			}
			id.SetDeviceType(cereal.InitData_DeviceType_tici)
			return id.SetVersion("0.9.7")
		},
	)

	res, err := ParseBootlog(raw)
	if err != nil {
		t.Fatalf("ParseBootlog failed: %v", err)
	}
	text := string(res.UnlogText)
	for _, substr := range []string{"starting openpilot manager", "console-ramoops", "kernel boot ok", "uptime", "2024-02-05 16:22:28"} {
		if !strings.Contains(text, substr) {
			t.Fatalf("expected unlog text to contain %q, got:\n%s", substr, text)
		}
	}
	wantTime := time.Date(2024, 2, 5, 16, 22, 28, 0, time.UTC)
	if res.RecordedAt == nil || !res.RecordedAt.Equal(wantTime) {
		t.Fatalf("expected RecordedAt=%v, got %v", wantTime, res.RecordedAt)
	}
	if res.DeviceType != "tici" || res.Version != "0.9.7" {
		t.Fatalf("unexpected device metadata: type=%q version=%q", res.DeviceType, res.Version)
	}
}

func TestParseBootlogWallTimeFallbackAndEmpty(t *testing.T) {
	if _, err := ParseBootlog(nil); !errors.Is(err, ErrEmptyLog) {
		t.Fatalf("expected ErrEmptyLog, got %v", err)
	}

	wall := time.Date(2024, 6, 15, 12, 30, 0, 0, time.UTC)
	raw := encodeEvents(t, func(ev cereal.Event) error {
		b, err := ev.NewBoot()
		if err != nil {
			return err
		}
		b.SetWallTimeNanos(uint64(wall.UnixNano()))
		return b.SetLaunchLog("no regex here")
	})

	res, err := ParseBootlog(raw)
	if err != nil {
		t.Fatalf("ParseBootlog failed: %v", err)
	}
	if res.RecordedAt == nil || !res.RecordedAt.Equal(wall) {
		t.Fatalf("expected fallback RecordedAt=%v, got %v", wall, res.RecordedAt)
	}
}
