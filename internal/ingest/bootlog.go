package ingest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"time"

	"capnproto.org/go/capnp/v3"

	"github.com/martinl/connect-backend/internal/cereal"
)

var (
	bootEndDateRe = regexp.MustCompile(`end at \w+ (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \w+\.`)
	minValidYear  = 2018
)

// BootlogResult holds the decoded text representation and metadata from a bootlog.
type BootlogResult struct {
	UnlogText        []byte
	RecordedAt       *time.Time
	DeviceType       string
	Version          string
	ReadableMessages int
}

// ParseBootlog decodes a decompressed bootlog Cap'n Proto stream into readable text
// and extracts the recording timestamp when available.
func ParseBootlog(data []byte) (*BootlogResult, error) {
	if len(data) == 0 {
		return nil, ErrEmptyLog
	}

	dec := capnp.NewDecoder(bytes.NewReader(data))
	dec.MaxMessageSize = maxCapnpMsgSize

	var (
		out          bytes.Buffer
		res          BootlogResult
		fallbackTime *time.Time
	)

	for {
		msg, err := dec.Decode()
		if err != nil {
			if res.ReadableMessages > 0 || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return nil, ErrEmptyLog
		}

		ev, err := cereal.ReadRootEvent(msg)
		if err != nil {
			continue
		}
		res.ReadableMessages++

		switch ev.Which() {
		case cereal.Event_Which_boot:
			boot, err := ev.Boot()
			if err != nil {
				continue
			}
			if boot.HasLaunchLog() {
				if launchLog, err := boot.LaunchLog(); err == nil && launchLog != "" {
					fmt.Fprintf(&out, "=== launchLog ===\n%s\n", launchLog)
				}
			}
			if boot.HasPstore() {
				if pstore, err := boot.Pstore(); err == nil {
					writeMapSection(&out, "pstore", pstore, nil)
				}
			}
			if boot.HasCommands() {
				if cmds, err := boot.Commands(); err == nil {
					writeMapSection(&out, "commands", cmds, func(val []byte) {
						if res.RecordedAt != nil {
							return
						}
						if m := bootEndDateRe.FindSubmatch(val); m != nil {
							if t, err := time.Parse("2006-01-02 15:04:05", string(m[1])); err == nil {
								utc := t.UTC()
								res.RecordedAt = &utc
							}
						}
					})
				}
			}
			if fallbackTime == nil {
				fallbackTime = validWallTime(boot.WallTimeNanos())
			}

		case cereal.Event_Which_initData:
			initData, err := ev.InitData()
			if err != nil {
				continue
			}
			if dt := formatDeviceType(initData.DeviceType()); dt != "" {
				res.DeviceType = dt
			}
			if v, err := initData.Version(); err == nil && v != "" {
				res.Version = v
			}
			if fallbackTime == nil {
				fallbackTime = validWallTime(initData.WallTimeNanos())
			}
		}
	}

	if res.ReadableMessages == 0 {
		return nil, ErrEmptyLog
	}
	if res.RecordedAt == nil && fallbackTime != nil {
		res.RecordedAt = fallbackTime
	}
	res.UnlogText = out.Bytes()
	return &res, nil
}

func writeMapSection(out *bytes.Buffer, section string, m cereal.Map, inspect func([]byte)) {
	entries, err := m.Entries()
	if err != nil || entries.Len() == 0 {
		return
	}
	fmt.Fprintf(out, "=== %s ===\n", section)
	for i := 0; i < entries.Len(); i++ {
		entry := entries.At(i)
		var key string
		if kp, err := entry.Key(); err == nil {
			key = kp.Text()
		}
		var val []byte
		if vp, err := entry.Value(); err == nil {
			val = vp.Data()
		}
		if inspect != nil && len(val) > 0 {
			inspect(val)
		}
		fmt.Fprintf(out, "--- %s ---\n%s\n", key, string(val))
	}
}

func validWallTime(nanos uint64) *time.Time {
	if nanos == 0 || nanos > math.MaxInt64 {
		return nil
	}
	t := time.Unix(0, int64(nanos)).UTC()
	if t.Year() < minValidYear {
		return nil
	}
	return &t
}
