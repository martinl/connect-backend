package ingest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"

	"capnproto.org/go/capnp/v3"

	"github.com/martinl/connect-backend/internal/cereal"
)

const (
	// DefaultInspectLimit is the default number of matching events returned per page.
	DefaultInspectLimit = 100
	// MaxInspectLimit caps how many matching events can be returned in a single call.
	MaxInspectLimit = 500
	// maxInspectTextBytes caps each rendered Cap'n Proto event string to prevent huge responses.
	maxInspectTextBytes = 64 * 1024
)

// InspectedEvent represents a single decoded Cap'n Proto Event entry.
type InspectedEvent struct {
	Index       int    `json:"index"`
	Type        string `json:"type"`
	LogMonoTime uint64 `json:"log_mono_time"`
	Valid       bool   `json:"valid"`
	Text        string `json:"text"`
}

// QLogInspectResult holds summary counts and an optional paginated slice of events.
type QLogInspectResult struct {
	TotalMessages int              `json:"total_messages"`
	EventTypes    []string         `json:"event_types"`
	EventCounts   map[string]int   `json:"event_counts"`
	SelectedEvent string           `json:"selected_event,omitempty"`
	MatchedCount  int              `json:"matched_count"`
	Limit         int              `json:"limit"`
	Offset        int              `json:"offset"`
	Events        []InspectedEvent `json:"events"`
}

// InspectQLog decodes a decompressed qlog stream, counts every event type, and
// optionally returns a paginated slice of rendered text entries matching eventFilter.
func InspectQLog(data []byte, eventFilter string, limit, offset int) (*QLogInspectResult, error) {
	if limit <= 0 {
		limit = DefaultInspectLimit
	}
	if limit > MaxInspectLimit {
		limit = MaxInspectLimit
	}
	if offset < 0 {
		offset = 0
	}

	res := &QLogInspectResult{
		EventTypes:    make([]string, 0),
		EventCounts:   make(map[string]int),
		SelectedEvent: eventFilter,
		Limit:         limit,
		Offset:        offset,
		Events:        make([]InspectedEvent, 0),
	}
	if len(data) == 0 {
		return nil, ErrEmptyLog
	}

	dec := capnp.NewDecoder(bytes.NewReader(data))
	dec.MaxMessageSize = maxCapnpMsgSize

	msgIdx := 0
	for {
		msg, err := dec.Decode()
		if err != nil {
			if res.TotalMessages > 0 || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return nil, ErrEmptyLog
		}

		ev, err := cereal.ReadRootEvent(msg)
		if err != nil {
			continue
		}

		typeName := ev.Which().String()
		if typeName == "" {
			typeName = fmt.Sprintf("unknown(%d)", ev.Which())
		}
		res.TotalMessages++
		res.EventCounts[typeName]++

		if eventFilter != "" && typeName == eventFilter {
			res.MatchedCount++
			if res.MatchedCount > offset && len(res.Events) < limit {
				txt := renderInspectedEvent(ev)
				res.Events = append(res.Events, InspectedEvent{
					Index:       msgIdx,
					Type:        typeName,
					LogMonoTime: ev.LogMonoTime(),
					Valid:       ev.Valid(),
					Text:        txt,
				})
			}
		}
		msgIdx++
	}

	if res.TotalMessages == 0 {
		return nil, ErrEmptyLog
	}

	res.EventTypes = make([]string, 0, len(res.EventCounts))
	for k := range res.EventCounts {
		res.EventTypes = append(res.EventTypes, k)
	}
	sort.Strings(res.EventTypes)
	return res, nil
}

func renderInspectedEvent(ev cereal.Event) string {
	which := ev.Which()
	if which == cereal.Event_Which_thumbnail {
		rawLen := 0
		if th, err := ev.Thumbnail(); err == nil {
			if raw, err := th.Thumbnail(); err == nil {
				rawLen = len(raw)
			}
		}
		return fmt.Sprintf("(logMonoTime = %d, valid = %t, thumbnail = (%d bytes))", ev.LogMonoTime(), ev.Valid(), rawLen)
	}
	// Prefer Cap'n Proto text.Marshal when schema registry entries are present.
	if txt := ev.String(); txt != "" {
		if len(txt) > maxInspectTextBytes {
			return txt[:maxInspectTextBytes] + "... (truncated)"
		}
		return txt
	}
	// Fallback structured formatter (capnpc-go v3 does not auto-register schemas in DefaultRegistry).
	txt := formatEventFallback(ev)
	if len(txt) > maxInspectTextBytes {
		return txt[:maxInspectTextBytes] + "... (truncated)"
	}
	return txt
}

func formatEventFallback(ev cereal.Event) string {
	mono := ev.LogMonoTime()
	valid := ev.Valid()
	switch ev.Which() {
	case cereal.Event_Which_initData:
		if id, err := ev.InitData(); err == nil {
			ver, _ := id.Version()
			branch, _ := id.GitBranch()
			commit, _ := id.GitCommit()
			remote, _ := id.GitRemote()
			dongle, _ := id.DongleId()
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, initData = (dongleId = %q, deviceType = %s, version = %q, gitBranch = %q, gitCommit = %q, gitRemote = %q, dirty = %t, passive = %t))",
				mono, valid, dongle, id.DeviceType(), ver, branch, commit, remote, id.Dirty(), id.Passive())
		}
	case cereal.Event_Which_deviceState:
		if ds, err := ev.DeviceState(); err == nil {
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, deviceState = (started = %t, startedMonoTime = %d, freeSpacePercent = %.2f, memoryUsagePercent = %d, thermalStatus = %s, networkType = %s, maxTempC = %.1f))",
				mono, valid, ds.Started(), ds.StartedMonoTime(), ds.FreeSpacePercent(), ds.MemoryUsagePercent(), ds.ThermalStatus(), ds.NetworkType(), ds.MaxTempC())
		}
	case cereal.Event_Which_carParams:
		if cp, err := ev.CarParams(); err == nil {
			fp, _ := cp.CarFingerprint()
			brand, _ := cp.Brand()
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, carParams = (brand = %q, carFingerprint = %q, openpilotLongitudinalControl = %t, pcmCruise = %t, dashcamOnly = %t, passive = %t))",
				mono, valid, brand, fp, cp.OpenpilotLongitudinalControl(), cp.PcmCruise(), cp.DashcamOnly(), cp.Passive())
		}
	case cereal.Event_Which_selfdriveState:
		if ss, err := ev.SelfdriveState(); err == nil {
			t1, _ := ss.AlertText1()
			t2, _ := ss.AlertText2()
			at, _ := ss.AlertType()
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, selfdriveState = (state = %s, enabled = %t, active = %t, engageable = %t, alertStatus = %s, alertSize = %s, alertType = %q, alertText1 = %q, alertText2 = %q))",
				mono, valid, ss.State(), ss.Enabled(), ss.Active(), ss.Engageable(), ss.AlertStatus(), ss.AlertSize(), at, t1, t2)
		}
	case cereal.Event_Which_gpsLocation, cereal.Event_Which_gpsLocationExternal:
		var gps cereal.GpsLocationData
		var err error
		if ev.Which() == cereal.Event_Which_gpsLocationExternal {
			gps, err = ev.GpsLocationExternal()
		} else {
			gps, err = ev.GpsLocation()
		}
		if err == nil {
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, %s = (lat = %.6f, lng = %.6f, alt = %.2f, speed = %.2f, bearingDeg = %.1f, horizontalAccuracy = %.2f, flags = %d, hasFix = %t, unixTimestampMillis = %d))",
				mono, valid, ev.Which(), gps.Latitude(), gps.Longitude(), gps.Altitude(), gps.Speed(), gps.BearingDeg(), gps.HorizontalAccuracy(), gps.Flags(), gps.HasFix(), gps.UnixTimestampMillis())
		}
	case cereal.Event_Which_logMessage:
		if msg, err := ev.LogMessage(); err == nil {
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, logMessage = %q)", mono, valid, msg)
		}
	case cereal.Event_Which_errorLogMessage:
		if msg, err := ev.ErrorLogMessage(); err == nil {
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, errorLogMessage = %q)", mono, valid, msg)
		}
	case cereal.Event_Which_sentinel:
		if s, err := ev.Sentinel(); err == nil {
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, sentinel = (type = %s, signal = %d))", mono, valid, s.Type(), s.Signal())
		}
	case cereal.Event_Which_can:
		if list, err := ev.Can(); err == nil {
			return fmt.Sprintf("(logMonoTime = %d, valid = %t, can = (%d frames))", mono, valid, list.Len())
		}
	case cereal.Event_Which_userBookmark, cereal.Event_Which_bookmarkButton:
		return fmt.Sprintf("(logMonoTime = %d, valid = %t, %s = ())", mono, valid, ev.Which())
	}
	return fmt.Sprintf("(logMonoTime = %d, valid = %t, %s = <capnp struct>)", mono, valid, ev.Which())
}
