package ingest

import (
	"bytes"
	"errors"
	"io"
	"math"
	"sort"
	"time"

	"capnproto.org/go/capnp/v3"

	"github.com/martinl/connect-backend/internal/cereal"
)

// ErrEmptyLog is returned when a decompressed log contains no readable Cap'n Proto messages.
var ErrEmptyLog = errors.New("log contained no readable messages")

const (
	bookmarkDedupNS uint64 = 500_000_000
	segmentDurNS    uint64 = 60_000_000_000
	maxCapnpMsgSize uint64 = 64 << 20
)

// CoordPoint matches the legacy coords.json entry format consumed by openpilot-frontend.
type CoordPoint struct {
	T     uint64  `json:"t"`
	Lat   float64 `json:"lat"`
	Lng   float64 `json:"lng"`
	Speed float32 `json:"speed"`
	Dist  float64 `json:"dist"`
}

// RouteEvent matches the legacy events.json entry format consumed by openpilot-frontend.
type RouteEvent struct {
	Type              string         `json:"type"`
	Time              uint64         `json:"time"`
	RouteOffsetMillis uint64         `json:"route_offset_millis"`
	Data              map[string]any `json:"data"`
}

// DeviceLocation matches the OpenAPI DeviceLocation schema for devices.last_location.
type DeviceLocation struct {
	Lat      float64 `json:"lat"`
	Lng      float64 `json:"lng"`
	Time     int64   `json:"time"`
	Accuracy float64 `json:"accuracy"`
	Speed    float64 `json:"speed"`
	Bearing  float64 `json:"bearing"`
}

// QLogResult holds all metadata and derived assets extracted from a single segment qlog.
type QLogResult struct {
	ReadableMessages int
	Coords           []CoordPoint
	Events           []RouteEvent
	Thumbnails       [][]byte
	HasGPS           bool
	StartTime        *time.Time
	EndTime          *time.Time
	StartLat         *float64
	StartLng         *float64
	EndLat           *float64
	EndLng           *float64
	LastLocation     *DeviceLocation
	DistanceMeters   float64
	CarFingerprint   string
	GitBranch        string
	GitCommit        string
	GitRemote        string
	Version          string
	DeviceType       string
}

type pendingCoord struct {
	monoTime uint64
	lat      float64
	lng      float64
	speed    float32
	dist     float64
}

type pendingState struct {
	monoTime    uint64
	enabled     bool
	alertStatus int
}

// ParseQLog decodes a decompressed qlog Cap'n Proto stream for the given segment number.
func ParseQLog(data []byte, segmentNum int) (*QLogResult, error) {
	res := &QLogResult{
		Coords: make([]CoordPoint, 0),
		Events: make([]RouteEvent, 0),
	}
	if len(data) == 0 {
		return nil, ErrEmptyLog
	}

	dec := capnp.NewDecoder(bytes.NewReader(data))
	dec.MaxMessageSize = maxCapnpMsgSize

	var (
		firstMonoTime   *uint64
		onroadMonoTime  *uint64
		lastLat         *float64
		lastLng         *float64
		gpsSeen         bool
		pendingCoords   []pendingCoord
		pendingStates   []pendingState
		userBookmarks   []uint64
		bookmarkButtons []uint64
	)

	for {
		msg, err := dec.Decode()
		if err != nil {
			// Stop cleanly at EOF or truncated trailing bytes.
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

		logMono := ev.LogMonoTime()
		if firstMonoTime == nil {
			v := logMono
			firstMonoTime = &v
		}

		switch ev.Which() {
		case cereal.Event_Which_deviceState:
			ds, err := ev.DeviceState()
			if err == nil && ds.Started() {
				v := ds.StartedMonoTime()
				onroadMonoTime = &v
			}

		case cereal.Event_Which_gpsLocationExternal, cereal.Event_Which_gpsLocation:
			var gps cereal.GpsLocationData
			if ev.Which() == cereal.Event_Which_gpsLocationExternal {
				gps, err = ev.GpsLocationExternal()
			} else {
				gps, err = ev.GpsLocation()
			}
			if err != nil {
				continue
			}

			gpsTS := gps.UnixTimestampMillis()
			if (gps.Flags()%2 == 1) || gps.HasFix() {
				lat := gps.Latitude()
				lng := gps.Longitude()
				if !isFinite(lat) || !isFinite(lng) {
					continue
				}
				speed := gps.Speed()
				if !isFinite(float64(speed)) {
					speed = 0
				}

				if !gpsSeen {
					gpsSeen = true
					res.HasGPS = true
					latCopy, lngCopy := lat, lng
					res.StartLat = &latCopy
					res.StartLng = &lngCopy
					if gpsTS > 0 {
						t := time.UnixMilli(gpsTS).UTC()
						res.StartTime = &t
					}
				}

				if lastLat != nil && lastLng != nil {
					meters := haversineDistance(*lastLat, *lastLng, lat, lng)
					res.DistanceMeters += meters
					pendingCoords = append(pendingCoords, pendingCoord{
						monoTime: logMono,
						lat:      lat,
						lng:      lng,
						speed:    speed,
						dist:     meters,
					})
				}

				latCopy, lngCopy := lat, lng
				lastLat = &latCopy
				lastLng = &lngCopy
				endLatCopy, endLngCopy := lat, lng
				res.EndLat = &endLatCopy
				res.EndLng = &endLngCopy

				acc := float64(gps.HorizontalAccuracy())
				if !isFinite(acc) {
					acc = 0
				}
				bearing := float64(gps.BearingDeg())
				if !isFinite(bearing) {
					bearing = 0
				}
				res.LastLocation = &DeviceLocation{
					Lat:      lat,
					Lng:      lng,
					Time:     gpsTS,
					Accuracy: acc,
					Speed:    float64(speed),
					Bearing:  bearing,
				}
			}

			if gpsTS > 0 {
				t := time.UnixMilli(gpsTS).UTC()
				if res.StartTime == nil {
					startCopy := t
					res.StartTime = &startCopy
				}
				if res.EndTime == nil || t.After(*res.EndTime) {
					endCopy := t
					res.EndTime = &endCopy
				}
			}

		case cereal.Event_Which_thumbnail:
			if len(res.Thumbnails) >= maxSpriteTiles {
				continue
			}
			th, err := ev.Thumbnail()
			if err != nil {
				continue
			}
			raw, err := th.Thumbnail()
			if err != nil || len(raw) == 0 {
				continue
			}
			// Copy out of the Cap'n Proto message buffer so the decoder message can be GC'd.
			res.Thumbnails = append(res.Thumbnails, append([]byte(nil), raw...))

		case cereal.Event_Which_carParams:
			cp, err := ev.CarParams()
			if err != nil {
				continue
			}
			if fp, err := cp.CarFingerprint(); err == nil && fp != "" {
				res.CarFingerprint = fp
			}

		case cereal.Event_Which_initData:
			initData, err := ev.InitData()
			if err != nil {
				continue
			}
			if v, err := initData.GitBranch(); err == nil && v != "" {
				res.GitBranch = v
			}
			if v, err := initData.GitCommit(); err == nil && v != "" {
				res.GitCommit = v
			}
			if v, err := initData.GitRemote(); err == nil && v != "" {
				res.GitRemote = v
			}
			if v, err := initData.Version(); err == nil && v != "" {
				res.Version = v
			}
			if dt := formatDeviceType(initData.DeviceType()); dt != "" {
				res.DeviceType = dt
			}

		case cereal.Event_Which_selfdriveState:
			ss, err := ev.SelfdriveState()
			if err != nil {
				continue
			}
			enabled := ss.Enabled()
			engageable := ss.Engageable()
			alertStatus := 0
			switch ss.AlertStatus() {
			case cereal.SelfdriveState_AlertStatus_userPrompt:
				alertStatus = 1
			case cereal.SelfdriveState_AlertStatus_critical:
				alertStatus = 2
			}
			if ss.AlertSize() != cereal.SelfdriveState_AlertSize_none && !engageable && alertStatus < 1 {
				alertStatus = 1
			}
			pendingStates = append(pendingStates, pendingState{
				monoTime:    logMono,
				enabled:     enabled,
				alertStatus: alertStatus,
			})

		case cereal.Event_Which_userBookmark:
			userBookmarks = append(userBookmarks, logMono)

		case cereal.Event_Which_bookmarkButton:
			bookmarkButtons = append(bookmarkButtons, logMono)
		}
	}

	if res.ReadableMessages == 0 {
		return nil, ErrEmptyLog
	}

	var baseMonoTime *uint64
	if onroadMonoTime != nil {
		baseMonoTime = onroadMonoTime
	} else if firstMonoTime != nil {
		var segOffset uint64
		if segmentNum > 0 {
			segOffset = uint64(segmentNum) * segmentDurNS
		}
		v := saturatingSub(*firstMonoTime, segOffset)
		baseMonoTime = &v
	}

	if baseMonoTime != nil {
		base := *baseMonoTime
		for _, pc := range pendingCoords {
			res.Coords = append(res.Coords, CoordPoint{
				T:     saturatingSub(pc.monoTime, base) / 1_000_000_000,
				Lat:   pc.lat,
				Lng:   pc.lng,
				Speed: pc.speed,
				Dist:  pc.dist,
			})
		}

		var (
			hasLastState    bool
			lastEnabled     bool
			lastAlertStatus int
			lastEventIdx    int
		)
		for _, ps := range pendingStates {
			offsetMS := saturatingSub(ps.monoTime, base) / 1_000_000
			if !hasLastState || lastEnabled != ps.enabled || lastAlertStatus != ps.alertStatus {
				if hasLastState {
					res.Events[lastEventIdx].Data["end_route_offset_millis"] = offsetMS
				}
				stateLabel := "disabled"
				if ps.enabled {
					stateLabel = "enabled"
				}
				res.Events = append(res.Events, RouteEvent{
					Type:              "state",
					Time:              ps.monoTime,
					RouteOffsetMillis: offsetMS,
					Data: map[string]any{
						"state":       stateLabel,
						"enabled":     ps.enabled,
						"alertStatus": ps.alertStatus,
					},
				})
				hasLastState = true
				lastEnabled = ps.enabled
				lastAlertStatus = ps.alertStatus
				lastEventIdx = len(res.Events) - 1
			} else {
				res.Events[lastEventIdx].Data["end_route_offset_millis"] = offsetMS
			}
		}

		mergeAndAppendBookmarks(&res.Events, userBookmarks, bookmarkButtons, base)
	}

	return res, nil
}

func mergeAndAppendBookmarks(events *[]RouteEvent, userBookmarks, bookmarkButtons []uint64, baseMonoTime uint64) {
	if len(userBookmarks) == 0 && len(bookmarkButtons) == 0 {
		return
	}

	merged := make([]uint64, 0, len(userBookmarks)+len(bookmarkButtons))
	merged = append(merged, userBookmarks...)
	for _, btnTS := range bookmarkButtons {
		dup := false
		for _, bmTS := range merged {
			if absDiff(bmTS, btnTS) <= bookmarkDedupNS {
				dup = true
				break
			}
		}
		if !dup {
			merged = append(merged, btnTS)
		}
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i] < merged[j] })

	deduped := merged[:0]
	for _, ts := range merged {
		if len(deduped) > 0 && absDiff(deduped[len(deduped)-1], ts) <= bookmarkDedupNS {
			continue
		}
		deduped = append(deduped, ts)
	}

	for _, ts := range deduped {
		*events = append(*events, RouteEvent{
			Type:              "user_bookmark",
			Time:              ts,
			RouteOffsetMillis: saturatingSub(ts, baseMonoTime) / 1_000_000,
			Data:              map[string]any{},
		})
	}

	sort.SliceStable(*events, func(i, j int) bool {
		return (*events)[i].RouteOffsetMillis < (*events)[j].RouteOffsetMillis
	})
}

func haversineDistance(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusMeters = 6371e3
	phi1 := lat1 * math.Pi / 180.0
	phi2 := lat2 * math.Pi / 180.0
	deltaPhi := (lat2 - lat1) * math.Pi / 180.0
	deltaLambda := (lon2 - lon1) * math.Pi / 180.0

	a := math.Sin(deltaPhi/2)*math.Sin(deltaPhi/2) +
		math.Cos(phi1)*math.Cos(phi2)*math.Sin(deltaLambda/2)*math.Sin(deltaLambda/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return earthRadiusMeters * c
}

func formatDeviceType(dt cereal.InitData_DeviceType) string {
	switch dt {
	case cereal.InitData_DeviceType_neo:
		return "neo"
	case cereal.InitData_DeviceType_chffrAndroid:
		return "chffrandroid"
	case cereal.InitData_DeviceType_chffrIos:
		return "chffrios"
	case cereal.InitData_DeviceType_tici:
		return "tici"
	case cereal.InitData_DeviceType_pc:
		return "pc"
	case cereal.InitData_DeviceType_tizi:
		return "tizi"
	case cereal.InitData_DeviceType_mici:
		return "mici"
	default:
		return ""
	}
}

func saturatingSub(a, b uint64) uint64 {
	if a <= b {
		return 0
	}
	return a - b
}

func absDiff(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}
