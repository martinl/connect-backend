package db

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

type User struct {
	ID              uuid.UUID  `json:"id"`
	GitHubID        *int64     `json:"github_id,omitempty"`
	Name            string     `json:"name"`
	Email           *string    `json:"email,omitempty"`
	IsSuperuser     bool       `json:"superuser"`
	TokenValidAfter *time.Time `json:"-"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type Device struct {
	DongleID       string          `json:"dongle_id"`
	OwnerID        *uuid.UUID      `json:"owner_id,omitempty"`
	PublicKey      string          `json:"public_key"`
	IMEI           string          `json:"imei"`
	Serial         string          `json:"serial"`
	DeviceType     string          `json:"device_type"`
	Alias          string          `json:"alias"`
	UploadsAllowed bool            `json:"uploads_allowed"`
	Firehose       bool            `json:"firehose"`
	StorageBytes   int64           `json:"storage_bytes"`
	IsOnline       bool            `json:"online"`
	LastPingAt     *time.Time      `json:"last_ping_at,omitempty"`
	LastLocation   json.RawMessage `json:"last_location,omitempty"`
	SavedLocations json.RawMessage `json:"saved_locations,omitempty"`
	OpenpilotVer   string          `json:"openpilot_version"`
	CreatedAt      time.Time       `json:"created_at"`
}

type DeviceShare struct {
	DeviceDongleID string    `json:"device_dongle_id"`
	UserID         uuid.UUID `json:"user_id"`
	Role           string    `json:"role"`
	Email          string    `json:"email,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

type Route struct {
	Fullname       string     `json:"fullname"`
	DongleID       string     `json:"dongle_id"`
	RouteID        string     `json:"route_id"`
	IsPublic       bool       `json:"is_public"`
	IsPreserved    bool       `json:"is_preserved"`
	StartTime      *time.Time `json:"start_time,omitempty"`
	EndTime        *time.Time `json:"end_time,omitempty"`
	StartLat       *float64   `json:"start_lat,omitempty"`
	StartLng       *float64   `json:"start_lng,omitempty"`
	EndLat         *float64   `json:"end_lat,omitempty"`
	EndLng         *float64   `json:"end_lng,omitempty"`
	DistanceMeters float64    `json:"distance_meters"`
	MaxSegment     int        `json:"max_segment"`
	CarFingerprint string     `json:"car_fingerprint"`
	GitBranch      string     `json:"git_branch"`
	GitCommit      string     `json:"git_commit"`
	GitRemote      string     `json:"git_remote"`
	Version        string     `json:"version"`
	CreatedAt      time.Time  `json:"created_at"`
}

type RoutePatch struct {
	IsPublic    *bool `json:"is_public,omitempty"`
	IsPreserved *bool `json:"is_preserved,omitempty"`
}

type Segment struct {
	RouteFullname   string     `json:"route_fullname"`
	SegmentNum      int        `json:"segment_num"`
	QLogKey         *string    `json:"qlog_key,omitempty"`
	RLogKey         *string    `json:"rlog_key,omitempty"`
	QCamKey         *string    `json:"qcam_key,omitempty"`
	FCamKey         *string    `json:"fcam_key,omitempty"`
	DCamKey         *string    `json:"dcam_key,omitempty"`
	ECamKey         *string    `json:"ecam_key,omitempty"`
	QCamDurationSec *float32   `json:"qcam_duration_sec,omitempty"`
	HasCoords       bool       `json:"has_coords"`
	HasEvents       bool       `json:"has_events"`
	HasSprite       bool       `json:"has_sprite"`
	HasGPS          bool       `json:"has_gps"`
	StartTime       *time.Time `json:"start_time,omitempty"`
	EndTime         *time.Time `json:"end_time,omitempty"`
	StartLat        *float64   `json:"start_lat,omitempty"`
	StartLng        *float64   `json:"start_lng,omitempty"`
	EndLat          *float64   `json:"end_lat,omitempty"`
	EndLng          *float64   `json:"end_lng,omitempty"`
	DistanceMeters  float64    `json:"distance_meters"`
}

type SegmentIngestUpdate struct {
	HasCoords      bool
	HasEvents      bool
	HasSprite      bool
	HasGPS         bool
	StartTime      *time.Time
	EndTime        *time.Time
	StartLat       *float64
	StartLng       *float64
	EndLat         *float64
	EndLng         *float64
	DistanceMeters float64
}

type RouteMetadataUpdate struct {
	CarFingerprint string
	GitBranch      string
	GitCommit      string
	GitRemote      string
	Version        string
}

type DeviceLog struct {
	ID         int64      `json:"id"`
	DongleID   string     `json:"dongle_id"`
	Kind       string     `json:"kind"` // boot | crash
	RawKey     string     `json:"raw_key"`
	UnlogKey   *string    `json:"unlog_key,omitempty"`
	RecordedAt *time.Time `json:"recorded_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

type DeviceMessage struct {
	ID          int64           `json:"id"`
	DongleID    string          `json:"dongle_id"`
	Payload     json.RawMessage `json:"payload"`
	DeliveredAt *time.Time      `json:"delivered_at,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
}

type IngestJob struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"` // segment_log | bootlog | qcam_probe
	Payload   json.RawMessage `json:"payload"`
	Status    string          `json:"status"`
	Attempts  int             `json:"attempts"`
	RunAfter  time.Time       `json:"run_after"`
	LastError *string         `json:"last_error,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

type DeviceStatsSummary struct {
	AllRoutes    int64   `json:"all_routes"`
	AllMeters    float64 `json:"all_meters"`
	AllMinutes   int64   `json:"all_minutes"`
	WeekRoutes   int64   `json:"week_routes"`
	WeekMeters   float64 `json:"week_meters"`
	WeekMinutes  int64   `json:"week_minutes"`
	StorageBytes int64   `json:"storage_bytes"`
}

type SystemStats struct {
	TotalUsers    int64   `json:"total_users"`
	TotalDevices  int64   `json:"total_devices"`
	OnlineDevices int64   `json:"online_devices"`
	TotalRoutes   int64   `json:"total_routes"`
	TotalMeters   float64 `json:"total_meters"`
	TotalStorage  int64   `json:"total_storage_bytes"`
	PendingJobs   int64   `json:"pending_ingest_jobs"`
}
