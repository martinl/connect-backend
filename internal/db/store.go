package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	// ErrNotFound indicates a requested record does not exist.
	ErrNotFound = errors.New("record not found")
	// ErrConflict indicates a uniqueness or state conflict (e.g. already paired).
	ErrConflict = errors.New("record conflict")
	// ErrForbidden indicates the caller lacks permission for the target resource.
	ErrForbidden = errors.New("forbidden")
)

// Store defines all persistence operations.
// Authorization helpers ALWAYS return an explicit error (never nil, nil) when denied.
type Store interface {
	Ping(ctx context.Context) error

	// Users
	UpsertOAuthUser(ctx context.Context, githubID *int64, name string, email *string) (*User, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	ListUsers(ctx context.Context) ([]User, error)
	RevokeUserTokens(ctx context.Context, userID uuid.UUID, validAfter time.Time) error

	// Devices & access control
	RegisterDevice(ctx context.Context, dongleID, imei, serial, publicKey string) (*Device, error)
	GetDevice(ctx context.Context, dongleID string) (*Device, error)
	EnsureUserDeviceAccess(ctx context.Context, userID uuid.UUID, dongleID string) (*Device, error)
	EnsureUserDeviceOwner(ctx context.Context, userID uuid.UUID, dongleID string) (*Device, error)
	PairDevice(ctx context.Context, dongleID string, userID uuid.UUID) (bool, error)
	UnpairDevice(ctx context.Context, dongleID string) error
	ListUserDevices(ctx context.Context, userID uuid.UUID) ([]Device, error)
	ListAllDevices(ctx context.Context) ([]Device, error)
	UpdateDeviceAlias(ctx context.Context, dongleID, alias string) (*Device, error)
	UpdateDeviceFirehose(ctx context.Context, dongleID string, enabled bool) (*Device, error)
	AddDeviceStorage(ctx context.Context, dongleID string, delta int64) error
	ResetAllDevicesOffline(ctx context.Context) error
	SetDeviceOnline(ctx context.Context, dongleID string, online bool) error
	UpdateDeviceLocation(ctx context.Context, dongleID string, loc json.RawMessage) error
	UpdateSavedLocations(ctx context.Context, dongleID string, saved json.RawMessage) error
	UpdateDeviceMetadata(ctx context.Context, dongleID, deviceType, openpilotVer string) error
	ResetDeviceData(ctx context.Context, dongleID string) error

	// Device sharing
	ListDeviceShares(ctx context.Context, dongleID string) ([]DeviceShare, error)
	AddDeviceShare(ctx context.Context, dongleID string, userID uuid.UUID, role string) error
	RemoveDeviceShare(ctx context.Context, dongleID string, userID uuid.UUID) error

	// Routes & segments
	EnsureRoute(ctx context.Context, dongleID, routeID string) (*Route, error)
	GetRoute(ctx context.Context, fullname string) (*Route, error)
	IsRoutePublic(ctx context.Context, fullname string) (bool, error)
	PatchRoute(ctx context.Context, fullname string, patch RoutePatch) (*Route, error)
	DeleteRoute(ctx context.Context, fullname string) error
	ListDeviceRoutes(ctx context.Context, dongleID string, preservedOnly bool, limit, offset int) ([]Route, error)
	GetDeviceStats(ctx context.Context, dongleID string) (*DeviceStatsSummary, error)
	UpsertSegmentFile(ctx context.Context, fullname string, segNum int, field, key string) (*Segment, error)
	UpdateSegmentQCamDuration(ctx context.Context, fullname string, segNum int, durationSec float32) error
	UpdateSegmentIngest(ctx context.Context, fullname string, segNum int, upd SegmentIngestUpdate) error
	RecomputeRouteSummary(ctx context.Context, fullname string, meta *RouteMetadataUpdate) error
	ListRouteSegments(ctx context.Context, fullname string) ([]Segment, error)

	// Boot/crash logs
	CreateDeviceLog(ctx context.Context, log *DeviceLog) (*DeviceLog, error)
	UpdateDeviceLogUnlog(ctx context.Context, dongleID, rawKey, unlogKey string, recordedAt *time.Time) error
	ListDeviceLogs(ctx context.Context, dongleID, kind string, limit int) ([]DeviceLog, error)

	// Durable Athena/nav message queue
	EnqueueDeviceMessage(ctx context.Context, dongleID string, payload json.RawMessage) (*DeviceMessage, error)
	ListPendingDeviceMessages(ctx context.Context, dongleID string) ([]DeviceMessage, error)
	PopNextDeviceMessage(ctx context.Context, dongleID string) (*DeviceMessage, error)

	// Durable ingest job queue
	EnqueueIngestJob(ctx context.Context, kind string, payload json.RawMessage) (*IngestJob, error)
	ClaimNextIngestJob(ctx context.Context) (*IngestJob, error)
	CompleteIngestJob(ctx context.Context, id int64) error
	FailIngestJob(ctx context.Context, id int64, errMsg string, retryAfter time.Time) error

	// Admin stats
	GetSystemStats(ctx context.Context) (*SystemStats, error)

	// Single-use mobile OAuth exchange codes (with app-side PKCE code_challenge)
	CreateOAuthCode(ctx context.Context, codeHash string, userID uuid.UUID, codeChallenge string, expiresAt time.Time) error
	ConsumeOAuthCode(ctx context.Context, codeHash string) (uuid.UUID, string, error)
}
