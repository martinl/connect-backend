package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore implements Store using parameterized pgx queries.
type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *PostgresStore) UpsertOAuthUser(ctx context.Context, githubID *int64, name string, email *string) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		INSERT INTO users (github_id, name, email)
		VALUES ($1, $2, $3)
		ON CONFLICT (name) DO UPDATE SET
			github_id = COALESCE(EXCLUDED.github_id, users.github_id),
			email = COALESCE(EXCLUDED.email, users.email),
			updated_at = now()
		RETURNING id, github_id, name, email, is_superuser, token_valid_after, created_at, updated_at
	`, githubID, name, email).Scan(
		&u.ID, &u.GitHubID, &u.Name, &u.Email, &u.IsSuperuser, &u.TokenValidAfter, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *PostgresStore) GetUserByID(ctx context.Context, id uuid.UUID) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		SELECT id, github_id, name, email, is_superuser, token_valid_after, created_at, updated_at
		FROM users WHERE id = $1
	`, id).Scan(&u.ID, &u.GitHubID, &u.Name, &u.Email, &u.IsSuperuser, &u.TokenValidAfter, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *PostgresStore) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		SELECT id, github_id, name, email, is_superuser, token_valid_after, created_at, updated_at
		FROM users WHERE lower(email) = lower($1)
	`, email).Scan(&u.ID, &u.GitHubID, &u.Name, &u.Email, &u.IsSuperuser, &u.TokenValidAfter, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *PostgresStore) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, github_id, name, email, is_superuser, token_valid_after, created_at, updated_at
		FROM users ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.GitHubID, &u.Name, &u.Email, &u.IsSuperuser, &u.TokenValidAfter, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *PostgresStore) RevokeUserTokens(ctx context.Context, userID uuid.UUID, validAfter time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE users SET token_valid_after = $2, updated_at = now()
		WHERE id = $1
	`, userID, validAfter.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) RegisterDevice(ctx context.Context, dongleID, imei, serial, publicKey string) (*Device, error) {
	d, err := scanDevice(s.pool.QueryRow(ctx, `
		INSERT INTO devices (dongle_id, imei, serial, public_key)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (dongle_id) DO UPDATE SET
			imei = EXCLUDED.imei,
			serial = EXCLUDED.serial
		RETURNING dongle_id, owner_id, public_key, imei, serial, device_type, alias,
		          uploads_allowed, firehose, storage_bytes, is_online, last_ping_at,
		          last_location, saved_locations, openpilot_ver, created_at
	`, dongleID, imei, serial, publicKey))
	return d, err
}

func (s *PostgresStore) GetDevice(ctx context.Context, dongleID string) (*Device, error) {
	d, err := scanDevice(s.pool.QueryRow(ctx, `
		SELECT dongle_id, owner_id, public_key, imei, serial, device_type, alias,
		       uploads_allowed, firehose, storage_bytes, is_online, last_ping_at,
		       last_location, saved_locations, openpilot_ver, created_at
		FROM devices WHERE dongle_id = $1
	`, dongleID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

func (s *PostgresStore) EnsureUserDeviceAccess(ctx context.Context, userID uuid.UUID, dongleID string) (*Device, error) {
	d, err := scanDevice(s.pool.QueryRow(ctx, `
		SELECT d.dongle_id, d.owner_id, d.public_key, d.imei, d.serial, d.device_type, d.alias,
		       d.uploads_allowed, d.firehose, d.storage_bytes, d.is_online, d.last_ping_at,
		       d.last_location, d.saved_locations, d.openpilot_ver, d.created_at
		FROM devices d
		LEFT JOIN device_shares s
		  ON s.device_dongle_id = d.dongle_id AND s.user_id = $1
		WHERE d.dongle_id = $2
		  AND (d.owner_id = $1 OR s.user_id IS NOT NULL)
	`, userID, dongleID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrForbidden
	}
	return d, err
}

func (s *PostgresStore) EnsureUserDeviceOwner(ctx context.Context, userID uuid.UUID, dongleID string) (*Device, error) {
	d, err := scanDevice(s.pool.QueryRow(ctx, `
		SELECT d.dongle_id, d.owner_id, d.public_key, d.imei, d.serial, d.device_type, d.alias,
		       d.uploads_allowed, d.firehose, d.storage_bytes, d.is_online, d.last_ping_at,
		       d.last_location, d.saved_locations, d.openpilot_ver, d.created_at
		FROM devices d
		LEFT JOIN device_shares s
		  ON s.device_dongle_id = d.dongle_id AND s.user_id = $1
		WHERE d.dongle_id = $2
		  AND (d.owner_id = $1 OR (s.user_id IS NOT NULL AND s.role = 'owner'))
	`, userID, dongleID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrForbidden
	}
	return d, err
}

func (s *PostgresStore) PairDevice(ctx context.Context, dongleID string, userID uuid.UUID) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE devices SET owner_id = $2
		WHERE dongle_id = $1 AND owner_id IS NULL
	`, dongleID, userID)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	if _, err := s.GetDevice(ctx, dongleID); err != nil {
		return false, err
	}
	return false, ErrConflict
}

func (s *PostgresStore) UnpairDevice(ctx context.Context, dongleID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE devices SET owner_id = NULL, alias = '' WHERE dongle_id = $1`, dongleID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_shares WHERE device_dongle_id = $1`, dongleID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) ListUserDevices(ctx context.Context, userID uuid.UUID) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT d.dongle_id, d.owner_id, d.public_key, d.imei, d.serial, d.device_type, d.alias,
		                d.uploads_allowed, d.firehose, d.storage_bytes, d.is_online, d.last_ping_at,
		                d.last_location, d.saved_locations, d.openpilot_ver, d.created_at
		FROM devices d
		LEFT JOIN device_shares s
		  ON s.device_dongle_id = d.dongle_id AND s.user_id = $1
		WHERE d.owner_id = $1 OR s.user_id IS NOT NULL
		ORDER BY d.is_online DESC, d.last_ping_at DESC NULLS LAST
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDevices(rows)
}

func (s *PostgresStore) ListAllDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT dongle_id, owner_id, public_key, imei, serial, device_type, alias,
		       uploads_allowed, firehose, storage_bytes, is_online, last_ping_at,
		       last_location, saved_locations, openpilot_ver, created_at
		FROM devices
		ORDER BY is_online DESC, last_ping_at DESC NULLS LAST
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDevices(rows)
}

func (s *PostgresStore) UpdateDeviceAlias(ctx context.Context, dongleID, alias string) (*Device, error) {
	d, err := scanDevice(s.pool.QueryRow(ctx, `
		UPDATE devices SET alias = $2 WHERE dongle_id = $1
		RETURNING dongle_id, owner_id, public_key, imei, serial, device_type, alias,
		          uploads_allowed, firehose, storage_bytes, is_online, last_ping_at,
		          last_location, saved_locations, openpilot_ver, created_at
	`, dongleID, alias))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

func (s *PostgresStore) UpdateDeviceFirehose(ctx context.Context, dongleID string, enabled bool) (*Device, error) {
	d, err := scanDevice(s.pool.QueryRow(ctx, `
		UPDATE devices SET firehose = $2 WHERE dongle_id = $1
		RETURNING dongle_id, owner_id, public_key, imei, serial, device_type, alias,
		          uploads_allowed, firehose, storage_bytes, is_online, last_ping_at,
		          last_location, saved_locations, openpilot_ver, created_at
	`, dongleID, enabled))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

func (s *PostgresStore) AddDeviceStorage(ctx context.Context, dongleID string, delta int64) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE devices SET storage_bytes = GREATEST(0, storage_bytes + $2) WHERE dongle_id = $1
	`, dongleID, delta)
	return err
}

func (s *PostgresStore) ResetAllDevicesOffline(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE devices SET is_online = FALSE`)
	return err
}

func (s *PostgresStore) SetDeviceOnline(ctx context.Context, dongleID string, online bool) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE devices SET is_online = $2, last_ping_at = now() WHERE dongle_id = $1
	`, dongleID, online)
	return err
}

func (s *PostgresStore) UpdateDeviceLocation(ctx context.Context, dongleID string, loc json.RawMessage) error {
	tag, err := s.pool.Exec(ctx, `UPDATE devices SET last_location = $2 WHERE dongle_id = $1`, dongleID, loc)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) UpdateSavedLocations(ctx context.Context, dongleID string, saved json.RawMessage) error {
	tag, err := s.pool.Exec(ctx, `UPDATE devices SET saved_locations = $2 WHERE dongle_id = $1`, dongleID, saved)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) UpdateDeviceMetadata(ctx context.Context, dongleID, deviceType, openpilotVer string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE devices
		SET device_type = CASE WHEN $2 <> '' THEN $2 ELSE device_type END,
		    openpilot_ver = CASE WHEN $3 <> '' THEN $3 ELSE openpilot_ver END
		WHERE dongle_id = $1
	`, dongleID, deviceType, openpilotVer)
	return err
}

func (s *PostgresStore) ResetDeviceData(ctx context.Context, dongleID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM routes WHERE dongle_id = $1`, dongleID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_logs WHERE dongle_id = $1`, dongleID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE devices SET storage_bytes = 0, saved_locations = '[]'::jsonb, alias = '', owner_id = NULL
		WHERE dongle_id = $1
	`, dongleID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) ListDeviceShares(ctx context.Context, dongleID string) ([]DeviceShare, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT s.device_dongle_id, s.user_id, s.role, COALESCE(u.email, ''), s.created_at
		FROM device_shares s
		JOIN users u ON u.id = s.user_id
		WHERE s.device_dongle_id = $1
		ORDER BY s.created_at ASC
	`, dongleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceShare
	for rows.Next() {
		var sh DeviceShare
		if err := rows.Scan(&sh.DeviceDongleID, &sh.UserID, &sh.Role, &sh.Email, &sh.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, sh)
	}
	return out, rows.Err()
}

func (s *PostgresStore) AddDeviceShare(ctx context.Context, dongleID string, userID uuid.UUID, role string) error {
	if role != "owner" {
		role = "viewer"
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO device_shares (device_dongle_id, user_id, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (device_dongle_id, user_id) DO UPDATE SET role = EXCLUDED.role
	`, dongleID, userID, role)
	return err
}

func (s *PostgresStore) RemoveDeviceShare(ctx context.Context, dongleID string, userID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		DELETE FROM device_shares WHERE device_dongle_id = $1 AND user_id = $2
	`, dongleID, userID)
	return err
}

func (s *PostgresStore) EnsureRoute(ctx context.Context, dongleID, routeID string) (*Route, error) {
	fullname := dongleID + "|" + routeID
	r, err := scanRoute(s.pool.QueryRow(ctx, `
		INSERT INTO routes (fullname, dongle_id, route_id)
		VALUES ($1, $2, $3)
		ON CONFLICT (fullname) DO UPDATE SET fullname = EXCLUDED.fullname
		RETURNING fullname, dongle_id, route_id, is_public, is_preserved, start_time, end_time,
		          start_lat, start_lng, end_lat, end_lng, distance_meters, max_segment,
		          car_fingerprint, git_branch, git_commit, git_remote, version, created_at
	`, fullname, dongleID, routeID))
	return r, err
}

func (s *PostgresStore) GetRoute(ctx context.Context, fullname string) (*Route, error) {
	r, err := scanRoute(s.pool.QueryRow(ctx, `
		SELECT fullname, dongle_id, route_id, is_public, is_preserved, start_time, end_time,
		       start_lat, start_lng, end_lat, end_lng, distance_meters, max_segment,
		       car_fingerprint, git_branch, git_commit, git_remote, version, created_at
		FROM routes WHERE fullname = $1
	`, fullname))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

func (s *PostgresStore) IsRoutePublic(ctx context.Context, fullname string) (bool, error) {
	var public bool
	err := s.pool.QueryRow(ctx, `SELECT is_public FROM routes WHERE fullname = $1`, fullname).Scan(&public)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return public, err
}

func (s *PostgresStore) PatchRoute(ctx context.Context, fullname string, patch RoutePatch) (*Route, error) {
	r, err := scanRoute(s.pool.QueryRow(ctx, `
		UPDATE routes SET
			is_public = COALESCE($2, is_public),
			is_preserved = COALESCE($3, is_preserved)
		WHERE fullname = $1
		RETURNING fullname, dongle_id, route_id, is_public, is_preserved, start_time, end_time,
		          start_lat, start_lng, end_lat, end_lng, distance_meters, max_segment,
		          car_fingerprint, git_branch, git_commit, git_remote, version, created_at
	`, fullname, patch.IsPublic, patch.IsPreserved))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

func (s *PostgresStore) DeleteRoute(ctx context.Context, fullname string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM routes WHERE fullname = $1`, fullname)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) ListDeviceRoutes(ctx context.Context, dongleID string, preservedOnly bool, limit, offset int) ([]Route, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	query := `
		SELECT fullname, dongle_id, route_id, is_public, is_preserved, start_time, end_time,
		       start_lat, start_lng, end_lat, end_lng, distance_meters, max_segment,
		       car_fingerprint, git_branch, git_commit, git_remote, version, created_at
		FROM routes
		WHERE dongle_id = $1
	`
	if preservedOnly {
		query += ` AND is_preserved = TRUE`
	}
	query += ` ORDER BY start_time DESC NULLS LAST, created_at DESC LIMIT $2 OFFSET $3`
	rows, err := s.pool.Query(ctx, query, dongleID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Route
	for rows.Next() {
		var r Route
		if err := rows.Scan(
			&r.Fullname, &r.DongleID, &r.RouteID, &r.IsPublic, &r.IsPreserved,
			&r.StartTime, &r.EndTime, &r.StartLat, &r.StartLng, &r.EndLat, &r.EndLng,
			&r.DistanceMeters, &r.MaxSegment, &r.CarFingerprint, &r.GitBranch,
			&r.GitCommit, &r.GitRemote, &r.Version, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetDeviceStats(ctx context.Context, dongleID string) (*DeviceStatsSummary, error) {
	var out DeviceStatsSummary
	err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*)::bigint,
			COALESCE(SUM(distance_meters), 0),
			COALESCE(SUM(EXTRACT(EPOCH FROM (end_time - start_time)) / 60.0), 0)::bigint,
			COUNT(*) FILTER (WHERE COALESCE(start_time, created_at) >= now() - interval '7 days')::bigint,
			COALESCE(SUM(distance_meters) FILTER (WHERE COALESCE(start_time, created_at) >= now() - interval '7 days'), 0),
			COALESCE(SUM(EXTRACT(EPOCH FROM (end_time - start_time)) / 60.0) FILTER (WHERE COALESCE(start_time, created_at) >= now() - interval '7 days'), 0)::bigint
		FROM routes WHERE dongle_id = $1
	`, dongleID).Scan(
		&out.AllRoutes, &out.AllMeters, &out.AllMinutes,
		&out.WeekRoutes, &out.WeekMeters, &out.WeekMinutes,
	)
	if err != nil {
		return nil, err
	}
	_ = s.pool.QueryRow(ctx, `SELECT storage_bytes FROM devices WHERE dongle_id = $1`, dongleID).Scan(&out.StorageBytes)
	return &out, nil
}

func (s *PostgresStore) UpsertSegmentFile(ctx context.Context, fullname string, segNum int, field, key string) (*Segment, error) {
	var col string
	switch field {
	case "qlog_key":
		col = "qlog_key"
	case "rlog_key":
		col = "rlog_key"
	case "qcam_key":
		col = "qcam_key"
	case "fcam_key":
		col = "fcam_key"
	case "dcam_key":
		col = "dcam_key"
	case "ecam_key":
		col = "ecam_key"
	default:
		return nil, fmt.Errorf("invalid segment column: %s", field)
	}
	q := fmt.Sprintf(`
		INSERT INTO segments (route_fullname, segment_num, %s)
		VALUES ($1, $2, $3)
		ON CONFLICT (route_fullname, segment_num) DO UPDATE SET %s = EXCLUDED.%s
		RETURNING route_fullname, segment_num, qlog_key, rlog_key, qcam_key, fcam_key, dcam_key, ecam_key,
		          qcam_duration_sec, has_coords, has_events, has_sprite, has_gps,
		          start_time, end_time, start_lat, start_lng, end_lat, end_lng, distance_meters
	`, col, col, col)
	seg, err := scanSegment(s.pool.QueryRow(ctx, q, fullname, segNum, key))
	if err != nil {
		return nil, err
	}
	_, _ = s.pool.Exec(ctx, `UPDATE routes SET max_segment = GREATEST(max_segment, $2) WHERE fullname = $1`, fullname, segNum)
	return seg, nil
}

func (s *PostgresStore) UpdateSegmentQCamDuration(ctx context.Context, fullname string, segNum int, durationSec float32) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE segments SET qcam_duration_sec = $3 WHERE route_fullname = $1 AND segment_num = $2
	`, fullname, segNum, durationSec)
	return err
}

func (s *PostgresStore) UpdateSegmentIngest(ctx context.Context, fullname string, segNum int, upd SegmentIngestUpdate) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO segments (
			route_fullname, segment_num,
			has_coords, has_events, has_sprite, has_gps,
			start_time, end_time, start_lat, start_lng, end_lat, end_lng, distance_meters
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (route_fullname, segment_num) DO UPDATE SET
			has_coords      = segments.has_coords OR EXCLUDED.has_coords,
			has_events      = segments.has_events OR EXCLUDED.has_events,
			has_sprite      = segments.has_sprite OR EXCLUDED.has_sprite,
			has_gps         = EXCLUDED.has_gps,
			start_time      = EXCLUDED.start_time,
			end_time        = EXCLUDED.end_time,
			start_lat       = EXCLUDED.start_lat,
			start_lng       = EXCLUDED.start_lng,
			end_lat         = EXCLUDED.end_lat,
			end_lng         = EXCLUDED.end_lng,
			distance_meters = EXCLUDED.distance_meters
	`,
		fullname, segNum,
		upd.HasCoords, upd.HasEvents, upd.HasSprite, upd.HasGPS,
		upd.StartTime, upd.EndTime, upd.StartLat, upd.StartLng, upd.EndLat, upd.EndLng, upd.DistanceMeters,
	)
	return err
}

func (s *PostgresStore) RecomputeRouteSummary(ctx context.Context, fullname string, meta *RouteMetadataUpdate) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rt, err := scanRoute(tx.QueryRow(ctx, `
		SELECT fullname, dongle_id, route_id, is_public, is_preserved, start_time, end_time,
		       start_lat, start_lng, end_lat, end_lng, distance_meters, max_segment,
		       car_fingerprint, git_branch, git_commit, git_remote, version, created_at
		FROM routes WHERE fullname = $1 FOR UPDATE
	`, fullname))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	rows, err := tx.Query(ctx, `
		SELECT route_fullname, segment_num, qlog_key, rlog_key, qcam_key, fcam_key, dcam_key, ecam_key,
		       qcam_duration_sec, has_coords, has_events, has_sprite, has_gps,
		       start_time, end_time, start_lat, start_lng, end_lat, end_lng, distance_meters
		FROM segments
		WHERE route_fullname = $1
		ORDER BY segment_num ASC
	`, fullname)
	if err != nil {
		return err
	}
	segs, err := scanSegments(rows)
	rows.Close()
	if err != nil {
		return err
	}

	updated := computeRouteSummary(*rt, segs, meta)
	_, err = tx.Exec(ctx, `
		UPDATE routes SET
			start_time      = $2,
			end_time        = $3,
			start_lat       = $4,
			start_lng       = $5,
			end_lat         = $6,
			end_lng         = $7,
			distance_meters = $8,
			max_segment     = $9,
			car_fingerprint = $10,
			git_branch      = $11,
			git_commit      = $12,
			git_remote      = $13,
			version         = $14
		WHERE fullname = $1
	`,
		fullname,
		updated.StartTime, updated.EndTime,
		updated.StartLat, updated.StartLng,
		updated.EndLat, updated.EndLng,
		updated.DistanceMeters, updated.MaxSegment,
		updated.CarFingerprint, updated.GitBranch,
		updated.GitCommit, updated.GitRemote, updated.Version,
	)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) ListRouteSegments(ctx context.Context, fullname string) ([]Segment, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT route_fullname, segment_num, qlog_key, rlog_key, qcam_key, fcam_key, dcam_key, ecam_key,
		       qcam_duration_sec, has_coords, has_events, has_sprite, has_gps,
		       start_time, end_time, start_lat, start_lng, end_lat, end_lng, distance_meters
		FROM segments
		WHERE route_fullname = $1
		ORDER BY segment_num ASC
	`, fullname)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSegments(rows)
}

func (s *PostgresStore) CreateDeviceLog(ctx context.Context, log *DeviceLog) (*DeviceLog, error) {
	var out DeviceLog
	err := s.pool.QueryRow(ctx, `
		INSERT INTO device_logs (dongle_id, kind, raw_key, unlog_key, recorded_at)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, dongle_id, kind, raw_key, unlog_key, recorded_at, created_at
	`, log.DongleID, log.Kind, log.RawKey, log.UnlogKey, log.RecordedAt).Scan(
		&out.ID, &out.DongleID, &out.Kind, &out.RawKey, &out.UnlogKey, &out.RecordedAt, &out.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) UpdateDeviceLogUnlog(ctx context.Context, dongleID, rawKey, unlogKey string, recordedAt *time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE device_logs
		SET unlog_key = $3,
		    recorded_at = COALESCE($4, recorded_at)
		WHERE dongle_id = $1 AND raw_key = $2
	`, dongleID, rawKey, unlogKey, recordedAt)
	return err
}

func (s *PostgresStore) ListDeviceLogs(ctx context.Context, dongleID, kind string, limit int) ([]DeviceLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, dongle_id, kind, raw_key, unlog_key, recorded_at, created_at
		FROM device_logs
		WHERE dongle_id = $1 AND ($2 = '' OR kind = $2)
		ORDER BY created_at DESC LIMIT $3
	`, dongleID, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceLog
	for rows.Next() {
		var l DeviceLog
		if err := rows.Scan(&l.ID, &l.DongleID, &l.Kind, &l.RawKey, &l.UnlogKey, &l.RecordedAt, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *PostgresStore) EnqueueDeviceMessage(ctx context.Context, dongleID string, payload json.RawMessage) (*DeviceMessage, error) {
	var m DeviceMessage
	err := s.pool.QueryRow(ctx, `
		INSERT INTO device_messages (dongle_id, payload)
		VALUES ($1, $2)
		RETURNING id, dongle_id, payload, delivered_at, created_at
	`, dongleID, payload).Scan(&m.ID, &m.DongleID, &m.Payload, &m.DeliveredAt, &m.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *PostgresStore) ListPendingDeviceMessages(ctx context.Context, dongleID string) ([]DeviceMessage, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, dongle_id, payload, delivered_at, created_at
		FROM device_messages
		WHERE dongle_id = $1 AND delivered_at IS NULL
		ORDER BY id ASC
	`, dongleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DeviceMessage, 0)
	for rows.Next() {
		var m DeviceMessage
		if err := rows.Scan(&m.ID, &m.DongleID, &m.Payload, &m.DeliveredAt, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *PostgresStore) PopNextDeviceMessage(ctx context.Context, dongleID string) (*DeviceMessage, error) {
	var m DeviceMessage
	err := s.pool.QueryRow(ctx, `
		WITH next_msg AS (
			SELECT id FROM device_messages
			WHERE dongle_id = $1 AND delivered_at IS NULL
			ORDER BY id ASC LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE device_messages d SET delivered_at = now()
		FROM next_msg WHERE d.id = next_msg.id
		RETURNING d.id, d.dongle_id, d.payload, d.delivered_at, d.created_at
	`, dongleID).Scan(&m.ID, &m.DongleID, &m.Payload, &m.DeliveredAt, &m.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *PostgresStore) EnqueueIngestJob(ctx context.Context, kind string, payload json.RawMessage) (*IngestJob, error) {
	var j IngestJob
	err := s.pool.QueryRow(ctx, `
		INSERT INTO ingest_jobs (kind, payload)
		VALUES ($1, $2)
		RETURNING id, kind, payload, status, attempts, run_after, last_error, created_at
	`, kind, payload).Scan(&j.ID, &j.Kind, &j.Payload, &j.Status, &j.Attempts, &j.RunAfter, &j.LastError, &j.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &j, nil
}

func (s *PostgresStore) ClaimNextIngestJob(ctx context.Context) (*IngestJob, error) {
	var j IngestJob
	err := s.pool.QueryRow(ctx, `
		WITH next_job AS (
			SELECT id FROM ingest_jobs
			WHERE status = 'pending' AND run_after <= now()
			ORDER BY run_after ASC, id ASC LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE ingest_jobs j SET status = 'running', attempts = j.attempts + 1
		FROM next_job WHERE j.id = next_job.id
		RETURNING j.id, j.kind, j.payload, j.status, j.attempts, j.run_after, j.last_error, j.created_at
	`).Scan(&j.ID, &j.Kind, &j.Payload, &j.Status, &j.Attempts, &j.RunAfter, &j.LastError, &j.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

func (s *PostgresStore) CompleteIngestJob(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE ingest_jobs SET status = 'done', last_error = NULL WHERE id = $1`, id)
	return err
}

func (s *PostgresStore) FailIngestJob(ctx context.Context, id int64, errMsg string, retryAfter time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE ingest_jobs
		SET status = CASE WHEN attempts >= 5 THEN 'failed' ELSE 'pending' END,
		    last_error = $2,
		    run_after = $3
		WHERE id = $1
	`, id, errMsg, retryAfter)
	return err
}

func (s *PostgresStore) GetSystemStats(ctx context.Context) (*SystemStats, error) {
	var st SystemStats
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*)::bigint FROM users`).Scan(&st.TotalUsers)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*)::bigint, COUNT(*) FILTER (WHERE is_online)::bigint, COALESCE(SUM(storage_bytes), 0)::bigint FROM devices`).Scan(&st.TotalDevices, &st.OnlineDevices, &st.TotalStorage)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*)::bigint, COALESCE(SUM(distance_meters), 0) FROM routes`).Scan(&st.TotalRoutes, &st.TotalMeters)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*)::bigint FROM ingest_jobs WHERE status = 'pending'`).Scan(&st.PendingJobs)
	return &st, nil
}

func scanDevice(row pgx.Row) (*Device, error) {
	var d Device
	if err := row.Scan(
		&d.DongleID, &d.OwnerID, &d.PublicKey, &d.IMEI, &d.Serial, &d.DeviceType, &d.Alias,
		&d.UploadsAllowed, &d.Firehose, &d.StorageBytes, &d.IsOnline, &d.LastPingAt,
		&d.LastLocation, &d.SavedLocations, &d.OpenpilotVer, &d.CreatedAt,
	); err != nil {
		return nil, err
	}
	return &d, nil
}

func scanDevices(rows pgx.Rows) ([]Device, error) {
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(
			&d.DongleID, &d.OwnerID, &d.PublicKey, &d.IMEI, &d.Serial, &d.DeviceType, &d.Alias,
			&d.UploadsAllowed, &d.Firehose, &d.StorageBytes, &d.IsOnline, &d.LastPingAt,
			&d.LastLocation, &d.SavedLocations, &d.OpenpilotVer, &d.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func scanRoute(row pgx.Row) (*Route, error) {
	var r Route
	if err := row.Scan(
		&r.Fullname, &r.DongleID, &r.RouteID, &r.IsPublic, &r.IsPreserved,
		&r.StartTime, &r.EndTime, &r.StartLat, &r.StartLng, &r.EndLat, &r.EndLng,
		&r.DistanceMeters, &r.MaxSegment, &r.CarFingerprint, &r.GitBranch,
		&r.GitCommit, &r.GitRemote, &r.Version, &r.CreatedAt,
	); err != nil {
		return nil, err
	}
	return &r, nil
}

func scanSegment(row pgx.Row) (*Segment, error) {
	var seg Segment
	if err := row.Scan(
		&seg.RouteFullname, &seg.SegmentNum, &seg.QLogKey, &seg.RLogKey, &seg.QCamKey,
		&seg.FCamKey, &seg.DCamKey, &seg.ECamKey, &seg.QCamDurationSec,
		&seg.HasCoords, &seg.HasEvents, &seg.HasSprite, &seg.HasGPS,
		&seg.StartTime, &seg.EndTime, &seg.StartLat, &seg.StartLng, &seg.EndLat, &seg.EndLng, &seg.DistanceMeters,
	); err != nil {
		return nil, err
	}
	return &seg, nil
}

func scanSegments(rows pgx.Rows) ([]Segment, error) {
	var out []Segment
	for rows.Next() {
		var seg Segment
		if err := rows.Scan(
			&seg.RouteFullname, &seg.SegmentNum, &seg.QLogKey, &seg.RLogKey, &seg.QCamKey,
			&seg.FCamKey, &seg.DCamKey, &seg.ECamKey, &seg.QCamDurationSec,
			&seg.HasCoords, &seg.HasEvents, &seg.HasSprite, &seg.HasGPS,
			&seg.StartTime, &seg.EndTime, &seg.StartLat, &seg.StartLng, &seg.EndLat, &seg.EndLng, &seg.DistanceMeters,
		); err != nil {
			return nil, err
		}
		out = append(out, seg)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateOAuthCode(ctx context.Context, codeHash string, userID uuid.UUID, codeChallenge string, expiresAt time.Time) error {
	_, _ = s.pool.Exec(ctx, `DELETE FROM oauth_codes WHERE expires_at <= NOW()`)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO oauth_codes (code_hash, user_id, code_challenge, expires_at) VALUES ($1, $2, $3, $4)`,
		codeHash, userID, codeChallenge, expiresAt,
	)
	return err
}

func (s *PostgresStore) ConsumeOAuthCode(ctx context.Context, codeHash string) (uuid.UUID, string, error) {
	var (
		userID        uuid.UUID
		codeChallenge string
	)
	err := s.pool.QueryRow(ctx,
		`DELETE FROM oauth_codes WHERE code_hash = $1 AND expires_at > NOW() RETURNING user_id, code_challenge`,
		codeHash,
	).Scan(&userID, &codeChallenge)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, "", ErrNotFound
		}
		return uuid.Nil, "", err
	}
	return userID, codeChallenge, nil
}
