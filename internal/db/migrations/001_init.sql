-- Clean-sheet v2 schema for connect-backend.
-- Stores S3 object keys and presence flags only — never full HTTP URLs.

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    github_id       BIGINT UNIQUE,
    name            TEXT NOT NULL UNIQUE,
    email           TEXT,
    is_superuser    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE devices (
    dongle_id        TEXT PRIMARY KEY,
    owner_id         UUID REFERENCES users(id) ON DELETE SET NULL,
    public_key       TEXT NOT NULL,
    imei             TEXT NOT NULL DEFAULT '',
    serial           TEXT NOT NULL DEFAULT '',
    device_type      TEXT NOT NULL DEFAULT '',
    alias            TEXT NOT NULL DEFAULT '',
    uploads_allowed  BOOLEAN NOT NULL DEFAULT TRUE,
    firehose         BOOLEAN NOT NULL DEFAULT FALSE,
    storage_bytes    BIGINT NOT NULL DEFAULT 0,
    is_online        BOOLEAN NOT NULL DEFAULT FALSE,
    last_ping_at     TIMESTAMPTZ,
    last_location    JSONB,
    saved_locations  JSONB NOT NULL DEFAULT '[]'::jsonb,
    openpilot_ver    TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE device_shares (
    device_dongle_id TEXT NOT NULL REFERENCES devices(dongle_id) ON DELETE CASCADE,
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role             TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('viewer', 'owner')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_dongle_id, user_id)
);

CREATE TABLE routes (
    fullname          TEXT PRIMARY KEY,
    dongle_id         TEXT NOT NULL REFERENCES devices(dongle_id) ON DELETE CASCADE,
    route_id          TEXT NOT NULL,
    is_public         BOOLEAN NOT NULL DEFAULT FALSE,
    is_preserved      BOOLEAN NOT NULL DEFAULT FALSE,
    start_time        TIMESTAMPTZ,
    end_time          TIMESTAMPTZ,
    start_lat         DOUBLE PRECISION,
    start_lng         DOUBLE PRECISION,
    end_lat           DOUBLE PRECISION,
    end_lng           DOUBLE PRECISION,
    distance_meters   DOUBLE PRECISION NOT NULL DEFAULT 0,
    max_segment       INTEGER NOT NULL DEFAULT -1,
    car_fingerprint   TEXT NOT NULL DEFAULT '',
    git_branch        TEXT NOT NULL DEFAULT '',
    git_commit        TEXT NOT NULL DEFAULT '',
    git_remote        TEXT NOT NULL DEFAULT '',
    version           TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (dongle_id, route_id)
);
CREATE INDEX idx_routes_dongle_start ON routes (dongle_id, start_time DESC NULLS LAST, created_at DESC);

CREATE TABLE segments (
    route_fullname    TEXT NOT NULL REFERENCES routes(fullname) ON DELETE CASCADE,
    segment_num       INTEGER NOT NULL,
    qlog_key          TEXT,
    rlog_key          TEXT,
    qcam_key          TEXT,
    fcam_key          TEXT,
    dcam_key          TEXT,
    ecam_key          TEXT,
    qcam_duration_sec REAL,
    has_coords        BOOLEAN NOT NULL DEFAULT FALSE,
    has_events        BOOLEAN NOT NULL DEFAULT FALSE,
    has_sprite        BOOLEAN NOT NULL DEFAULT FALSE,
    start_time        TIMESTAMPTZ,
    end_time          TIMESTAMPTZ,
    distance_meters   DOUBLE PRECISION NOT NULL DEFAULT 0,
    PRIMARY KEY (route_fullname, segment_num)
);

CREATE TABLE device_logs (
    id                BIGSERIAL PRIMARY KEY,
    dongle_id         TEXT NOT NULL REFERENCES devices(dongle_id) ON DELETE CASCADE,
    kind              TEXT NOT NULL CHECK (kind IN ('boot', 'crash')),
    raw_key           TEXT NOT NULL,
    unlog_key         TEXT,
    recorded_at       TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_device_logs_dongle_kind ON device_logs (dongle_id, kind, created_at DESC);

CREATE TABLE device_messages (
    id                BIGSERIAL PRIMARY KEY,
    dongle_id         TEXT NOT NULL REFERENCES devices(dongle_id) ON DELETE CASCADE,
    payload           JSONB NOT NULL,
    delivered_at      TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_device_messages_pending ON device_messages (dongle_id, id) WHERE delivered_at IS NULL;

CREATE TABLE ingest_jobs (
    id                BIGSERIAL PRIMARY KEY,
    kind              TEXT NOT NULL CHECK (kind IN ('segment_log', 'bootlog', 'qcam_probe')),
    payload           JSONB NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'done', 'failed')),
    attempts          INTEGER NOT NULL DEFAULT 0,
    run_after         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error        TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_ingest_jobs_ready ON ingest_jobs (run_after, id) WHERE status = 'pending';
