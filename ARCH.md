# Architecture (`connect-backend`)

`connect-backend` is a clean-sheet Go v2 backend for self-hosted openpilot Connect, replacing the legacy Rust `openpilot-backend`, `minikeyvalue`, and Redis/Sidekiq stack with a single statically linked binary (`CGO_ENABLED=0`). See [API.md](API.md) for the complete endpoint reference and [README.md](README.md) for the full file index.

---

## 1. System Overview & Design Goals

```mermaid
flowchart LR
    Device["openpilot Devices (HTTPS + WSS)"]
    Frontend["openpilot-frontend (Browser SPA)"]
    GW["Kubernetes Gateway API (openpilot-api / openpilot-athena)"]
    Backend["connect-backend (Go Binary, N Replicas)"]
    PG["PostgreSQL (Durable Source of Truth)"]
    S3["Cluster-Internal S3 (Ceph RGW / Silo / MinIO)"]
    Valkey["Valkey Sentinel HA (Optional Ephemeral Plane)"]

    Device -->|"PUT /connectincoming, WS /ws/v2"| GW
    Frontend -->|"REST /v1/*, /v2/*, Media GET"| GW
    GW -->|":3112"| Backend
    Backend -->|"pgx/v5 (SKIP LOCKED, FOR UPDATE)"| PG
    Backend -->|"aws-sdk-go-v2 (Streaming + Range)"| S3
    Backend -.->|"Pub/Sub, TTL Presence, Cloudlogs, Rate Limits"| Valkey
```

### Core Goals
- **Structural security**: Authorization is enforced exclusively by centralized route-group middleware, never ad-hoc handler checks, and verified by an automated matrix test suite.
- **Bounded memory**: Uploads and downloads stream directly to/from S3 without buffering 500 MiB payloads in RAM. Decompression and Cap'n Proto decoding enforce hard byte caps.
- **Clean persistence**: PostgreSQL stores canonical S3 keys and presence flags only — never full HTTP URLs. All public/signed URLs are generated dynamically from `API_ENDPOINT`.
- **Operational simplicity**: One binary runs the HTTP/WebSocket API, internal health server, Athena ping/delivery loop, and durable Postgres ingest worker.

### Deliberate Non-Goals (Dropped Legacy Modules)
- **No server-rendered `useradmin` HTML**: Users self-administer devices/routes in `openpilot-frontend` via `/v1/*`; superusers use `/v1/admin/*` JSON APIs.
- **No `/params` endpoint, parser, or PVC**: `InitData.params` is intentionally ignored during ingest.
- **Opt-in `/maps/*` proxy**: Registered only when `MAPBOX_TOKEN` is explicitly configured.

---

## 2. Runtime Process & Package Architecture

`cmd/server/main.go` boots four concurrent subsystems inside one process and shuts down gracefully on `SIGINT`/`SIGTERM` (20 s drain):

| Subsystem | Bind / Cadence | Responsibility |
|---|---|---|
| **Public API & WebSocket server** | `:3112` (`PORT`) | All REST endpoints, streaming uploads/downloads, and Athena WebSockets (`/ws/{dongle_id}`, `/ws/v2/{dongle_id}`) |
| **Internal metrics/health server** | `:9090` (`METRICS_PORT`) | Prometheus `/metrics`, `/healthz`, and `/readyz` (Postgres ping), kept off the public Gateway API ingress |
| **Athena ping & delivery loop** | Every `10s` | Sends WebSocket pings to connected devices and pops queued offline messages from `device_messages` |
| **Durable ingest worker** | Every `1s` | Claims pending `ingest_jobs` via `FOR UPDATE SKIP LOCKED` and processes `qlog`, `rlog`, `bootlog`, and `qcam_probe` |

### Package Layout
- `cmd/server/` — Entrypoint, dependency wiring, embedded migrations, signal handling.
- `internal/api/` — `chi.Router` setup (`server.go`), HTTP handlers (`auth_oauth.go`, `devices.go`, `routes.go`, `media.go`, `uploads.go`, `admin.go`, `maps.go`, `health.go`), `AthenaHub` (`athena.go`), and `authz_matrix_test.go`.
- `internal/auth/` — JWT issuance/verification (`tokens.go`) and centralized `Policy` middlewares (`middleware.go`).
- `internal/config/` — Env loading, `SERVER_SECRET` entropy validation (≥32 bytes), CORS and OAuth redirect authority allowlists.
- `internal/db/` — `Store` interface, `PostgresStore`, `MemoryStore`, embedded SQL migrations (`migrations/`), and shared `computeRouteSummary` helper (`route_summary.go`).
- `internal/storage/` — Streaming `ObjectStore` (`S3Store`, `MemoryStore`) and strict key/path allowlist builders (`keys.go`).
- `internal/cereal/` — Vendored openpilot `.capnp` schemas (`schema/`) and generated `capnpc-go` v3 bindings.
- `internal/ingest/` — Durable worker (`worker.go`), bounded zstd/bz2 decompression with truncation recovery (`decompress.go`), `qlog` parser (`qlog.go`), `sprite.jpg` stitcher (`sprite.go`), and `bootlog` parser (`bootlog.go`).
- `internal/metrics/` — Dedicated Prometheus registry, `chi` route-pattern HTTP middleware, Athena/upload/ingest metrics, and `/metrics` handler (internal `:9090` only).
- `internal/ffmpeg/` — Bounded-concurrency (2 slots) and hard-timeout (`120s` remux, `10s` probe) wrapper around `ffmpeg`/`ffprobe`.

---

## 3. Authentication & Structural Authorization

### Token Types (`internal/auth/tokens.go`)
| Token Type | Algorithm | TTL | Transport / Usage |
|---|---|---|---|
| **User session JWT** | HS512 (`SERVER_SECRET`) | `90d` (`24h` for `/v1/me/jwt`) | `HttpOnly`, `SameSite=Lax`, `Secure` (on HTTPS) cookie or `Authorization: JWT ...` |
| **Scoped media token** (`media:<dongle>`) | HS512 (`SERVER_SECRET`) | `24h` | `?sig=` query param or header; restricted by `ScopeAllowsPath` to `/connectdata/<dongle>/*`, `/connectdata/download/<dongle>/*`, and `/v1/route/<dongle>\|*/qcamera.m3u8` |
| **Scoped upload token** (`upload:<dongle>`) | HS512 (`SERVER_SECRET`) | `24h` | Header or `?sig=`; restricted by `ScopeAllowsPath` to `/connectincoming/<dongle>/*` |
| **Device register / pair / auth JWT** | RS256/384/512 or ES256/384 | Device-issued | Verified cryptographically against the device's PEM public key (`register_token` requires `register=true`, `pair_token` requires `pair=true` and matching `identity`) |

Device IDs follow openpilot's canonical derivation: `SHA-256(imei + imei2 + serial + public_key)[:16]`.

### GitHub OAuth Flow
- `GET /v2/auth/h/login` generates a CSPRNG `state` and PKCE `S256` verifier sealed with AES-256-GCM into an `HttpOnly` cookie (`oauth_tx`), validates `return_to` as a safe relative path, and redirects to GitHub. `GET /v2/auth/h/redirect` verifies `state` against `oauth_tx`, exchanges `code` + `code_verifier` server-side, sets an `HttpOnly` session cookie, and redirects to `FRONTEND_URL + return_to`.
- `GET`/`POST /v2/auth` exchanges the code with GitHub, upserts the user, and issues the HS512 session cookie and JSON `access_token`.
- `middleware.StripSlashes` runs before `Policy.Authenticate` so trailing slashes normalize before `ScopeAllowsPath` checks. Missing, invalid, literal `Authorization: JWT null`, or revoked (`iat < users.token_valid_after`, bumped on `POST /auth/logout`) tokens are treated as unauthenticated (`Principal = nil`).

### Centralized Policy Middleware (`internal/auth/middleware.go`)
`Policy.Authenticate` runs globally and attaches a verified `*Principal` (or `nil`). Every route group attaches one explicit policy:

| Middleware | Allows | Rejects |
|---|---|---|
| *(Public)* | Anyone (`/healthz`, `/readyz`, `/v2/pilotauth`, `/v2/auth*`, `/auth/logout`) | — |
| `RequireUser` | Unscoped user session JWT | Anonymous, devices, scoped tokens |
| `RequireAdmin` | User session with `is_superuser = true` | All non-superusers, devices, scoped tokens |
| `RequireDeviceAccess` | Device owner, shared viewer (`device_shares`), superuser, or matching device JWT (read-only endpoints) | Other users, other devices, scoped tokens |
| `RequireDeviceOwner(allowDevice=true)` | Device owner (`owner_id` or `device_shares.role = 'owner'`), superuser, or matching device JWT | Shared viewers, other users, other devices, scoped tokens |
| `RequireDeviceOwner(allowDevice=false)` | Device owner (`owner_id` or `device_shares.role = 'owner'`) or superuser only | Shared viewers, devices, other users, scoped tokens |
| `RequireRouteRead` | Owner/shared viewer, superuser, matching device JWT, anonymous if `is_public = true` and `allowAnonPublic = true` (`GET /v1/route/{fullname}`, `/files`, `/share_signature`, `/qcamera.m3u8`, `/connectdata/*`), and (when enabled) route-scoped `media:<dongle>\|<route_id>` token | Unauthorized users/devices, other routes/dongles, `upload:*` tokens |
| `RequireRouteWrite` | Device owner (`owner_id` or `device_shares.role = 'owner'`) or superuser only (`PATCH`, `POST`/`DELETE /preserve`, `DELETE /connectdata/delete/*`) | Anonymous (even if route is public), shared viewers, devices, **all scoped tokens** |
| `RequireUploadDevice` | Matching device JWT or `upload:<dongle>` scoped token | Anonymous, users, other devices, `media:*` tokens |

`internal/api/authz_matrix_test.go` verifies 30+ endpoints against all 7 principal classes (anonymous, guest user, shared `viewer`, other device, owner, superuser, scoped media/upload tokens) plus `TestFrontendContractCompat`. `internal/api/security_test.go` verifies server-side logout revocation, PKCE GitHub OAuth login/callback, `/maps/*` hardening, `TRUSTED_PROXY_HEADER`, and `Cache-Control: no-store`. `internal/api/openapi_contract_test.go` validates all implemented Comma endpoints against `comma-openapi.json` and enforces 1:1 `chi.Walk` parity with `internal/api/openapi.json`.

---

## 4. Object Storage & Streaming Media Pipeline

### `ObjectStore` Abstraction (`internal/storage/`)
- **`S3Store`** (`s3.go`): Uses `aws-sdk-go-v2` with path-style addressing (`S3_PATH_STYLE=true`) and `RequestChecksumCalculationWhenRequired` / `ResponseChecksumValidationWhenRequired` for Ceph RGW / Silo / MinIO compatibility. Uses `manager.Uploader` with `8 MiB` part size and concurrency `2` so uploads stream without buffering full files in RAM.
- **`MemoryStore`** (`memory.go`): In-memory implementation with full byte-`Range` support for unit and AuthZ matrix tests.

### Canonical Key Hierarchy & Prefix Separation (`internal/storage/keys.go`)
All keys are built through strict regex allowlist helpers (`DongleIDRe`, `RouteIDRe`, `SegmentNumRe`, `RawUploadRe`, `DerivedFileRe`, `SafeTokenRe`) that reject path traversal and slashes in tokens:

```text
devices/<dongle_id>/
  routes/<route_id>/
    segments/<NNNN>/
      raw/       {rlog.{bz2,zst}, qlog.{bz2,zst}, qcamera.ts, fcamera.hevc, dcamera.hevc, ecamera.hevc}
      derived/   {coords.json, events.json, sprite.jpg}
  boot/          <filename>            (device uploads; no slashes allowed)
  boot/derived/  <stem>.unlog          (worker-only derived output)
  crash/<log_id>/<commit>/<name>
```

Device upload endpoints (`/connectincoming/...`) only invoke `RawSegmentKey`, `BootlogKey`, and `CrashlogKey`, making it structurally impossible for devices to write under any `derived/` prefix.

### Streaming Upload & Download Behavior
- **Uploads (`internal/api/uploads.go`)**: Enforces `MaxUploadBytes` (default `500 MiB`) via `http.MaxBytesReader` wrapped in a `countingReader` and streams directly into `S3Store.Put`. Updates `devices.storage_bytes`, upserts the segment/log row, and enqueues a durable `ingest_jobs` row.
- **Downloads (`internal/api/media.go`, `uploads.go`)**: Streams directly from S3 with native HTTP `Range` passthrough (`206 Partial Content`, `Content-Range`, `Accept-Ranges: bytes`, `ETag`).
- **HLS playlists (`GET /v1/route/{fullname}/qcamera.m3u8`)**: Generated dynamically from DB segment rows and probed `qcam_duration_sec` values, inserting `#EXT-X-DISCONTINUITY` on segment gaps and signing segment URLs with a route-scoped `media:<dongle>|<route_id>` token.
- **Stitched video (`GET /connectdata/download/{dongle}/{route}/{file_type}`)**: Streams raw HEVC segments to a temporary file under `/tmp` (capped at `512 MiB` via `io.LimitReader`, returning `413` if exceeded), runs `ffmpeg.RemuxHEVCToMP4` (`h264_nvenc` if available or `libx264`, `-movflags +faststart`) behind a 2-slot semaphore (`30s` acquire timeout, `120s` encode timeout), streams the MP4 back, and removes temp files via `defer`.

---

## 5. Telemetry Ingest Pipeline (`internal/ingest/` + `internal/cereal/`)

```mermaid
sequenceDiagram
    participant Dev as openpilot Device
    participant API as HTTP API (:3112)
    participant S3 as S3 Object Store
    participant DB as PostgreSQL
    participant W as Ingest Worker

    Dev->>API: PUT /connectincoming/.../qlog.zst
    API->>S3: Stream body to .../segments/NNNN/raw/qlog.zst
    API->>DB: EnsureRoute + UpsertSegmentFile + EnqueueIngestJob(segment_log)
    API-->>Dev: 201 Created

    loop Poll every 1s
        W->>DB: ClaimNextIngestJob (FOR UPDATE SKIP LOCKED)
        W->>S3: GET raw/qlog.zst
        W->>W: Bounded partial decompress (128 MiB cap) + Cap'n Proto decode (64 MiB max msg)
        W->>S3: PUT derived/coords.json, derived/events.json, derived/sprite.jpg
        W->>DB: UpdateSegmentIngest + RecomputeRouteSummary (FOR UPDATE) + UpdateDeviceMetadata
        W->>DB: CompleteIngestJob (or FailIngestJob with attempts^2 * 5s backoff, max 5)
    end
```

### Job Handlers
- **`segment_log` (`qlog.zst` / `qlog.bz2`)**:
  - Uses `DecompressBoundedPartial` (`128 MiB` hard cap; recovers already-decoded bytes on truncated EOF streams).
  - Decodes vendored Cereal schemas (`log.capnp`, `car.capnp`, `custom.capnp`, `legacy.capnp`) via `capnp.NewDecoder` (`64 MiB` max message size).
  - Extracts `coords.json` (`t`, `lat`, `lng`, `speed`, `dist`; filters fixes via `flags%2 == 1 || hasFix`; rejects non-finite coordinates; computes haversine distance).
  - Extracts `events.json` (collapses consecutive identical `SelfdriveState` `(enabled, alertStatus)` pairs with `end_route_offset_millis`; escalates alerts when `alertSize != none && !engageable`; merges `UserBookmark` + `BookmarkButton` with a `500 ms` deduplication window sorted by `route_offset_millis`).
  - Builds `sprite.jpg` via `BuildSpriteJPEG` (up to `60` thumbnails, `128x80` Catmull-Rom resize, horizontal strip, JPEG quality `80`, skipping corrupt frames).
  - Extracts `car_fingerprint`, `git_branch`, `git_commit`, `git_remote`, `version`, and `device_type` (no `/params` extraction).
  - Calls `RecomputeRouteSummary` inside a `SELECT ... FROM routes ... FOR UPDATE` transaction so out-of-order segment arrivals aggregate deterministically without clobbering existing metadata.
- **`segment_log` (`rlog.zst` / `rlog.bz2`)**:
  - Runs `ValidateCompressedStreamHeader` on the first `64 KiB` only — avoids buffering large `rlog` files in RAM and never overwrites `qlog`-derived assets.
- **`bootlog`**:
  - Decompresses with `DecompressBoundedPartial`, decodes `Boot`/`InitData` messages into readable `.unlog` text (`launchLog`, `pstore`, `commands`), extracts `recorded_at` from `end at ...` log lines (falling back to `wallTimeNanos` if year ≥ 2018), writes to `devices/<dongle>/boot/derived/<stem>.unlog`, and updates `device_logs` and device metadata.
- **`qcam_probe`**:
  - Copies up to `200 MiB` to `/tmp`, verifies 4 aligned `0x47` MPEG-TS sync bytes (188-byte packet stride), probes duration via `ffprobe` (`10s` timeout), and updates `segments.qcam_duration_sec`.

---

## 6. Database Schema & Consistency Model

Embedded SQL migrations under `internal/db/migrations/` (`001_init.sql`, `002_segment_gps.sql`) run automatically on startup under `pg_advisory_lock(74201938123)`.

```mermaid
erDiagram
    USERS ||--o{ DEVICES : owns
    USERS ||--o{ DEVICE_SHARES : shared_with
    DEVICES ||--o{ DEVICE_SHARES : grants
    DEVICES ||--o{ ROUTES : records
    DEVICES ||--o{ DEVICE_LOGS : uploads
    DEVICES ||--o{ DEVICE_MESSAGES : receives
    ROUTES ||--o{ SEGMENTS : contains

    USERS {
        uuid id PK
        bigint github_id UK
        text name UK
        text email
        boolean is_superuser
    }
    DEVICES {
        text dongle_id PK
        uuid owner_id FK
        text public_key
        boolean uploads_allowed
        boolean is_online
        timestamptz last_ping_at
        bigint storage_bytes
        jsonb last_location
        jsonb saved_locations
    }
    DEVICE_SHARES {
        text device_dongle_id PK,FK
        uuid user_id PK,FK
        text role
    }
    ROUTES {
        text fullname PK
        text dongle_id FK
        text route_id
        boolean is_public
        boolean is_preserved
        timestamptz start_time
        timestamptz end_time
        double start_lat
        double start_lng
        double end_lat
        double end_lng
        double distance_meters
        int max_segment
        text car_fingerprint
    }
    SEGMENTS {
        text route_fullname PK,FK
        int segment_num PK
        text qlog_key
        text rlog_key
        text qcam_key
        text fcam_key
        text dcam_key
        text ecam_key
        real qcam_duration_sec
        boolean has_coords
        boolean has_events
        boolean has_sprite
        boolean has_gps
    }
    DEVICE_LOGS {
        bigint id PK
        text dongle_id FK
        text kind
        text raw_key
        text unlog_key
        timestamptz recorded_at
    }
    DEVICE_MESSAGES {
        bigint id PK
        text dongle_id FK
        jsonb payload
        timestamptz delivered_at
    }
    INGEST_JOBS {
        bigint id PK
        text kind
        jsonb payload
        text status
        int attempts
        timestamptz run_after
        text last_error
    }
```

### Schema & Store Invariants
- **Keys only, no URLs**: DB columns hold S3 object keys (`qlog_key`, `raw_key`, `unlog_key`) and booleans (`has_coords`, `has_events`, `has_sprite`, `has_gps`).
- **Store parity**: Every change to `db.Store` must keep `PostgresStore` and `MemoryStore` behaviorally identical (shared pure helpers like `computeRouteSummary` live in `internal/db/`).
- **Additive ordered migrations**: New schema changes are added as numbered `.sql` files in `internal/db/migrations/` (never mutating applied migrations).

---

## 7. Stateless Multi-Replica Architecture (`replicas >= 2` in Kubernetes)

Today, `connect-backend` runs with `replicas: 1` and `strategy: Recreate` because live Athena WebSocket state lives in pod memory. Moving to zero-downtime `RollingUpdate` and horizontal scaling requires removing five pieces of pod-local state.

### Current vs. Target Multi-Replica State Matrix

| Component | Current Status | Blocker / Change Required |
|---|---|---|
| JWT auth & AuthZ policies | Multi-replica safe | None (purely stateless) |
| DB migrations (`pg_advisory_lock`) | Multi-replica safe | None |
| S3 streaming uploads/downloads | Multi-replica safe | None (`/tmp` holds only short-lived `ffmpeg`/`ffprobe` files) |
| `device_messages` offline queue | Multi-replica safe | Uses `FOR UPDATE SKIP LOCKED` |
| `ingest_jobs` claiming & `RecomputeRouteSummary` | Multi-replica safe | **Add `locked_at` lease timeout** to reclaim `running` jobs if a pod crashes mid-ingest |
| `AthenaHub.devices` WebSocket map | **Single-replica blocker** | `POST /{dongle_id}` returns `404 device offline` if the device socket lives on another pod |
| Startup `ResetAllDevicesOffline(ctx)` | **Single-replica blocker** | Booting Pod B wipes `is_online = FALSE` for devices connected to Pod A |
| `AthenaHub.cloudlogs` ring buffer | **Single-replica gap** | Pod-local 200-entry slice returns empty/partial logs from non-owning pods |
| `authRL` & `mapsProxy` rate limiters | Soft per-pod state | Effective limits scale by `N` replicas until moved to shared counters |
| `ffmpeg` concurrency semaphore | Desired per-pod bound | Keep per-pod (bounds CPU/RAM per container) |

### Target Design: Valkey Sentinel HA (Ephemeral Coordination Plane)

Keep storage responsibilities strictly separated:
- **PostgreSQL** = durable source of truth (users, devices, routes, segments, `ingest_jobs`, offline `device_messages`).
- **Valkey** = 100% disposable ephemeral state (`--save "" --appendonly no`, no PVCs). If Valkey restarts empty, devices reconnect their WebSockets and zero durable data is lost.

Introduce a small ephemeral coordination interface (e.g. `AthenaBus`) with two implementations:
- **In-memory fallback** when `VALKEY_ADDR` is unset (zero external dependencies for local dev and unit tests).
- **Valkey Sentinel client** when `VALKEY_ADDR` / Sentinel addresses are configured in Kubernetes.

#### Cross-Pod Athena RPC Relay (No 8 KB Limit)
Real openpilot RPC replies (`takeSnapshot` base64 JPEGs, `listDataDirectory`, `getMessage`) routinely exceed PostgreSQL `NOTIFY`'s 8,000-byte limit. Using Valkey Pub/Sub + short-TTL reply channels handles multi-MB payloads with sub-millisecond latency and zero Postgres write bloat.

```mermaid
sequenceDiagram
    participant Client as API Caller / Frontend
    participant PodB as connect-backend Pod B
    participant VK as Valkey Primary
    participant PodA as connect-backend Pod A (WS Owner)
    participant Dev as openpilot Device

    Client->>PodB: POST /<dongle_id> (JSON-RPC id=42)
    PodB->>VK: SUBSCRIBE athena:reply:<req_uuid>
    PodB->>VK: PUBLISH athena:req:<dongle_id> {req_uuid, payload}
    VK-->>PodA: Deliver request
    PodA->>Dev: WebSocket Text Frame (JSON-RPC id=42)
    Dev-->>PodA: WebSocket Reply (up to 4 MiB)
    PodA->>VK: PUBLISH athena:reply:<req_uuid> <reply_bytes>
    VK-->>PodB: Deliver reply
    PodB-->>Client: 200 OK <reply_bytes>
```

#### Ephemeral Key Patterns
- **Presence heartbeat** (replaces `ResetAllDevicesOffline`):
  - `SET athena:online:<dongle_id> <pod_name> EX 30` on WebSocket connect and on each `10s` ping tick; `DEL` on clean disconnect (verified against `<pod_name>` via Lua compare-and-delete so a replaced connection never deletes the new owner's key).
  - Derive online status from `EXISTS athena:online:<dongle_id>` (with Postgres `last_ping_at` updated only as a historical timestamp).
- **Cloudlogs ring buffer**:
  - `LPUSH athena:cloudlogs:<dongle_id> <json>` + `LTRIM ... 0 199` + `EXPIRE ... 86400`.
- **Shared rate limits**:
  - Fixed-window / token-bucket counters with TTL for `/v2/auth*` per-IP limits and opt-in `/maps/*` per-user/global limits.

#### Kubernetes Valkey Sentinel Deployment Notes
If deploying via **`valkey-io/valkey-helm`** (note: unlike Bitnami's co-located sidecar pattern, `valkey-io/valkey-helm` deploys **two separate StatefulSets**: 3 Valkey data pods + 3 dedicated Sentinel pods with `quorum: 2`):
1. **Pod name & FQDN pass-through**: Pass `POD_NAME` via the Downward API so each pod sets `replica-announce-ip` / `sentinel announce-ip` to its stable headless DNS name (`<pod>.<headless-svc>.<ns>.svc.cluster.local`), paired with `sentinel resolve-hostnames yes` and `sentinel announce-hostnames yes`.
2. **Disable disk persistence**: `persistence.enabled: false` (`--save "" --appendonly no`) since all data is ephemeral.
3. **HA scheduling**: `PodAntiAffinity` across nodes/zones and `PodDisruptionBudget` (`minAvailable: 2`).
4. **Known chart gotchas to configure**:
   - **Cold-start master lookup race**: Use a recent chart release and configure `sentinel.masterLookupRetrySeconds` so a restarting former primary does not fall back to stale local master state.
   - **Sentinel probe timeouts**: Ensure probe timeouts are configurable/relaxed enough to avoid false restarts on busy nodes (early 1.0.0 defaults used a tight `1s` budget).
   - **Rolling updates**: Monitor replica sync lag during upgrades to avoid double failovers.
   - **Mandatory auth & ACLs**: The chart enables a Sentinel password and a `replicator` ACL user by default — configure `SentinelPassword` (and ACL username if enabled) in the Go client.
   - **NetworkPolicy**: Explicitly allow Sentinel↔Sentinel (`:26379`) and Sentinel↔Valkey (`:6379`) traffic if `networkPolicy.enabled: true`.

#### Alternatives Without Valkey
- **Pod-to-pod internal HTTP forwarding (recommended if not operating Valkey)**: Record `POD_IP` (Downward API) and `online_until` on the `devices` row in Postgres. When Pod B handles `POST /{dongle_id}` and does not own the socket, it proxies directly to `http://<owner_pod_ip>:9090/internal/athena/{dongle_id}`. Avoids 8 KB limits and extra cluster infrastructure.
- **Postgres `LISTEN/NOTIFY` doorbell pattern**: Store the RPC payload in a short-lived `athena_rpc` table and send only a 36-byte UUID in `NOTIFY`. Avoids the 8 KB limit, but requires a dedicated persistent `pgx.Conn` (incompatible with PgBouncer transaction pooling) and adds DB write churn for large base64 snapshots.

### Ingest Job Crash Recovery
Regardless of replica count (and especially during rolling restarts), add a `locked_at TIMESTAMPTZ` column to `ingest_jobs`:
- Set `locked_at = now()` inside `ClaimNextIngestJob`.
- Allow claiming rows where `(status = 'pending' AND run_after <= now()) OR (status = 'running' AND locked_at < now() - interval '5 minutes')` (still bounded by `attempts < 5`).

---

## 8. Security Controls & Kubernetes Deployment Topology

### Security Hardening
- **Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Strict-Transport-Security: max-age=31536000; includeSubDomains` (on `https://` `API_ENDPOINT`), and `Cache-Control: no-store` by default on JSON responses.
- **Session revocation**: `POST /auth/logout` bumps `users.token_valid_after` so previously issued unscoped user JWTs are rejected server-side.
- **Query-redacted structured logs**: JSON `slog` access logs record `r.URL.Path` only — never query strings (`?sig=`, `?code=`, `?register_token=`).
- **CORS, OAuth & proxy allowlists**: Explicit origin list derived from `FRONTEND_URL` and `API_ENDPOINT`; strict authority parsing on OAuth redirect state; opt-in `/maps/*` restricts to `GET`/`HEAD`, cleans/validates paths, and allowlists Mapbox prefixes.
- **Secret validation**: Startup fails outside `APP_ENV=test` if `SERVER_SECRET` is missing, weak/default, or <32 bytes of entropy.
- **Rate limiting**: IP limiter (`1 req/s`, burst `20`) on auth endpoints (supports optional `TRUSTED_PROXY_HEADER`, e.g. `CF-Connecting-IP`, validated via `net.ParseIP`); per-user (`200/day`) and global (`100/min`) limiters on opt-in `/maps/*`.
- **Input & resource bounds**: `MaxUploadBytes` (`500 MiB`), stitch input cap (`512 MiB`), `DefaultMaxDecompressedBytes` (`128 MiB`), `maxCapnpMsgSize` (`64 MiB`), WebSocket read limit (`4 MiB`), `qcam_probe` cap (`200 MiB`), `ffmpeg` concurrency semaphore (`2`).
- **Container hardening**: Multi-stage Alpine static binary (`CGO_ENABLED=0`), non-root UID/GID `1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.

### Kubernetes Manifests (`deploy/k8s/`)
- **Gateway API HTTPRoutes**: `openpilot-api` and `openpilot-athena` route to `connect-backend:3112` with `600s` request/backend timeouts (supporting long-lived uploads and Athena WebSockets).
- **Probes & observability**: Readiness (`/readyz`), liveness (`/healthz`), and Prometheus `/metrics` (Go/process collectors, `http_requests_in_flight`, `http_requests_total`, `http_request_duration_seconds` keyed by `chi` route pattern with no query strings, `athena_connected_devices`, `active_uploads`, `upload_bytes_total`, `connect_storage_bytes`, `ingest_jobs_total`, and `ingest_job_duration_seconds`) target the internal `:9090` port and are kept off public Gateway API `HTTPRoute`s. `backend-deployment.yaml` sets `prometheus.io/*` pod annotations, `deploy/k8s/servicemonitor.yaml` provides an optional Prometheus Operator `ServiceMonitor`, and `deploy/k8s/dashboards/` provides `connect-red.json` and `connect-app.json` Grafana dashboards.
- **Scaling transition**: Once the Valkey Sentinel (or pod-to-pod) changes in Section 7 land, switch `backend-deployment.yaml` from `replicas: 1` / `strategy: Recreate` to `replicas: >= 2` / `strategy: RollingUpdate` with a `PodDisruptionBudget`.

### Pre-Production Checklist
1. **Run live Postgres & S3 integration tests**: `S3Store` checksum handling (`RequestChecksumCalculationWhenRequired` / `ResponseChecksumValidationWhenRequired`), `comma-openapi.json` contract tests, and live integration suites (`TEST_DATABASE_URL`, `TEST_S3_ENDPOINT`) are implemented; CI runs `TestPostgresStoreLiveIntegration` against `postgres:17-alpine`. Run `TestS3StoreLiveIntegration` against cluster Ceph RGW / Silo before cutover.
2. **Customize staging/prod overlays**: Base manifests include `/tmp` `emptyDir` `sizeLimit: 2Gi`, `startupProbe`, `postgres-cnpg.yaml`, and `externalsecret.example.yaml`; `deploy/k8s/overlays/staging/` provides the staging overlay. Replace placeholder domains (`*.staging.example.com`) and Gateway `parentRefs` with real cluster values and configure `connect-backend-secrets`.
3. **CI & image publishing**: `.github/workflows/ci.yml` validates YAML, runs `go vet`/`go test -race` (with Postgres service)/`govulncheck`, scans the Docker image with Trivy, and publishes to GHCR on `main` (`:test`, `:sha-*`) and `v*` tags (`:latest`, semver) with provenance + SBOM.
4. **Stateless scaling changes**: Implement the `AthenaBus` (Valkey Sentinel or pod-to-pod internal forward), replace `ResetAllDevicesOffline` with TTL presence, and add `ingest_jobs.locked_at` crash recovery.

### Notable API Compatibility Features
- `GET /v1/devices/{dongle_id}/routes` supports `limit` and `offset` pagination and includes `share_sig`, `share_exp` (string), and `share_expiry` (int) to avoid N+1 requests.
- `GET /v1/route/{fullname}/qlog` provides a JSON Cap'n Proto event inspector for frontend self-admin (`segment`, `event`, `limit`, `offset`), with bounded decompression/rendering and `allowAnonPublic=false`.
- Offline Athena commands (`POST /{dongle_id}`) carrying a future `expiry` enqueue into `device_messages` and return `200` with `"result": "Device offline, message queued"` (inspectable via `GET /v1/devices/{dongle_id}/athena_offline_queue`).
- `GET /v1/me/turn` returns `{"iceServers": [{"urls": [...]}]}` for `openpilot-frontend` WebRTC Live View alongside `/v1/ice_servers`.
- `POST`/`DELETE /v1/route/{fullname}/preserve` return the formatted `Route` with `"success": 1` to satisfy both `comma-openapi.json` and `openpilot-frontend`.
