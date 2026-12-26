# connect-backend

[![CI](https://github.com/martinl/connect-backend/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/martinl/connect-backend/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/martinl/connect-backend/badges/coverage.json)](https://github.com/martinl/connect-backend/actions/workflows/ci.yml)

Clean-sheet Go v2 backend for self-hosted openpilot Connect, replacing the legacy Rust `openpilot-backend`, `minikeyvalue`, and Redis/Sidekiq stack.

## Documentation

- **[API.md](API.md)** — Complete reference of all HTTP/WebSocket endpoints, auth policies, payloads, and status codes.
- **[ARCH.md](ARCH.md)** — System architecture, AuthZ model, streaming S3 pipeline, Cap'n Proto ingest, DB schema, and stateless multi-replica Valkey Sentinel design.
- **[AGENTS.md](AGENTS.md)** — Operational invariants and workflows for coding agents.

## Key Design Decisions

- **Structural Authorization (no hand-rolled checks in handlers)**: Every route attaches one of 6 centralized policies (`Public`, `RequireUser`, `RequireAdmin`, `RequireDeviceAccess`, `RequireRouteRead`, `RequireRouteWrite`, `RequireUploadDevice`). `TestAuthZMatrix` exercises all routes across 6 principals.
- **Cluster-internal S3 streaming**: Path-style S3 (Ceph RGW / Silo / MinIO) with `RequestChecksumCalculationWhenRequired` / `ResponseChecksumValidationWhenRequired`. Uploads stream directly via `MaxBytesReader` (500 MiB default); downloads stream with native HTTP `Range` passthrough. Raw uploads and worker-derived outputs live under strictly separated prefixes (`raw/` vs `derived/`, `boot/` vs `boot/derived/`).
- **Clean Postgres schema**: 8 normalized tables with `TIMESTAMPTZ`, `JSONB`, foreign keys, S3 keys instead of stored full HTTP URLs, and a durable `ingest_jobs` queue (`FOR UPDATE SKIP LOCKED`).
- **OpenAPI 3.1 & `openpilot-frontend` compatible**: Zero divergences against `comma-openapi.json`, `chi.Walk`-verified `GET /openapi.json` + interactive `GET /` API docs, and full `openpilot-frontend` compatibility (`JWT null` on public routes, trailing slashes via `StripSlashes`, `offset` pagination, Athena offline queueing with `expiry`, `/v1/me/turn`, `/preserve`).
- **No server-rendered `useradmin` UI or `/params` PVC**: Users self-admin their own devices/routes via `/v1/*` JSON endpoints; superusers have `/v1/admin/*`; `/maps/*` is opt-in when `MAPBOX_TOKEN` is set.

## Repository File Index

### Root & CI
| File | Purpose |
|---|---|
| `README.md` | Project overview, complete file index, environment variables, and dev/test commands |
| `API.md` | Complete HTTP/WebSocket API endpoint reference |
| `ARCH.md` | Architecture guide and stateless multi-replica design |
| `AGENTS.md` | Coding agent invariants, commands, and roadmap |
| `Dockerfile` | Multi-stage `golang:1.27-alpine` → `alpine:3.24` non-root static build (`CGO_ENABLED=0`, includes `ffmpeg`) |
| `go.mod` / `go.sum` | Go 1.27 module dependencies and checksums |
| `.gitignore` | Ignores `/bin/`, build artifacts, `.env*` (except `.env.example`), OS/editor files, and `/tmp/` |
| `.pre-commit-config.yaml` | Pre-commit hooks: whitespace/EOF/YAML/JSON checks, `gitleaks`, `hadolint`, `gofmt`, and `go vet` |
| `.github/workflows/ci.yml` | GitHub Actions CI: YAML lint, `go vet`, `go test -race` (live Postgres), coverage report/50% gate & orphan `badges` branch publish, `go build`, `govulncheck`, Trivy scan, and GHCR publish |

### Entrypoint (`cmd/server/`)
| File | Purpose |
|---|---|
| `cmd/server/main.go` | Loads config, connects Postgres & runs embedded migrations, initializes S3 store, starts HTTP (`:3112`), internal metrics/health (`:9090`: `/metrics`, `/healthz`, `/readyz`), Athena ping loop, and ingest worker with graceful shutdown |

### Kubernetes Manifests (`deploy/k8s/`)
| File | Purpose |
|---|---|
| `deploy/k8s/kustomization.yaml` | Kustomize base resource list bundling ConfigMap, Service, Deployment, and HTTPRoutes |
| `deploy/k8s/configmap.yaml` | Runtime environment defaults (placeholder hostnames/S3 endpoint to customize per environment) |
| `deploy/k8s/backend-service.yaml` | ClusterIP Service exposing ports `3112` (`http`) and `9090` (`metrics`) |
| `deploy/k8s/backend-deployment.yaml` | Hardened non-root Deployment (`readOnlyRootFilesystem`, seccomp `RuntimeDefault`, startup/readiness/liveness probes and Prometheus scrape annotations on `:9090`, `/tmp` `emptyDir` with `sizeLimit: 2Gi`) |
| `deploy/k8s/servicemonitor.yaml` | Optional Prometheus Operator `ServiceMonitor` (`monitoring.coreos.com/v1`) scraping `:9090/metrics` every `30s` |
| `deploy/k8s/httproutes.yaml` | Gateway API `HTTPRoute` manifests for `openpilot-api` and `openpilot-athena` (`600s` timeouts) |
| `deploy/k8s/postgres-cnpg.yaml` | Optional CloudNativePG `Cluster` manifest (`openpilot-db`, Postgres 17, 20 Gi storage) |
| `deploy/k8s/externalsecret.example.yaml` | External Secrets Operator v1 template for `connect-backend-secrets` |
| `deploy/k8s/overlays/staging/kustomization.yaml` | Staging Kustomize overlay (`openpilot-staging` namespace, `:test` GHCR tag) |
| `deploy/k8s/overlays/staging/configmap-patch.yaml` | Staging ConfigMap overrides (hostnames, cookie domain, S3 bucket) |
| `deploy/k8s/overlays/staging/httproutes-patch.yaml` | Staging Gateway API HTTPRoute hostname overrides |
| `deploy/k8s/overlays/staging/deployment-patch.yaml` | Staging Deployment patch (`imagePullPolicy: Always`, `/tmp` `sizeLimit: 2Gi`) |

### HTTP / WebSocket API (`internal/api/`)
| File | Purpose |
|---|---|
| `internal/api/server.go` | `Server` wiring, `chi.Router`, middleware chain (`RequestID`, `Recoverer`, `StripSlashes`, security headers, redacted access log, CORS, `Authenticate`), and route policy groups |
| `internal/api/response.go` | Shared JSON encoding, `MaxBytesReader` JSON decoding, and store-error-to-HTTP mapping helpers |
| `internal/api/health.go` | `/healthz` and `/readyz` handlers on the API router |
| `internal/api/auth_oauth.go` | IP rate limiter, `/v2/pilotauth` (query or JSON), `/v2/pilotpair`, GitHub OAuth redirect/exchange, and `/auth/logout` |
| `internal/api/admin.go` | Superuser-only `/v1/admin/{users,devices,stats,cloudlogs}` handlers |
| `internal/api/devices.go` | `/v1/me*` (incl. `/turn`), `/v1` & `/v1.1/devices/*`, stats (miles), location, sharing, bootlogs, cloudlogs, Athena offline queue, paginated routes, and navigation handlers |
| `internal/api/routes.go` | Route metadata formatting (`share_sig`/`share_exp`/`share_expiry`, `max*`/`proc*`), `/segments`, `/routes_segments`, `/qlog` inspector, `/files`, `/preserve`, `/qcamera.m3u8`, and `/share_signature` |
| `internal/api/media.go` | Streaming S3 downloads for derived/raw assets, `ffmpeg` HEVC→MP4 stitching, and route/device deletion |
| `internal/api/uploads.go` | Upload URL minting (`/upload_url`, `/upload_urls` with `headers`), streaming `PUT /connectincoming/*` handlers, `countingReader`, and `Range`-aware `streamFromS3` |
| `internal/api/athena.go` | `AthenaHub` WebSocket manager, 200-entry cloudlog ring buffer, JSON-RPC relay (`POST /{dongle_id}`), offline `expiry` queueing, and 10s ping/delivery loop |
| `internal/api/maps.go` | Opt-in `/maps/*` Mapbox proxy (enabled only when `MAPBOX_TOKEN` is set) with per-user (`200/day`) and global (`100/min`) rate limits |
| `internal/api/authz_matrix_test.go` | Table-driven AuthZ matrix (30 routes × 7 principals incl. shared `viewer`), security header checks, streaming upload policy tests, `Range` download tests, `TestFrontendContractCompat`, and `TestRouteQLogInspector` |
| `internal/api/security_test.go` | Tests server-side logout JWT revocation, `/maps/*` method/path allowlist hardening, `TRUSTED_PROXY_HEADER` rate-limit IP handling, and `Cache-Control: no-store` |
| `internal/api/metrics_test.go` | Verifies `/metrics` is not exposed on the public API router and HTTP labels use route patterns without leaking tokens/IDs |
| `internal/api/openapi.go` | Serves embedded OpenAPI 3.1 spec (`GET /openapi.json`) with `API_ENDPOINT`/`FRONTEND_URL` substitution and Scalar API docs UI (`GET /`) |
| `internal/api/openapi.json` | Complete OpenAPI 3.1.0 specification for all `connect-backend` routes (1:1 verified with `chi.Walk`) |
| `internal/api/openapi_contract_test.go` | Ported OpenAPI 3.1 JSON Schema validator (`UseNumber()` integer checking) verifying all implemented Comma endpoints and `TestOpenAPISpecRouterParity` |
| `internal/api/testdata/comma-openapi.json` | Upstream `commaai/comma-api` OpenAPI 3.1 fixture embedded for contract tests |

### Authentication & Authorization (`internal/auth/`)
| File | Purpose |
|---|---|
| `internal/auth/tokens.go` | HS512 user/scoped JWT issuance & verification, RS/ES device/register/pair JWT verification, `ScopeAllowsPath`, `GenerateDongleID`, and coturn HMAC-SHA1 credential generation |
| `internal/auth/middleware.go` | Centralized `Policy` middleware (`Authenticate` w/ `token_valid_after` revocation, `RequireUser`, `RequireAdmin`, `RequireDeviceAccess`, `RequireDeviceOwner`, `RequireRouteRead`, `RequireRouteWrite`, `RequireUploadDevice`) |
| `internal/auth/tokens_test.go` | Unit tests for JWT issuance/verification, scope boundaries, dongle ID derivation, and TURN credentials |

### Cap'n Proto Cereal Bindings (`internal/cereal/`)
| File | Purpose |
|---|---|
| `internal/cereal/generate.go` | `//go:generate` command for regenerating bindings with `capnpc-go` |
| `internal/cereal/car.capnp.go` | Generated Go bindings for `car.capnp` |
| `internal/cereal/custom.capnp.go` | Generated Go bindings for `custom.capnp` |
| `internal/cereal/legacy.capnp.go` | Generated Go bindings for `legacy.capnp` |
| `internal/cereal/log.capnp.go` | Generated Go bindings for `log.capnp` |
| `internal/cereal/schema/car.capnp` | Vendored openpilot `car.capnp` schema (with `$Go.*` annotations) |
| `internal/cereal/schema/custom.capnp` | Vendored openpilot `custom.capnp` schema (with `$Go.*` annotations) |
| `internal/cereal/schema/legacy.capnp` | Vendored openpilot `legacy.capnp` schema (with `$Go.*` annotations) |
| `internal/cereal/schema/log.capnp` | Vendored openpilot `log.capnp` schema (with `$Go.*` annotations) |
| `internal/cereal/schema/include/c++.capnp` | Vendored Cap'n Proto C++ annotations imported by cereal schemas |

### Configuration (`internal/config/`)
| File | Purpose |
|---|---|
| `internal/config/config.go` | Environment loading, `SERVER_SECRET` entropy validation (≥32 bytes), CORS origin allowlist, and OAuth redirect allowlist (2-part and 3-part `nonce` state) |
| `internal/config/config_test.go` | Unit tests for secret validation and OAuth redirect/nonce allowlisting |

### Database (`internal/db/`)
| File | Purpose |
|---|---|
| `internal/db/db.go` | `pgxpool` connection helper and advisory-locked embedded SQL migration runner (`go:embed migrations/*.sql`) |
| `internal/db/models.go` | Domain structs (`User`, `Device`, `DeviceShare`, `Route`, `RoutePatch`, `Segment`, `DeviceLog`, `DeviceMessage`, `IngestJob`, update/stats structs) |
| `internal/db/store.go` | `Store` persistence interface and sentinel errors (`ErrNotFound`, `ErrConflict`, `ErrForbidden`) |
| `internal/db/route_summary.go` | Shared pure `computeRouteSummary` helper for order-independent GPS/distance/metadata aggregation |
| `internal/db/postgres.go` | `PostgresStore` implementation using parameterized `pgx` queries, `FOR UPDATE` route summary locking, and `SKIP LOCKED` queues |
| `internal/db/memory.go` | Thread-safe `MemoryStore` mirroring `PostgresStore` semantics for unit and contract tests |
| `internal/db/migrations/001_init.sql` | Initial 8-table schema (`users`, `devices`, `device_shares`, `routes`, `segments`, `device_logs`, `device_messages`, `ingest_jobs`) |
| `internal/db/migrations/002_segment_gps.sql` | Adds `has_gps`, `start_lat`, `start_lng`, `end_lat`, and `end_lng` columns to `segments` |
| `internal/db/migrations/003_user_token_valid_after.sql` | Adds `token_valid_after` column to `users` for server-side JWT revocation on logout |
| `internal/db/migrations/004_oauth_codes.sql` | Adds `oauth_codes` table for single-use 60s mobile OAuth exchange codes (with PKCE `code_challenge`) |
| `internal/db/route_summary_test.go` | Unit tests for `computeRouteSummary` and `MemoryStore.GetDeviceStats` minutes parity |
| `internal/db/postgres_integration_test.go` | Live Postgres integration test (`TEST_DATABASE_URL`) using an isolated temporary schema, idempotent migrations, and concurrent `FOR UPDATE` / `SKIP LOCKED` checks |

### Media Transcoding (`internal/ffmpeg/`)
| File | Purpose |
|---|---|
| `internal/ffmpeg/ffmpeg.go` | Bounded-concurrency (`2` slots, `30s` acquire timeout) and hard-timeout (`120s` remux, `10s` probe) HEVC→MP4 transcoding (`h264_nvenc` / `libx264`) and `ffprobe` duration probing |

### Telemetry Ingest Pipeline (`internal/ingest/`)
| File | Purpose |
|---|---|
| `internal/ingest/decompress.go` | Bounded zstd/bz2 decompression (`128 MiB` cap), EOF truncation recovery (`DecompressBoundedPartial`), `rlog` header validation, and MPEG-TS `0x47` sync validator |
| `internal/ingest/sprite.go` | `BuildSpriteJPEG`: decodes up to 60 thumbnails, resizes to `128x80` (Catmull-Rom), stitches horizontally, encodes JPEG quality 80 |
| `internal/ingest/qlog.go` | Cap'n Proto `qlog` parser extracting `coords.json`, haversine distance, collapsed `SelfdriveState` events, 500 ms-deduped bookmarks, thumbnails, and route/device metadata |
| `internal/ingest/bootlog.go` | Cap'n Proto `bootlog` parser rendering `launchLog`/`pstore`/`commands` to `.unlog` text with regex date extraction and `wallTimeNanos` fallback |
| `internal/ingest/inspect.go` | Cap'n Proto `qlog` event inspector returning event type counts and paginated text renderings (summarizing `thumbnail` bytes, truncating huge events at 64 KiB) |
| `internal/ingest/worker.go` | Durable `ingest_jobs` polling worker dispatching `segment_log` (`qlog`/`rlog`), `bootlog`, and `qcam_probe` with quadratic retry backoff |
| `internal/ingest/decompress_test.go` | Unit tests for bounded decompression, zip-bomb rejection, and MPEG-TS sync validation |
| `internal/ingest/qlog_test.go` | Unit tests for GPS/NaN filtering, state collapsing/escalation, bookmark deduping, sprite stitching, empty/truncated zstd recovery |
| `internal/ingest/bootlog_test.go` | Unit tests for bootlog `.unlog` formatting, date regex extraction, and `wallTimeNanos` fallback |
| `internal/ingest/inspect_test.go` | Unit tests for `qlog` inspector summary, filtering/pagination, thumbnail summarization, and limit clamping |
| `internal/ingest/worker_test.go` | End-to-end worker test covering out-of-order `qlog` ingestion, `rlog` header validation, derived S3 keys, route summary, and bootlog processing |

### Prometheus Metrics (`internal/metrics/`)
| File | Purpose |
|---|---|
| `internal/metrics/metrics.go` | Dedicated Prometheus registry (Go runtime + process + app metrics incl. `connect_storage_bytes`), `chi` route-pattern HTTP middleware, Athena/upload/ingest instrumentation, and `/metrics` handler |
| `internal/metrics/metrics_test.go` | Unit tests for route-pattern labeling, query redaction, and runtime/ingest metric counters and gauges |

### Object Storage (`internal/storage/`)
| File | Purpose |
|---|---|
| `internal/storage/storage.go` | `ObjectStore` interface, `GetObjectOutput`, `ErrNotFound`, and `ErrRangeNotSatisfiable` |
| `internal/storage/s3.go` | Streaming path-style `S3Store` (`8 MiB` multipart uploads, `Range` downloads, Ceph RGW/Silo checksum compatibility) |
| `internal/storage/memory.go` | Thread-safe `MemoryStore` with full HTTP byte-`Range` support for tests |
| `internal/storage/keys.go` | Strict allowlist builders separating `raw/` vs `derived/` and `boot/` vs `boot/derived/`, plus `ContentTypeForFile` |
| `internal/storage/storage_test.go` | Unit tests for key allowlists, traversal rejection, `.unlog` content type, and `MemoryStore` range/prefix ops |
| `internal/storage/s3_test.go` | In-process `httptest` S3 protocol test verifying path-style URLs, absence of unsolicited checksum headers, pagination, ranges, and batch XML deletes |
| `internal/storage/s3_integration_test.go` | Live S3 integration test (`TEST_S3_ENDPOINT`) exercising small, streaming, and 9 MiB multipart uploads/downloads/cleanup |

| `deploy/k8s/dashboards/connect-red.json` | Grafana RED dashboard (`http_requests_total`, `http_requests_in_flight`, `http_request_duration_seconds_bucket`) |
| `deploy/k8s/dashboards/connect-app.json` | Grafana App, Storage & Tunnel dashboard (Athena, uploads, `connect_storage_bytes`, `ingest_jobs`, CNPG Postgres, Go heap, `cloudflared`) |

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `APP_ENV` | `development` | `development`, `production`, or `test` |
| `PORT` | `3112` | HTTP API & WebSocket listen port |
| `METRICS_PORT` | `9090` | Internal Prometheus `/metrics`, `/healthz`, and `/readyz` port |
| `DATABASE_URL` | `postgres://connect:connect@localhost:5432/connect?sslmode=disable` | PostgreSQL connection string |
| `SERVER_SECRET` | *(required in non-test)* | HS512 JWT signing secret (at least 32 bytes decoded/raw) |
| `API_ENDPOINT` | `http://localhost:3112` | Public base URL of this API |
| `WS_ENDPOINT` | `ws://localhost:3112` | Public WebSocket base URL for Athena |
| `FRONTEND_URL` | `http://localhost:5173` | Allowed frontend origin (CORS + OAuth redirect allowlist) |
| `S3_ENDPOINT` | *(required)* | Cluster-internal S3 endpoint URL (e.g. `http://ceph-rgw.storage.svc:80`) |
| `S3_REGION` | `us-east-1` | S3 region |
| `S3_BUCKET` | `openpilot` | S3 bucket name |
| `S3_ACCESS_KEY_ID` | *(optional if IAM)* | S3 access key |
| `S3_SECRET_ACCESS_KEY` | *(optional if IAM)* | S3 secret key |
| `S3_PATH_STYLE` | `true` | Use path-style S3 addressing (Ceph/Silo/MinIO) |
| `GITHUB_CLIENT_ID` | `""` | GitHub OAuth app client ID |
| `GITHUB_CLIENT_SECRET` | `""` | GitHub OAuth app client secret |
| `COOKIE_NAME` | `jwt` | Session cookie name |
| `COOKIE_DOMAIN` | `""` | Optional cookie domain |
| `MOBILE_OAUTH_REDIRECT_URI` | `connect://auth` | Exact allowlisted mobile OAuth callback URI for `return_to` |
| `REGISTRATION_ENABLED` | `true` | Allow `/v2/pilotauth` device registration |
| `OAUTH_ALLOW_LOCALHOST` | `false` | Permit `localhost`/`127.0.0.1` in OAuth redirect state |
| `TRUSTED_PROXY_HEADER` | `""` | Optional trusted client-IP header for auth rate limiting (e.g. `CF-Connecting-IP`); falls back to `RemoteAddr` |
| `MAPBOX_TOKEN` | `""` | Enables opt-in `/maps/*` proxy when set |
| `STUN_URL` | `stun:stun.l.google.com:19302` | STUN URL returned by `/v1/ice_servers` and `/v1/me/turn` |
| `TURN_URL` | `""` | Optional TURN server URL |
| `TURN_SECRET` | `""` | Optional coturn shared secret for HMAC credentials |
| `MAX_UPLOAD_BYTES` | `524288000` (500 MiB) | Maximum allowed streaming upload size |
| `FFMPEG_ENCODER` | *(auto: `h264_nvenc` or `libx264`)* | Force a specific `ffmpeg` H.264 video encoder |

### Live Integration Test Variables (optional)

| Variable | Default | Description |
|---|---|---|
| `TEST_DATABASE_URL` | *(skipped when unset)* | Enables `TestPostgresStoreLiveIntegration` (uses isolated temporary schema) |
| `TEST_S3_ENDPOINT` | *(skipped when unset)* | Enables `TestS3StoreLiveIntegration` (uses isolated `integration-test/<uuid>/` prefix) |
| `TEST_S3_BUCKET` | `openpilot` | Bucket for live S3 integration test |
| `TEST_S3_REGION` | `us-east-1` | Region for live S3 integration test |
| `TEST_S3_ACCESS_KEY_ID` | `""` | Access key for live S3 integration test |
| `TEST_S3_SECRET_ACCESS_KEY` | `""` | Secret key for live S3 integration test |
| `TEST_S3_PATH_STYLE` | `true` | Path-style setting for live S3 integration test |

### Promoting a Superuser

Superuser access (`/v1/admin/*` and cross-device access) is controlled by `users.is_superuser` in PostgreSQL and checked on every request (no re-login required):

```bash
kubectl -n openpilot-test exec openpilot-db-1 -c postgres -- \
  psql -U postgres -d openpilot -c "UPDATE users SET is_superuser = TRUE WHERE name = '<github-username>';"
```

## Development & Testing

```bash
# Standard verification suite
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -o bin/connect-backend ./cmd/server

# Install and run pre-commit hooks (requires brew install pre-commit hadolint)
pre-commit install
pre-commit run --all-files

# Regenerate Cap'n Proto bindings (requires capnp + capnpc-go matching go.mod)
go generate ./internal/cereal/...

# Run live Postgres & S3 integration tests
TEST_DATABASE_URL="postgres://..." go test -race -v ./internal/db/...
TEST_S3_ENDPOINT="http://..." TEST_S3_BUCKET="openpilot" \
  TEST_S3_ACCESS_KEY_ID="..." TEST_S3_SECRET_ACCESS_KEY="..." \
  go test -race -v ./internal/storage/...
```
