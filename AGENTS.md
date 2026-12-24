# AGENTS.md

Operational guide for coding agents working in `connect-backend`. See [README.md](README.md) for the complete file index, [API.md](API.md) for all endpoints, and [ARCH.md](ARCH.md) for system architecture and stateless scaling design.

## 1. Project Overview & Stack

`connect-backend` is a clean-sheet Go v2 backend for self-hosted openpilot Connect, replacing the legacy Rust repo at `../openpilot-backend`.

Core dependencies (see [go.mod](go.mod)):
- HTTP / routing: `github.com/go-chi/chi/v5`
- Database: `github.com/jackc/pgx/v5`
- Object storage: `github.com/aws/aws-sdk-go-v2` (path-style S3 for Ceph RGW / Silo / MinIO)
- Auth: `github.com/golang-jwt/jwt/v5`
- WebSockets (Athena): `github.com/coder/websocket`
- Compression: `github.com/klauspost/compress`
- Metrics: `github.com/prometheus/client_golang`
- Telemetry parsing: `capnproto.org/go/capnp/v3`, `golang.org/x/image`

Go toolchain compatibility: keep `go.mod` aligned with `Dockerfile` (`go 1.27`).

## 2. Repository Layout

- `cmd/server/` — Entrypoint, DB connection & embedded migrations, HTTP (`3112`) and internal metrics/health (`9090`) servers, Athena ping loop, and background ingest worker.
- `internal/api/` — HTTP/WebSocket handlers, `chi.Router` wiring (`server.go`), authorization matrix & frontend compat tests (`authz_matrix_test.go`), and OpenAPI 3.1 contract tests (`openapi_contract_test.go`, `testdata/comma-openapi.json`).
- `internal/auth/` — JWT issuance/verification (`tokens.go`) and centralized `Policy` middlewares (`middleware.go`).
- `internal/cereal/` — Vendored openpilot `.capnp` schemas (`schema/`) and generated `capnpc-go` bindings (`generate.go`, `*.capnp.go`).
- `internal/config/` — Env configuration loading, `SERVER_SECRET` entropy checks, and CORS/OAuth redirect allowlists.
- `internal/db/` — `Store` interface, `PostgresStore`, `MemoryStore`, embedded SQL migrations (`migrations/`), shared `computeRouteSummary` helper (`route_summary.go`), unit tests (`route_summary_test.go`), and env-gated live Postgres tests (`postgres_integration_test.go`).
- `internal/ffmpeg/` — Bounded-concurrency and hard-timeout HEVC→MP4 remuxing and `ffprobe` duration probing.
- `internal/ingest/` — Durable Postgres `SKIP LOCKED` worker (`worker.go`), bounded zstd/bz2 decompression with truncation recovery (`decompress.go`), `qlog` parser (`qlog.go`), `qlog` event inspector (`inspect.go`), `sprite.jpg` stitcher (`sprite.go`), and `bootlog` parser (`bootlog.go`).
- `internal/metrics/` — Prometheus registry, `chi` route-pattern HTTP middleware, Athena/upload/ingest metrics, and `/metrics` handler (internal `:9090` only).
- `internal/storage/` — Streaming `ObjectStore` (`s3.go` with `WhenRequired` checksum config, `memory.go`), strict path/key allowlist builders (`keys.go`), mock S3 protocol tests (`s3_test.go`), and env-gated live S3 tests (`s3_integration_test.go`).
- `deploy/k8s/` — Kustomize base manifests (Deployment with `/tmp` `sizeLimit`, Service, ConfigMap, Gateway API HTTPRoutes, optional `postgres-cnpg.yaml`, `externalsecret.example.yaml`) and staging overlay (`overlays/staging/`).

## 3. Non-Negotiable Architectural Invariants

1. **Centralized AuthZ**
   - Never hand-roll ownership, sharing, or superuser checks inside handlers.
   - Attach one of the centralized `Policy` middlewares in `internal/api/server.go`: `RequireUser`, `RequireAdmin`, `RequireDeviceAccess`, `RequireDeviceOwner`, `RequireRouteRead`, `RequireRouteWrite`, or `RequireUploadDevice`.
   - Every new endpoint must be added to `internal/api/authz_matrix_test.go`.
   - Route write/delete endpoints must never be public or accept scoped media/upload tokens.

2. **Streaming S3 & Prefix Separation**
   - Never buffer full uploads or downloads in RAM (500 MiB uploads stream directly to S3 via `MaxBytesReader`; downloads stream with HTTP `Range` passthrough).
   - Keep `raw/` and `derived/` prefixes strictly separated (`segments/<NNNN>/raw/` vs `segments/<NNNN>/derived/`, and `boot/` vs `boot/derived/`).
   - Device upload endpoints must never allow writing under `derived/`. Always construct keys using `internal/storage/keys.go` builders.

3. **Database Hygiene**
   - Never store full HTTP URLs in DB columns. Store S3 object keys + presence flags (`has_coords`, `has_events`, `has_sprite`, `has_gps`) and construct URLs dynamically from `API_ENDPOINT`.
   - Keep `PostgresStore` and `MemoryStore` in full behavioral parity whenever changing `db.Store`.
   - Add schema changes as ordered, additive SQL files under `internal/db/migrations/` (embedded via `go:embed`).

4. **Dropped Legacy Modules**
   - No server-rendered `useradmin` HTML (self-admin lives in `openpilot-frontend` using `/v1/*` JSON and `/v1/admin/*` for superusers).
   - No `/params` endpoint, parser, or PVC.
   - `/maps/*` proxy is strictly opt-in and only registered when `MAPBOX_TOKEN` is set.

5. **Security & Build Constraints**
   - Never log URL query strings (access logs must redact `?sig=`, `?code=`, `?register_token=`).
   - Enforce bounded decompression (`DefaultMaxDecompressedBytes`) and bounded Cap'n Proto message sizes (`maxCapnpMsgSize`).
   - Preserve `CGO_ENABLED=0` static build compatibility.

## 4. Common Commands & Workflows

```bash
# Standard verification suite
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -o bin/connect-backend ./cmd/server

# Regenerate Cap'n Proto bindings (keep capnpc-go version aligned with go.mod)
go generate ./internal/cereal/...
```

Commit style:
- Use concise `feature: ...` or conventional commit prefixes (`feat(...)`, `fix(...)`, etc.) summarizing architectural impact and test coverage.

## 5. Reference Repo & Roadmap

- **Legacy reference**: `../openpilot-backend`
  - `openpilot/cereal/*.capnp` — upstream Cereal schemas
  - `src/workers/log_parser.rs` & `bootlog_parser.rs` — `qlog`/`bootlog` extraction references
  - `tests/fixtures/comma-openapi.json` — OpenAPI contract fixture
- **Completed**:
  - Core server, centralized AuthZ + matrix tests, streaming S3, initial schema (`001_init.sql`).
  - Cap'n Proto cereal bindings, `002_segment_gps.sql`, full `qlog`/`bootlog`/`sprite.jpg` ingest, `rlog` header validation, out-of-order route summary aggregation.
  - `comma-openapi.json` contract test suite (0 divergences), mock S3 protocol tests + Ceph RGW/Silo checksum fix, env-gated live Postgres/S3 integration tests, and full `openpilot-frontend` API contract alignment (`StripSlashes`, `JWT null` public route access, `offset` pagination, Athena offline `expiry` queue, `/v1/me/turn`, `/preserve`, optional OAuth CSRF `nonce`).
  - `/v1/route/{fullname}/qlog` JSON event inspector, k8s hardening (`/tmp` `sizeLimit`, `startupProbe`, `postgres-cnpg.yaml`, `externalsecret.example.yaml`), staging Kustomize overlay, and GHCR publish CI with live Postgres service + Trivy scan.
- **Next milestones**:
  1. Customize staging/prod domains & secrets in `deploy/k8s/overlays/`, run `TestS3StoreLiveIntegration` against cluster Ceph RGW / Silo, and optionally implement stateless multi-replica Athena scaling (see [ARCH.md](ARCH.md#7-stateless-multi-replica-architecture-replicas--2-in-kubernetes)).
