# connect-backend

Clean-sheet Go v2 backend for self-hosted openpilot Connect.

## Key Design Decisions

- **Structural Authorization (no hand-rolled checks in handlers)**: Every route attaches one of 6 explicit authorization policies (`Public`, `UserSession`, `DeviceAccess`, `RouteRead`, `RouteWrite`, `AdminOnly`). A table-driven AuthZ matrix test suite hits every endpoint across 6 principals (anonymous, guest user, other device, owner, superuser, scoped media token).
- **Cluster-internal S3 streaming**: Replaces `minikeyvalue` with S3 (Ceph RGW / Silo / MinIO, path-style supported). Uploads stream straight to S3 bounded by a 500 MiB `LimitReader` (no full-file RAM buffering). Downloads stream with native HTTP `Range` passthrough. Raw device uploads and worker-derived assets live under separate key prefixes (`raw/` vs `derived/`).
- **Clean Postgres schema**: 8 normalized tables with `TIMESTAMPTZ`, `JSONB`, foreign keys, S3 keys instead of stored full HTTP URLs, and a durable `ingest_jobs` queue (`FOR UPDATE SKIP LOCKED`).
- **No server-rendered `useradmin` UI or `/params` PVC**: Users self-admin their own devices/routes via `/v1/*` JSON endpoints (UI lives in `openpilot-frontend`). Superusers have `/v1/admin/*`. `/maps/*` is opt-in (enabled only when `MAPBOX_TOKEN` is set).

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `APP_ENV` | `development` | `development`, `production`, or `test` |
| `PORT` | `3112` | HTTP API & WebSocket listen port |
| `METRICS_PORT` | `9090` | Internal metrics/readiness port |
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
| `REGISTRATION_ENABLED` | `true` | Allow `/v2/pilotauth` device registration |
| `OAUTH_ALLOW_LOCALHOST` | `false` | Permit `localhost`/`127.0.0.1` in OAuth redirect state |
| `MAPBOX_TOKEN` | `""` | Enables opt-in `/maps/*` proxy when set |
| `STUN_URL` | `stun:stun.l.google.com:19302` | STUN URL returned by `/v1/ice_servers` |
| `TURN_URL` | `""` | Optional TURN server URL |
| `TURN_SECRET` | `""` | Optional coturn shared secret for HMAC credentials |

## Development

```bash
go mod tidy
go vet ./...
go test -race ./...
go build ./cmd/server
```
