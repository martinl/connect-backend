# API Reference (`connect-backend`)

Complete reference of every HTTP and WebSocket endpoint served by `connect-backend` on `:3112` (`PORT`) and `:9090` (`METRICS_PORT`).

Contract compatibility is verified by:
- [openapi_contract_test.go](internal/api/openapi_contract_test.go) against [comma-openapi.json](internal/api/testdata/comma-openapi.json) (`0` divergences on all implemented Comma endpoints) and `TestOpenAPISpecRouterParity` (`chi.Walk` 1:1 parity against [openapi.json](internal/api/openapi.json)).
- [authz_matrix_test.go](internal/api/authz_matrix_test.go) (`TestAuthZMatrix` across 7 principals / 30 routes × 7 principals including shared `viewer`, and `TestFrontendContractCompat` for `openpilot-frontend`).
- [security_test.go](internal/api/security_test.go) (server-side logout JWT revocation, `/maps/*` hardening, `TRUSTED_PROXY_HEADER` rate limiting, and `Cache-Control: no-store`).

---

## Global Conventions

- **Trailing slashes**: `middleware.StripSlashes` runs before authentication, so `/v1/me` and `/v1/me/` (and all other routes) resolve identically.
- **Route identifiers (`{fullname}`)**: `{dongle_id}|{route_id}` — both raw `|` and URL-encoded `%7C`/`%7c` are accepted.
- **Authentication transports** (checked in order by `Policy.Authenticate`):
  1. `?sig=<jwt>` query parameter (scoped media/upload tokens or session tokens)
  2. Session cookie (`COOKIE_NAME`, default `jwt`, `HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS)
  3. `Authorization: JWT <token>` header
  - Missing, invalid, or literal `Authorization: JWT null` tokens are treated as **unauthenticated** (`Principal = nil`), allowing public routes (`allowAnonPublic=true`) to respond `200` while protected routes return `401`.
  - Unscoped user session JWTs issued before `users.token_valid_after` (bumped on `POST /auth/logout`) are rejected as unauthenticated.
- **Security headers**: Every response includes `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, and `Strict-Transport-Security: max-age=31536000; includeSubDomains` (when `API_ENDPOINT` uses `https://`). JSON responses set `Cache-Control: no-store` by default (unless explicitly overridden).
- **CORS**: Explicit origin allowlist derived from `FRONTEND_URL` and `API_ENDPOINT`. Allows `GET, POST, PUT, PATCH, DELETE, OPTIONS` and headers `Authorization, Content-Type, X-Requested-With, X-Request-Id`.
- **Access logging**: Logs `r.URL.Path` only — query strings (`?sig=`, `?code=`, `?register_token=`) are never logged.
- **Error format**: JSON `{"error": "<message>"}` with `Cache-Control: no-store`.
- **Rate limits**:
  - Public auth group (`/v2/pilotauth`, `/v2/auth/h/login`, `/v2/auth/h/redirect`, `/v2/auth/mobile/exchange`): `1 req/s` sustained, burst `20` per IP (uses `TRUSTED_PROXY_HEADER`, e.g. `CF-Connecting-IP`, when configured and valid; otherwise `RemoteAddr`).
  - Opt-in `/maps/*`: `200/day` per user and `100/min` global.

---

## Authentication Roles & Access Matrix

| Role / Principal | Auth Mechanism | Allowed Access | Denied Access |
|---|---|---|---|
| **Anonymous** | None (or invalid / `JWT null` / revoked token) | Public endpoints (`/healthz`, `/readyz`, `/v2/pilotauth`, `/v2/auth*`, `/auth/logout`); public route reads (`is_public = true` on `GET /v1/route/{fullname}`, `/files`, `/share_signature`, `/qcamera.m3u8`, `/connectdata/*`) | All private/user/device/admin endpoints, `GET /v1/route/{fullname}/qlog` (even on public routes), all writes/deletes |
| **Authenticated User (Guest)** | Unscoped HS512 session JWT (`users` row, no device relation) | `/v1/me*`, `/v1/ice_servers`, `/v2/pilotpair`, opt-in `GET`/`HEAD /maps/*`, public routes (including `GET /v1/route/{fullname}/qlog` on public routes) | Other users' devices/private routes, all mutating route/device actions, `/v1/admin/*` |
| **Shared Viewer (`read_access`)** | Unscoped HS512 session JWT + `device_shares.role = 'viewer'` | Everything **Guest** has + read-only access to the shared device and its routes (`GET /v1/devices/{id}`, `/stats`, `/location`, `/bootlogs`, `/cloudlogs`, `/routes*`, `/navigation/{id}/locations`, `/connectdata/bootlog/*`, all `GET` route/segment/qlog/media/stitched endpoints) | Device/route mutations (`PATCH` device/route, `/preserve`, `/unpair`, `/firehose`, `/users`, `/add_user`, `/del_user`, `/upload_urls`, `/athena_offline_queue`, navigation writes and destructive `GET /navigation/{id}/next`, Athena `POST`, `DELETE` route or device data) |
| **Device Owner** | Unscoped HS512 session JWT + `devices.owner_id` (or `device_shares.role = 'owner'`) | Full read/write/delete control over owned devices and routes: sharing (`users`/`add_user`/`del_user`), `PATCH` device/route, `/preserve`, `/unpair`, `/firehose`, Athena `POST` + offline queue, `/upload_urls`, navigation mutations, `DELETE` route/device data | Other users' devices, `/v1/admin/*`, direct device uploads (`PUT /connectincoming/*`) |
| **Superuser (Admin)** | Unscoped HS512 session JWT + `users.is_superuser = true` | Everything **Device Owner** has across **all** devices + `/v1/admin/{users,devices,stats,cloudlogs}` | Direct device uploads (`PUT /connectincoming/*` requires a device identity) |
| **Registered Device** | Device-signed RS/ES JWT (`devices.public_key`, matching `dongle_id`) | Own device reads (`RequireDeviceAccess`), own `GET /v1.4/{id}/upload_url`, own Athena WebSocket (`/ws/{id}`, `/ws/v2/{id}`), own `DELETE /v1/navigation/{id}/next`, own `PUT /connectincoming/{id}/*` (when `uploads_allowed = true`) | Other devices, user-only endpoints (`/v1/me*`, `/v2/pilotpair`, `/maps/*`), owner-only admin/mutating endpoints (`unpair`, `add_user`, `del_user`, `PATCH` device/route, `/preserve`, `DELETE` route/device, Athena `POST`, `/upload_urls`, `/athena_offline_queue`) |
| **Scoped Media Token** | HS512 JWT with `scope = "media:<dongle>\|<route_id>"` (`?sig=` / header) | Read-only media/HLS for the single matching route only (`/connectdata/<dongle>/<route_id>/*`, `/connectdata/download/<dongle>/<route_id>/*`, `/v1/route/<dongle>\|<route_id>/qcamera.m3u8`) | All other routes (even on the same dongle), other dongles, route metadata/segments/qlog, all writes/deletes, all user/device/admin endpoints |
| **Scoped Upload Token** | HS512 JWT with `scope = "upload:<dongle>"` (`?sig=` / header) | Streaming uploads for matching dongle only (`PUT /connectincoming/<dongle>/*`, raw/boot/crash prefixes only, requires `uploads_allowed = true`) | Any `derived/` path, any other dongle, all reads/deletes/admin/Athena endpoints |

---

## Authorization Policy Legend

| Policy | Allows |
|---|---|
| `Public` | Anyone (unauthenticated or authenticated) |
| `RequireUser` | Unscoped HS512 user session JWT (rejects devices and scoped tokens) |
| `RequireAdmin` | Unscoped user session JWT with `is_superuser = true` |
| `RequireDeviceAccess` | Device owner, shared viewer (`device_shares`), superuser, or matching RS/ES device JWT (read-only device endpoints) |
| `RequireDeviceOwner (allowDevice=true)` | Device owner (`owner_id` or `device_shares.role = 'owner'`), superuser, or matching RS/ES device JWT (rejects shared viewers and scoped tokens) |
| `RequireDeviceOwner (allowDevice=false)` | Device owner (`owner_id` or `device_shares.role = 'owner'`) or superuser only (rejects shared viewers, devices, and scoped tokens) |
| `RequireRouteRead` | Owner/shared viewer, superuser, matching device JWT; anonymous when `is_public = true` and `allowAnonPublic = true`; scoped `media:<dongle>\|<route_id>` token when `allowMediaToken = true` |
| `RequireRouteWrite` | Device owner (`owner_id` or `device_shares.role = 'owner'`) or superuser only (never public, never shared viewers, never devices, never scoped tokens) |
| `RequireUploadDevice` | Matching device JWT or scoped `upload:<dongle>` token (requires `uploads_allowed = true`) |

---

## 1. Internal Metrics & Health Server (`:9090`, off public ingress)

| Method | Path | Policy | Response |
|---|---|---|---|
| `GET` | `/metrics` | `Public` | `200` Prometheus text exposition format (Go/process collectors, `http_*` by `chi` route pattern with no query strings, `athena_connected_devices`, `active_uploads`, `upload_bytes_total`, `connect_storage_bytes`, `ingest_jobs_total`, `ingest_job_duration_seconds`) |
| `GET` | `/healthz` | `Public` | `200` `ok` |
| `GET` | `/readyz` | `Public` | `200` `ok` if Postgres responds to `Ping`, else `503` |

---

## 2. Public Endpoints (`:3112`)

| Method | Path | Policy | Request / Query | Response & Notes |
|---|---|---|---|---|
| `GET` | `/` | `Public` | — | Interactive Scalar API Reference UI backed by `/openapi.json` |
| `GET` | `/openapi.json` | `Public` | — | Embedded OpenAPI 3.1.0 specification with `API_ENDPOINT` and `FRONTEND_URL` injected |
| `GET` | `/healthz` | `Public` | — | `200` `{"status":"ok"}` |
| `GET` | `/readyz` | `Public` | — | `200` `{"status":"ok"}` or `503` on DB failure |
| `POST` | `/v2/pilotauth` | `Public` (IP RL) | Query params or JSON body: `imei`, `imei2`, `serial`, `public_key`, `register_token` (signed with `register=true`) | `200` `{"dongle_id":"...","access_token":""}`; `403` if `REGISTRATION_ENABLED=false`; `401` on invalid token |
| `GET` | `/v2/auth/h/login` | `Public` (IP RL) | Query: `return_to`? (safe relative path, default `/`, or `MOBILE_OAUTH_REDIRECT_URI` e.g. `connect://auth` with `code_challenge` & `code_challenge_method=S256`) | Generates CSPRNG `state` + PKCE `S256` verifier sealed in AES-GCM `HttpOnly` cookie `oauth_tx`, redirects (`302`) to GitHub OAuth |
| `GET` | `/v2/auth/h/redirect` | `Public` (IP RL) | Query: `code`, `state`; Cookie: `oauth_tx` | Verifies `state` against `oauth_tx`, exchanges `code` + `code_verifier` with GitHub; for web sets `HttpOnly` session cookie and redirects to `FRONTEND_URL + return_to`; for mobile redirects to `connect://auth?code=<60s_one_time_code>` |
| `POST` | `/v2/auth/mobile/exchange` | `Public` (IP RL) | JSON: `{"code":"...","code_verifier":"..."}` | Atomically consumes the single-use 60s mobile OAuth code, verifies app-side PKCE `code_verifier` (`S256`), and returns `200` `{"access_token":"<jwt>"}` |
| `POST` | `/auth/logout` | `Public` | — | Revokes unscoped user session JWTs server-side via `users.token_valid_after`, clears session cookie, returns `204 No Content` |

---

## 3. Authenticated User Session (`RequireUser`)

| Method | Path | Policy | Request | Response & Notes |
|---|---|---|---|---|
| `POST` | `/v2/pilotpair` | `RequireUser` | Form field: `pair_token` (device-signed JWT with `pair=true`, matching `identity`) | `200` `{"first_pair":true,"dongle_id":"..."}`; `404` if device not registered; `403` if already paired; `400` on invalid token |
| `GET` | `/v1/me` | `RequireUser` | — | `200` `{"id","user_id","email","username","regdate","points":0,"superuser"}` |
| `GET` | `/v1/me/devices` | `RequireUser` | — | `200` `Device[]` (all devices for superuser; owned/shared otherwise) |
| `GET` | `/v1/me/jwt` | `RequireUser` | — | `200` `{"jwt":"<24h HS512 token>"}` |
| `GET` | `/v1/ice_servers` | `RequireUser` | — | `200` `[{"urls":"stun:..."}, {"urls":"turn:...","username":"...","credential":"..."}]` (TURN included when `TURN_URL` + `TURN_SECRET` are set) |
| `GET` | `/v1/me/turn` | `RequireUser` | — | `200` `{"iceServers":[{"urls":["stun:..."]}, ...]}` (`openpilot-frontend` WebRTC format) |
| `GET`/`HEAD` | `/maps/*` | `RequireUser` | Proxied query | **Opt-in**: registered only when `MAPBOX_TOKEN` is set. Rejects non-`GET`/`HEAD` (`405`), rejects `..`/`@`/`\`/`?`/`#`/control chars, cleans with `path.Clean`, allowlists `/styles/`, `/v4/`, `/geocoding/`, `/directions/`, `/fonts/`, `/sprites/`, `/tilesets/`, forwards to `https://api.mapbox.com` with `access_token`, strips upstream CORS headers, enforces rate limits |

---

## 4. Superuser Admin JSON API (`RequireAdmin`)

| Method | Path | Policy | Query | Response |
|---|---|---|---|---|
| `GET` | `/v1/admin/users` | `RequireAdmin` | — | `200` `User[]` |
| `GET` | `/v1/admin/devices` | `RequireAdmin` | — | `200` `Device[]` |
| `GET` | `/v1/admin/stats` | `RequireAdmin` | — | `200` `SystemStats` (`total_users`, `total_devices`, `online_devices`, `total_routes`, `total_meters`, `total_storage_bytes`, `pending_ingest_jobs`) |
| `GET` | `/v1/admin/cloudlogs` | `RequireAdmin` | Optional `dongle_id` | `200` map of `dongle_id -> json.RawMessage[]` (in-memory ring buffer, max 200/device) |

---

## 5. Device-Scoped Endpoints (`RequireDeviceAccess` / `RequireDeviceOwner`)

### Device Management & Logs

| Method | Path | Policy | Query / Body | Response & Notes |
|---|---|---|---|---|
| `GET` | `/v1/devices/{dongle_id}` | `RequireDeviceAccess` | — | `200` OpenAPI `Device` (includes `device_type` enum, nullable `last_gps_*`, `sim_id`, `online`, `storage_bytes`, `firehose`, `eligible_features`) |
| `PATCH` | `/v1/devices/{dongle_id}` | `RequireDeviceOwner` (owner only) | JSON: `{"alias":"..."}` | `200` updated `Device` |
| `GET` | `/v1.1/devices/{dongle_id}` | `RequireDeviceAccess` | — | Same as `GET /v1/devices/{dongle_id}` |
| `PATCH` | `/v1.1/devices/{dongle_id}` | `RequireDeviceOwner` (owner only) | JSON: `{"alias":"..."}` | Same as `PATCH /v1/devices/{dongle_id}` (`openpilot-frontend` primary path) |
| `GET` | `/v1.1/devices/{dongle_id}/stats` | `RequireDeviceAccess` | — | `200` `{"all":{"distance","minutes","routes"},"week":{...},"storage_bytes":...}` (`distance` in **miles**) |
| `GET` | `/v1/devices/{dongle_id}/athena_offline_queue` | `RequireDeviceOwner` (owner only) | — | `200` `json.RawMessage[]` of pending undelivered `device_messages` payloads |
| `GET` | `/v1/devices/{dongle_id}/location` | `RequireDeviceAccess` | — | `200` `DeviceLocation` + `dongle_id`, or `{"error":"Location unavailable"}` when unset |
| `POST` | `/v1/devices/{dongle_id}/unpair` | `RequireDeviceOwner` (owner only) | — | `200` `{"success":1}` (clears owner, alias, and shares) |
| `POST` | `/v1/devices/{dongle_id}/firehose` | `RequireDeviceOwner` (owner only) | JSON: `{"firehose":bool}` | `200` `{"dongle_id":"...","firehose":bool}` |
| `GET` | `/v1/devices/{dongle_id}/users` | `RequireDeviceOwner` (owner only) | — | `200` `[{"email":"...","permission":"read_access"\|"owner"}]` (top-level array) |
| `POST` | `/v1/devices/{dongle_id}/add_user` | `RequireDeviceOwner` (owner only) | JSON: `{"email":"...","permission":"viewer"\|"owner"}` | `200` `{"success":1}` |
| `POST` | `/v1/devices/{dongle_id}/del_user` | `RequireDeviceOwner` (owner only) | JSON: `{"email":"..."}` | `200` `{"success":1}` |
| `GET` | `/v1/devices/{dongle_id}/bootlogs` | `RequireDeviceAccess` | — | `200` `DeviceLog[]` (up to 100 recent bootlogs) |
| `GET` | `/v1/devices/{dongle_id}/cloudlogs` | `RequireDeviceAccess` | — | `200` `json.RawMessage[]` (in-memory ring buffer, max 200) |
| `GET` | `/v1/devices/{dongle_id}/routes` | `RequireDeviceAccess` | Query: `limit`, `offset` | `200` `Route[]` (newest first; includes `share_sig`, `share_exp`, `share_expiry`, `max*`/`proc*`) |
| `GET` | `/v1/devices/{dongle_id}/routes_segments` | `RequireDeviceAccess` | Query: `start` (ms), `end` (ms), `limit` | `200` `RouteSegment[]` (adds `segment_numbers`, `segment_start_times`, `segment_end_times`) |
| `GET` | `/v1/devices/{dongle_id}/routes/preserved` | `RequireDeviceAccess` | — | `200` `Route[]` (preserved only, up to 100) |

### Upload URL Minting

| Method | Path | Policy | Query / Body | Response & Notes |
|---|---|---|---|---|
| `GET` | `/v1.4/{dongle_id}/upload_url` | `RequireDeviceOwner` (owner+device) | Query: `path` (e.g. `2024-02-05--16-22-28--0/qlog.zst`, `boot/...`, `crash/...`) | `200` `{"url":".../connectincoming/...","headers":{"Content-Type":"application/octet-stream","Authorization":"JWT <upload_tok>"}}`; `403` if uploads disabled |
| `POST` | `/v1/{dongle_id}/upload_urls` | `RequireDeviceOwner` (owner only) | JSON: `{"paths":["..."]}` | `200` `[{"url":".../connectincoming/...?sig=<upload_tok>","headers":{"Content-Type":"application/octet-stream"}}]` |

### Navigation

| Method | Path | Policy | Body | Response & Notes |
|---|---|---|---|---|
| `POST` | `/v1/navigation/{dongle_id}/set_destination` | `RequireDeviceOwner` (owner only) | JSON destination object | Enqueues `setNavDestination` JSON-RPC; returns `200` `{"success":true,"saved_next":true}` |
| `GET` | `/v1/navigation/{dongle_id}/next` | `RequireDeviceOwner` (owner+device) | — | Pops next queued message (unwrapping `params` if JSON-RPC envelope); returns `200` destination object or JSON string `"null"` |
| `DELETE` | `/v1/navigation/{dongle_id}/next` | `RequireDeviceOwner` (owner+device) | — | Pops next queued message; returns `200` `{"success":true,"deleted":<NavigationDestination>}` |
| `GET` | `/v1/navigation/{dongle_id}/locations` | `RequireDeviceAccess` | — | `200` saved locations JSON array |
| `PUT` | `/v1/navigation/{dongle_id}/locations` | `RequireDeviceOwner` (owner only) | Single location object (assigns integer `id`, `dongle_id`, `modified` and appends) or full JSON array | `200` `{"success":true}` |
| `DELETE` | `/v1/navigation/{dongle_id}/locations` | `RequireDeviceOwner` (owner only) | Optional `{"id":<num>}` (removes matching entry; empty body clears all) | `200` `{"success":true}` |
| `POST` | `/v1/navigation/{dongle_id}/clear_destination` | `RequireDeviceOwner` (owner only) | — | Enqueues `clearNavDestination` JSON-RPC; returns `200` `{"success":true}` |
| `POST` | `/v1/navigation/{dongle_id}/set_favorite` | `RequireDeviceOwner` (owner only) | JSON array | Overwrites `saved_locations`; returns `200` `{"success":true}` |

### Athena WebSocket & JSON-RPC Bridge

| Method | Path | Policy | Body / Protocol | Response & Notes |
|---|---|---|---|---|
| `GET` | `/ws/v2/{dongle_id}` | `RequireDeviceOwner` (owner+device) | WebSocket upgrade (4 MiB read limit) | Live device Athena connection; captures `method: "cloudlog"` into ring buffer, correlates replies by JSON-RPC `id`, sets online flag |
| `GET` | `/ws/{dongle_id}` | `RequireDeviceOwner` (owner+device) | WebSocket upgrade | Alias of `/ws/v2/{dongle_id}` |
| `POST` | `/ws/{dongle_id}` | `RequireDeviceOwner` (owner only) | JSON-RPC request (`id` required, optional `expiry` Unix sec) | Online: relays to device WS (`15s` reply timeout). Offline + future `expiry`: enqueues in `device_messages` and returns `200` `{"id":...,"jsonrpc":"2.0","result":"Device offline, message queued"}`. Offline without future `expiry`: `404` |
| `POST` | `/{dongle_id}` | `RequireDeviceOwner` (owner only) | JSON-RPC request | Alias of `POST /ws/{dongle_id}` |

### Bootlog Download & Device Data Deletion

| Method | Path | Policy | Response & Notes |
|---|---|---|---|
| `GET` | `/connectdata/bootlog/{dongle_id}/{file}` | `RequireDeviceAccess` | Streams `devices/{dongle_id}/boot/{file}` from S3 with `Range` support |
| `GET` | `/connectdata/bootlog/{dongle_id}/derived/{file}` | `RequireDeviceAccess` | Streams decoded `.unlog` bootlog `devices/{dongle_id}/boot/derived/{file}` from S3 (`text/plain; charset=utf-8`) with `Range` support |
| `DELETE` | `/connectdata/delete/{dongle_id}` | `RequireDeviceOwner` (owner only) | Deletes all S3 objects under `devices/{dongle_id}/`, resets DB rows/storage/owner, returns `200` `{"deleted_objects":<n>}` |

---

## 6. Route Read Endpoints (`RequireRouteRead`)

| Method | Path | `allowAnonPublic` | `media:<dongle>\|<route_id>` Token | Response & Notes |
|---|---|---|---|---|
| `GET` | `/v1/route/{fullname}` | Yes | No | `200` OpenAPI `Route` (includes `share_sig`, `share_exp` string, `share_expiry` int, `length` in miles, `max*`/`proc*`) |
| `GET` | `/v1/route/{fullname}/files` | Yes | No | `200` `{"cameras","dcameras","ecameras","logs","qcameras","qlogs"}` signed URL arrays ending in `/{dongle}/{route}/{seg}/{file}?sig=...` |
| `GET` | `/v1/route/{fullname}/segments` | No | No | `200` OpenAPI `Segment[]` (plus v2 flags `has_coords`, `has_events`, `has_sprite`, `has_gps`, `qcam_duration_sec`) |
| `GET` | `/v1/route/{fullname}/qlog` | No | No | Query: `segment` (default `0`), `event` (optional type filter), `limit` (default `100`, max `500`), `offset` (default `0`). Decodes segment `qlog` Cap'n Proto stream (bounded 128 MiB / 64 MiB msg) and returns `200` `{"fullname","segment","truncated_stream","total_messages","event_types","event_counts","selected_event"?,"matched_count","limit","offset","events":[{"index","type","log_mono_time","valid","text"}]}` (`thumbnail` summarized as byte count; rendered event text capped at 64 KiB). `400` bad query, `404` missing segment/qlog, `413` oversized, `422` unreadable/empty |
| `GET` | `/v1/route/{fullname}/share_signature` | Yes | No | `200` `{"exp":"<unix_sec_str>","sig":"<media_jwt>"}` |
| `GET` | `/v1/route/{fullname}/qcamera.m3u8` | Yes | Yes | `200` `application/vnd.apple.mpegurl` VOD HLS playlist with `#EXT-X-DISCONTINUITY` on segment gaps and signed `qcamera.ts` URLs |

---

## 7. Route Write & Delete Endpoints (`RequireRouteWrite`)

Never public, never shared `viewer` users, never devices, and never accept scoped media/upload tokens.

| Method | Path | Body | Response & Notes |
|---|---|---|---|
| `PATCH` | `/v1/route/{fullname}` | JSON: `{"is_public"?:bool,"is_preserved"?:bool}` | `200` updated `Route` |
| `POST` | `/v1/route/{fullname}/preserve` | — | Sets `is_preserved=true`; returns `200` formatted `Route` with `"success":1` (satisfies both OpenAPI and `openpilot-frontend`) |
| `DELETE` | `/v1/route/{fullname}/preserve` | — | Sets `is_preserved=false`; returns `200` formatted `Route` with `"success":1` |
| `DELETE` | `/connectdata/delete/{dongle_id}/{route_id}` | — | Deletes DB route + cascades segments and removes S3 prefix `devices/{dongle}/routes/{route}/`; returns `200` `{"deleted_objects":<n>}` |

---

## 8. Media Downloads (`RequireRouteRead`, `allowAnonPublic=true`, `media:<dongle>\|<route_id>` allowed)

All downloads stream directly from S3 with HTTP `Range` passthrough (`206 Partial Content`, `Accept-Ranges: bytes`, `Cache-Control: private, max-age=31536000`).

| Method | Path | S3 Source Prefix | Response |
|---|---|---|---|
| `GET` | `/connectdata/{dongle_id}/{route_id}/{segment}/coords.json` | `.../segments/<NNNN>/derived/coords.json` | `application/json` |
| `GET` | `/connectdata/{dongle_id}/{route_id}/{segment}/events.json` | `.../segments/<NNNN>/derived/events.json` | `application/json` |
| `GET` | `/connectdata/{dongle_id}/{route_id}/{segment}/sprite.jpg` | `.../segments/<NNNN>/derived/sprite.jpg` | `image/jpeg` (inline) |
| `GET` | `/connectdata/{dongle_id}/{route_id}/{segment}/{file}` | `.../segments/<NNNN>/raw/{file}` | Explicit MIME type (`video/mp2t` inline, others attachment) |
| `GET` | `/connectdata/download/{dongle_id}/{route_id}/{file_type}` | Concatenates raw `{fcamera\|dcamera\|ecamera}.hevc` | Remuxes via `ffmpeg` (2 concurrent slots, `120s` timeout, `512 MiB` input cap / `413` if exceeded) to `video/mp4` attachment with `Content-Length`; `503` if queue busy |

---

## 9. Device Streaming Uploads (`RequireUploadDevice`)

Uploads stream directly into S3 bounded by `MAX_UPLOAD_BYTES` (default `500 MiB`, returning `413` if exceeded). Keys are validated via `internal/storage/keys.go` — devices can never write under `derived/`.

| Method | Path | S3 Destination | Post-Upload Side Effects |
|---|---|---|---|
| `PUT` | `/connectincoming/{dongle_id}/{route_id}/{segment}/{file}` | `.../segments/<NNNN>/raw/{file}` | Upserts route/segment, adds `storage_bytes`, enqueues `segment_log` (`qlog.*`/`rlog.*`) or `qcam_probe` (`qcamera.ts`); returns `201` `{"key","bytes"}` |
| `PUT` | `/connectincoming/{dongle_id}/boot/{file}` | `devices/{dongle}/boot/{file}` | Inserts `device_logs` (`kind='boot'`), adds `storage_bytes`, enqueues `bootlog` ingest job; returns `201` `{"key","bytes"}` |
| `PUT` | `/connectincoming/{dongle_id}/crash/{log_id}/{commit}/{name}` | `devices/{dongle}/crash/{log_id}/{commit}/{name}` | Inserts `device_logs` (`kind='crash'`), adds `storage_bytes`; returns `201` `{"key","bytes"}` |
