# Nexora Relay

**Together, Independently.** — THE OPEN FORGE.
Independent instances. Connected developers. Open collaboration.

A lightweight relay server for federated **Nexora** instances. Instances establish an outbound long-poll connection to the relay and exchange ordinary signed NP/1 HTTP requests through a tunnel, so instances behind NAT, firewalls, or without public inbound ports can still federate.

- **Transport only** — the relay forwards the original HTTP method, path, headers, and body. NP/1 instance signatures, actor signatures, replay protection, and local authorization are still verified by the receiving Nexora instance.
- **No inbound ports on instances** — every participating instance connects outbound to the relay.
- **Lightweight** — a single Go binary with no database; the instance registry is stored in `<data_dir>/instances.json`.
- **Direct fallback** — Nexora tries the relay first and falls back to direct HTTPS when the relay cannot route a request.

The relay is part of the Nexora ecosystem but lives in its own repository so it can be deployed independently.

Official documentation (setup, relay, Cloudflare Tunnel, configuration, operations): <https://nexora-gt.github.io/docs/relay/>.

## Quick Start

### Native (Go 1.27+, no database required)

```bash
./scripts/quickstart.sh
# Windows PowerShell
.\scripts\quickstart.ps1
```

The script builds `bin/nexora-relay` (`bin/nexora-relay.exe` on Windows) and runs it with `configs/relay.local.json` if present, otherwise `configs/relay.example.json`. Check it:

```bash
curl http://localhost:19090/healthz
curl http://localhost:19090/relay/v1/status
```

Open `http://localhost:19090/admin` after setting `admin_token` in the config or `NEXORA_RELAY_ADMIN_TOKEN`.

### Docker

```bash
docker compose up --build -d
```

Environment variables for Compose: `NEXORA_RELAY_PORT` (default `19090`), `NEXORA_RELAY_EXTERNAL_URL` (default `http://localhost:19090`), `NEXORA_RELAY_REGISTRATION_TOKEN`, `NEXORA_RELAY_ADMIN_TOKEN`, `NEXORA_RELAY_TRUSTED_PROXIES`. Data is stored in the `relay-data` volume (`/var/lib/nexora-relay/instances.json`).

## Build and Run

```bash
go build -o nexora-relay ./cmd/nexora-relay
./nexora-relay --config configs/relay.example.json
```

The server applies no migrations and requires no external services. `data_dir` is created on startup and stores the hashed instance tokens in `instances.json` (mode `0600`).

## Configuration

| Setting | Environment | Default | Notes |
|---|---|---|---|
| `listen_addr` | `NEXORA_RELAY_LISTEN_ADDR` | `127.0.0.1:19090` | Listen address |
| `external_url` | `NEXORA_RELAY_EXTERNAL_URL` | `http://localhost:19090` | Public relay URL returned to instances |
| `data_dir` | `NEXORA_RELAY_DATA_DIR` | `data` | Instance registry storage |
| `registration_token` | `NEXORA_RELAY_REGISTRATION_TOKEN` | empty | Shared token required to register an instance; empty allows open registration |
| `admin_token` | `NEXORA_RELAY_ADMIN_TOKEN` | empty | Bearer token for the admin dashboard/API; when empty the admin endpoints return 503 |
| `long_poll_seconds` | `NEXORA_RELAY_LONG_POLL_SECONDS` | `25` | Maximum long-poll wait for target instances; capped at `60` to stay under Cloudflare's 100s edge timeout |
| `request_timeout_seconds` | `NEXORA_RELAY_REQUEST_TIMEOUT_SECONDS` | `20` | Maximum time a tunneled request waits for the target response; capped at `60` |
| `request_ttl_seconds` | `NEXORA_RELAY_REQUEST_TTL_SECONDS` | `request_timeout_seconds + 30` | Pending request lifetime |
| `max_body_bytes` | `NEXORA_RELAY_MAX_BODY_BYTES` | `33554432` | Maximum request body (before base64 encoding) |
| `max_response_bytes` | `NEXORA_RELAY_MAX_RESPONSE_BYTES` | `33554432` | Maximum response body from a target instance |
| `max_pending_requests` | `NEXORA_RELAY_MAX_PENDING_REQUESTS` | `10000` | Global pending tunnel request limit |
| `max_connect_bytes` | `NEXORA_RELAY_MAX_CONNECT_BYTES` | `16777216` | Soft limit on base64 request bodies returned by one `/relay/v1/connect` batch (always delivers at least one request) |
| `trusted_proxies` | `NEXORA_RELAY_TRUSTED_PROXIES` | `127.0.0.1/32,::1/128` | Trusted reverse-proxy IPs/CIDRs whose `CF-Connecting-IP`/`X-Forwarded-For` headers are used for client IP reporting; empty disables header trust |

Use HTTPS in production (terminate TLS at a reverse proxy, load balancer, or Cloudflare Tunnel in front of the relay). A public relay should set `registration_token` or otherwise gate registration.

## Cloudflare Tunnel

The relay is designed to run behind Cloudflare Tunnel (`cloudflared`). An example ingress file is provided at `configs/cloudflared.example.yml`:

```yaml
tunnel: <TUNNEL-UUID>
credentials-file: /etc/cloudflared/<TUNNEL-UUID>.json
ingress:
  - hostname: relay.example
    service: http://127.0.0.1:19090
  - service: http_status:404
```

Set `external_url` to the public HTTPS origin (`https://relay.example`) and bind `listen_addr` to `127.0.0.1:19090` (or `0.0.0.0:19090` in a container). Cloudflare terminates TLS at the edge; instances connect to the public HTTPS URL and register their own public HTTPS origins.

- **Long polling and timeouts**: `/relay/v1/connect` is a JSON long poll, not a WebSocket. Default wait is 25s and both `long_poll_seconds` and `request_timeout_seconds` are capped at 60s, keeping requests clear of Cloudflare's roughly 100-second proxy timeout (524). `max_connect_bytes` also prevents one connect batch from returning an excessively large base64 JSON response.
- **Caching**: every relay response carries `Cache-Control: no-store` and the admin page has no-store/deny-frame headers. Keep Cloudflare cache rules bypassing `/relay/*` and `/admin*`.
- **Bot protection and WAF**: do not apply Browser Integrity Check, Bot Fight Mode, managed challenges, or JS challenges to `/relay/*`, `/healthz`, or `/admin*`; Nexora instances, Git/relay clients, and the admin dashboard fetch are non-browser or API clients. Use WAF rate limiting or Cloudflare Access instead.
- **Client IP**: the relay trusts `CF-Connecting-IP` (then `True-Client-IP`, `X-Forwarded-For`, `Forwarded`, `X-Real-IP`) only from `trusted_proxies` (loopback by default). The admin overview reports each instance's `lastClientIp`, which shows the real instance address instead of `127.0.0.1` when cloudflared runs locally. If cloudflared runs in Docker, add its bridge subnet (for example `172.16.0.0/12`).
- **Admin exposure**: `/admin` and `/relay/v1/admin/overview` still require the Bearer `admin_token`. For internet-facing relays, put Cloudflare Access in front of `/admin*` (or route the admin hostname through a separate ingress rule) in addition to the token; the token is stored only in browser `sessionStorage`.
- **Upload limits**: Cloudflare's plan request-body limit (commonly 100 MB on Free/Pro) applies before the relay's 32 MB body/response limits; keep tunneled payloads below the edge limit. The relay's 32 MB limits are already below typical edge limits, but base64 inflates bodies by about 33%.
- **Header rewriting**: do not rewrite `Authorization` or NP/1 signature headers; the relay forwards those headers verbatim inside the tunnel JSON so the receiving instance can verify end-to-end signatures.
- **Health check**: use `GET /healthz` (or `/relay/v1/status`) through the tunnel to verify the origin and DNS route.

## Protocol (`np-relay/1`)

All endpoints are JSON over HTTP/HTTPS. Instance endpoints require `Authorization: Bearer <instance-token>`.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/healthz` | none | Liveness probe |
| `GET` | `/relay/v1/status` | none | Relay version, instance/pending counts, limits |
| `POST` | `/relay/v1/instances/register` | optional registration token | Register `{origin, name, registration_token}`; returns a one-time instance token |
| `POST` | `/relay/v1/instances/rotate-token` | instance token | Rotate the instance token; old token stops working immediately |
| `POST` | `/relay/v1/tunnel/request` | sender instance token | Forward an HTTP request to a registered target origin and wait for its response |
| `POST` | `/relay/v1/connect` | target instance token | Long-poll for requests addressed to this instance |
| `POST` | `/relay/v1/tunnel/response` | target instance token | Send the captured HTTP response for a delivered request |
| `GET` | `/relay/v1/admin/overview` | admin token | Relay telemetry, tunnel counters, and instance list |
| `PATCH` | `/relay/v1/admin/instances/{id}` | admin token | Enable or disable a registered instance |
| `DELETE` | `/relay/v1/admin/instances/{id}` | admin token | Remove a registered instance and revoke its token |

### Registration

```http
POST /relay/v1/instances/register
Content-Type: application/json

{"origin":"https://forge.example","name":"Forge","registration_token":""}
```

Response:

```json
{
  "instanceId": "…",
  "origin": "https://forge.example",
  "name": "Forge",
  "token": "nrel_…",
  "relay": "https://relay.example"
}
```

Only the SHA-256 hash of the token is persisted. The token is shown once; configure it on the Nexora instance with `relay_token` or save it with `nexora --config ... --register-relay` (writes `relay_token_file`).

### Tunnel request

The sender posts the original request metadata and base64 body:

```json
{
  "target": "https://other.example",
  "method": "POST",
  "path": "/federation/v1/inbox",
  "headers": {
    "Content-Type": ["application/np+json"],
    "Signature-Input": ["sig1=…"],
    "Signature": ["sig1=:…:"],
    "Nexora-Nonce": ["…"],
    "Date": ["…"]
  },
  "body": "eyJ2ZXJzaW9uIjoiMSIs…",
  "timeout_ms": 15000
}
```

The relay queues the request for the target instance. A target instance calling `/relay/v1/connect` receives up to 10 dispatched requests:

```json
{
  "requests": [
    {
      "id": "…",
      "sender": "https://forge.example",
      "method": "POST",
      "path": "/federation/v1/inbox",
      "headers": {"…": ["…"]},
      "body": "eyJ2ZXJzaW9uIjoiMSIs…"
    }
  ]
}
```

The target executes the request against its own HTTP handler (as if it had arrived directly on its public origin), then posts the response:

```http
POST /relay/v1/tunnel/response
Authorization: Bearer <target-token>

{"id":"…","status":202,"headers":{"Content-Type":["application/json"]},"body":"…"}
```

The waiting sender receives the target's original status, headers, and body with `X-Nexora-Relay-Result: proxied`. Relay-side errors use `X-Nexora-Relay-Result: error` and a JSON body `{"error":{"code":"…","message":"…"}}` (for example `target_not_registered`, `target_timeout`, `relay_busy`).

### Admin dashboard

- `GET /admin` serves a standalone, token-protected management page (dark UI, auto-refresh every 2 seconds). Enter `admin_token`; the token is kept only in `sessionStorage` and sent as `Authorization: Bearer <admin_token>`.
- `GET /relay/v1/admin/overview` returns live telemetry:
  - CPU: system load %, relay process CPU %, core count, goroutines (Windows via `GetSystemTimes`/`GetProcessTimes`; Linux via `/proc/stat` and `/proc/self/stat`)
  - RAM: system total/used/percent (Windows `GlobalMemoryStatusEx`; Linux `/proc/meminfo`) plus Go heap/sys bytes
  - Network: cumulative HTTP receive/send bytes and per-second rates computed from consecutive overview samples
  - Tunnel stats: total queued requests, proxied responses, timeouts, and target responses received
  - Instances: each registered server's origin, name, online status (seen in last 60s; disabled instances show as disabled/offline), pending request count, last client IP, last seen, registration time, and disabled state
  - Relay totals: pending tunnel requests and registered server count
- `PATCH /relay/v1/admin/instances/{id}` with `{"disabled":true|false}` suspends or re-enables an instance. A disabled instance's token is rejected with `403 instance_disabled`, it cannot be targeted (`403 target_disabled`), and queued requests for it are dropped.
- `DELETE /relay/v1/admin/instances/{id}` removes an instance from the registry and invalidates its token immediately. The admin page provides Enable/Disable and Remove buttons per server.
- Without `admin_token` configured, admin endpoints return `503 admin_not_configured`; with a missing/invalid token they return `401`.

### Security model

- **Authenticity and authorization are end-to-end.** The relay never signs or rewrites NP/1 requests. Nexora signs each request with its instance key before handing it to the relay; the target verifies the same `Signature-Input`, `Signature`, `Content-Digest`, and actor signature exactly as for direct federation.
- **Relay tokens are transport credentials only.** A compromised relay or token cannot forge NP/1 events or bypass repository permissions.
- **Path restrictions on the target.** Instances only accept tunneled POSTs to `/federation/v1/inbox` and GETs to `/federation/v1/git/bundles` (plus public GET documents such as `.well-known`); local `/api/` endpoints are not reachable through the tunnel.
- **Confidentiality boundary.** The relay forwards headers and bodies verbatim in its tunnel JSON, so a relay operator can read public and private NP/1 payloads. Use a relay you trust for private repositories (or a self-hosted relay), and use HTTPS between instances, the relay, and browsers. Private Git bundle capabilities forwarded in `Authorization` are short-lived and bound to the target instance and commit.
- **Replay and idempotency.** NP/1 nonces, timestamp windows, event IDs, and inbox deduplication remain enforced by the receiving instance across relay deliveries.

## Testing

```bash
go test ./...
go vet ./...
```

## License

Copyright (C) 2026 The Nexora Authors

Licensed under the GNU Affero General Public License v3.0 or later. See [`LICENSE`](LICENSE).
