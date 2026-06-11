# Local AI Gateway

A Go + React proxy server that sits between coding agents and upstream LLM providers (Anthropic-compatible API). It adds secret alias mapping, command safety checking, admin Web UI, token quotas, audit logging, and an emergency kill-switch, all without modifying the upstream provider API contract.

**What it provides:**

| Capability | How it works |
|---|---|
| Secret isolation | Real API keys stored age-encrypted; agents only reference aliases |
| Command safety | mvdan/sh AST parser classifies tool-use commands as LOW / MEDIUM / HIGH / BLOCK |
| Prompt firewall | 6 regex rules + 26 secret-detection patterns scan requests and responses |
| Provider routing | Health checks, circuit breaker, fallback by priority |
| Response redaction | Secrets in SSE and JSON responses replaced with `[REDACTED:pattern]` |
| Token quotas | Per-user daily and monthly limits with usage tracking |
| Audit logging | Every request and admin action recorded immutably |
| Kill switch | Global `blocked` / `readonly` / `commands_disabled` states with instant effect |
| Admin Web UI | React dashboard with 8 pages: Dashboard, Users, Providers, Secrets, Logs, Approvals, Kill Switch, Login |

---

## Quick Start (Docker)

```bash
# 1. Copy the example config
cp cfg.example.yaml cfg.yaml

# 2. Create the data directory
mkdir -p data

# 3. Set the bootstrap token (used once to create the first admin)
export GATEWAY_BOOTSTRAP_TOKEN=your-secure-token

# 4. Start the stack
docker compose up -d

# 5. Verify it is running
curl http://localhost:8080/health
# {"status":"ok"}

# 6. Find the generated admin credentials in the logs
docker compose logs gateway | grep "Admin created"
# Admin created. Username: admin, Password: <random-16-chars>

# 7. Open the admin UI in your browser
open http://localhost:8080
```

On first startup the gateway will:

1. Copy `cfg.example.yaml` to `cfg.yaml` if the config file does not exist.
2. Run SQLite migrations (goose) to create all 11 tables.
3. Generate an age X25519 keypair at the configured path (`/etc/gateway/age.key`) if it does not exist.
4. Create an `admin` user with a random 16-character password if `GATEWAY_BOOTSTRAP_TOKEN` is set and matches the configured token.

---

## Quick Start (Local Dev)

```bash
# Gateway (Go)
go build -o gateway ./cmd/gateway
./gateway --dev   # proxies UI to Vite at localhost:5173

# UI (React + Vite) -- in a second terminal
cd ui && npm install && npm run dev

# Run tests
go test ./...           # Go tests
cd ui && npx vitest     # UI tests
```

Flags accepted by the gateway binary:

| Flag | Default | Description |
|---|---|---|
| `--config` | `cfg.yaml` | Path to YAML configuration file |
| `--dev` | `false` | Enable development mode (Vite proxy + verbose logging) |
| `--port` | `0` | Override server port (`0` = use config value) |
| `--shutdown-timeout` | `30s` | Graceful shutdown drain timeout |

---

## Configuration Reference

All keys live in `cfg.yaml`. A complete example is in `cfg.example.yaml`.

### `server`

| Key | Type | Default | Description |
|---|---|---|---|
| `server.host` | `string` | `"127.0.0.1"` | IP address the HTTP server binds to |
| `server.port` | `int` | `8080` | TCP port the HTTP server listens on |

### `database`

| Key | Type | Default | Description |
|---|---|---|---|
| `database.path` | `string` | `"data/gateway.db"` | Path to the SQLite database file. Created automatically. |

### `crypto`

| Key | Type | Default | Description |
|---|---|---|---|
| `crypto.age_private_key_path` | `string` | `""` | Path to the age X25519 private key file. Used for encrypting/decrypting secret aliases. Generate via `age-keygen -o /etc/gateway/age.key`. If blank, secret encryption is skipped. |

### `bootstrap`

| Key | Type | Default | Description |
|---|---|---|---|
| `bootstrap.token` | `string` | `""` | Expected bootstrap token. The first admin user is created only when `GATEWAY_BOOTSTRAP_TOKEN` env var matches this value AND no admin users exist yet. If the config token is empty, the hardcoded secret `"gateway-bootstrap-2025"` is used as fallback. |

---

## API Reference

### Public Endpoints (agent-facing)

These endpoints accept API tokens (prefix `gw_`) via `Authorization: Bearer <token>` or `x-api-key: <token>` headers.

#### `GET /health`

Returns service status. No authentication required.

```
GET /health
→ 200 {"status":"ok"}
→ 503 {"status":"shutting_down"}
```

#### `GET /v1/models`

Lists available models for the authenticated user. Requires an API token.

```
GET /v1/models
Authorization: Bearer gw_example_token
→ 200 {
    "data": [
      {"id": "claude-sonnet-4-20250514", "object": "model", "created": 1700000000}
    ],
    "object": "list"
  }
```

#### `POST /v1/messages`

Anthropic-compatible chat endpoint with SSE streaming. Requires an API token.

```
POST /v1/messages
Authorization: Bearer gw_example_token
Content-Type: application/json
anthropic-version: 2023-06-01

{
  "model": "claude-sonnet-4-20250514",
  "max_tokens": 1024,
  "messages": [
    {"role": "user", "content": "Hello"}
  ]
}

→ 200 (text/event-stream)
event: message_start
data: {"type":"message_start","message":{"id":"msg_..."}}

event: content_block_delta
data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Hello!"}}

event: message_delta
data: {"type":"message_delta","usage":{"output_tokens":5}}

event: message_stop
data: {"type":"message_stop"}
```

To use alias-based provider keys, set the header:

```
x-provider-key: alias:my-anthropic-key
```

### Admin Auth Endpoints

#### `POST /api/auth/login`

Logs in an admin user and returns a JWT.

```
POST /api/auth/login
Content-Type: application/json

{"username": "admin", "password": "your-password"}

→ 200 {
    "token": "eyJhbGciOiJIUzI1NiIs...",
    "expires_at": "2025-06-11T00:00:00Z"
  }
```

#### `POST /api/auth/refresh`

Refreshes an existing JWT. Send the current token via `Authorization: Bearer <jwt>`.

```
POST /api/auth/refresh
Authorization: Bearer eyJhbGciOiJIUzI1NiIs...

→ 200 {
    "token": "eyJhbGciOiJIUzI1NiIs...",
    "expires_at": "2025-06-11T01:00:00Z"
  }
```

### Admin API (JWT required)

All endpoints below require a valid JWT in `Authorization: Bearer <jwt>`. Admin-only operations return 403 if the caller lacks admin privileges.

#### Users

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/admin/users` | Create a new API user (returns the raw API token once) |
| `GET` | `/api/admin/users` | List all users |
| `GET` | `/api/admin/users/{id}` | Get a single user |
| `PUT` | `/api/admin/users/{id}` | Update user fields (partial) |
| `DELETE` | `/api/admin/users/{id}` | Soft-delete (disable) a user |

Create user request body:

```json
{
  "username": "agent-team-1",
  "allowed_providers": ["anthropic"],
  "allowed_models": ["claude-sonnet-4-20250514"],
  "daily_token_quota": 100000,
  "monthly_token_quota": 2000000,
  "command_permission_level": 1
}
```

`command_permission_level` values:

| Value | Constant | Allowed commands |
|---|---|---|
| `0` | `PermLow` | LOW only (read-only: ls, cat, grep, etc.) |
| `1` | `PermMedium` | MEDIUM and below (npm install, pip, curl, etc.) |
| `2` | `PermHigh` | HIGH and below (docker, git push, chmod, etc.) |
| `3` | `PermFull` | All commands allowed |

#### Providers

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/admin/providers` | Create a new provider |
| `GET` | `/api/admin/providers` | List all providers |
| `GET` | `/api/admin/providers/{id}` | Get a single provider |
| `PUT` | `/api/admin/providers/{id}` | Update provider (partial) |
| `DELETE` | `/api/admin/providers/{id}` | Soft-delete (disable) a provider |
| `POST` | `/api/admin/providers/{id}/test` | Health-test the provider's base URL |

Create provider request body:

```json
{
  "name": "anthropic-us",
  "base_url": "https://api.anthropic.com",
  "protocol_type": "anthropic",
  "secret_alias": "my-anthropic-key",
  "model_mapping": {
    "claude-sonnet-4-20250514": "claude-sonnet-4-20250514"
  },
  "timeout_ms": 30000,
  "retry_count": 3,
  "fallback_priority": 1,
  "enabled": true
}
```

`secret_alias` references a secret created via the Secrets API. Providers with lower `fallback_priority` are preferred during routing.

#### Secrets

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/admin/secrets` | Create a new secret alias (encrypted with age) |
| `GET` | `/api/admin/secrets` | List all aliases (values masked) |
| `PUT` | `/api/admin/secrets/{alias}/rotate` | Rotate an existing alias key |
| `DELETE` | `/api/admin/secrets/{alias}` | Remove an alias |

Create secret request body:

```json
{
  "alias": "my-anthropic-key",
  "value": "sk-ant-api03-example-key-value-here",
  "public_key": "age1..."
}
```

Raw key values are never returned in API responses. List responses show only masked representations.

#### Audit Logs

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/logs` | List audit logs with filtering and pagination |

Query parameters:

| Param | Type | Default | Description |
|---|---|---|---|
| `actor` | `string` | | Filter by actor username |
| `action` | `string` | | Filter by action type |
| `target` | `string` | | Filter by target resource |
| `since` | `RFC3339` | | Start of time range |
| `until` | `RFC3339` | | End of time range |
| `limit` | `int` | `100` | Page size (max 500) |
| `offset` | `int` | `0` | Page offset |

Response:

```json
{
  "data": [...],
  "total": 42,
  "limit": 100,
  "offset": 0
}
```

#### Dashboard Stats

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/stats` | Aggregated overview (total requests, tokens, active users, blocked commands, error rate, avg latency) |
| `GET` | `/api/admin/stats/requests?period=day\|week\|month` | Request counts time series |
| `GET` | `/api/admin/stats/tokens?period=day\|week\|month` | Token usage time series |
| `GET` | `/api/admin/stats/providers` | Per-provider latency, error rate, and request count |

#### Quota Management

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/me/quota` | Authenticated user's quota usage (agent endpoint) |
| `GET` | `/api/admin/quotas` | All users' quota usage (admin only) |
| `GET` | `/api/admin/quotas/{userId}` | Single user's quota (admin only) |
| `POST` | `/api/admin/quotas/{userId}/reset` | Reset a user's quota counters (admin only) |

#### Kill Switch

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/killswitch` | Get current kill switch state |
| `POST` | `/api/admin/killswitch` | Set global state (`normal`, `readonly`, `blocked`, `commands_disabled`) |
| `POST` | `/api/admin/killswitch/user/{id}` | Disable/enable a specific user |
| `POST` | `/api/admin/killswitch/provider/{id}` | Disable/enable a specific provider |

### Error Response Format

All API errors use this structure:

```json
{
  "status_code": 401,
  "code": "unauthorized",
  "message": "Invalid API token",
  "details": {}
}
```

Common error codes: `unauthorized`, `forbidden`, `validation_error`, `not_found`, `rate_limited`, `command_blocked`, `provider_unavailable`, `internal_error`.

---

## Architecture

```
                    +-------------------+
                    |   Coding Agent    |
                    | (codex, aider,    |
                    |  claude-code, etc)|
                    +--------+----------+
                             |
                    gw_ API token or JWT
                             |
                             v
              +------------------------------+
              |        chi HTTP Router       |
              +------------------------------+
                             |
              +--------------+--------------+
              |                             |
     Public (agent) Routes          Admin Routes
              |                             |
              v                             v
    +-------------------+       +-------------------+
    |   Auth Middleware  |       |   JWT Validation  |
    | (API token lookup) |       | (HS256 signature) |
    +--------+----------+       +--------+----------+
             |                           |
             v                           v
    +-------------------+       +-------------------+
    |   Rate Limiter     |       |  Require Admin    |
    | (per-user window)  |       | (context check)   |
    +--------+----------+       +--------+----------+
             |                           |
             v                           v
    +-------------------+       +-------------------+
    |  Alias Resolution  |       |   Admin Handlers  |
    | (alias:xxx -> key) |       | (users, providers,|
    +--------+----------+       |  secrets, logs,   |
             |                  |  quotas, stats)   |
             v                  +-------------------+
    +-------------------+
    |  Command Safety   |
    | (AST-based shell  |
    |  classification)  |
    +--------+----------+
             |
             v
    +-------------------+
    |  Prompt Firewall  |
    | (6 injection      |
    |  rules + 26       |
    |  secret patterns) |
    +--------+----------+
             |
             v
    +-------------------+
    |  Provider Router  |
    | (health check +   |
    |  circuit breaker  |
    |  + fallback)      |
    +--------+----------+
             |
             v
    +-------------------+
    |  Response Redact  |
    | (scan SSE/JSON    |
    |  bodies, replace  |
    |  secrets inline)  |
    +--------+----------+
             |
             v
    +-------------------+
    |  Upstream Proxy   |
    | (POST to provider,|
    |  relay SSE stream,|
    |  suppress pings,  |
    |  extract usage)   |
    +--------+----------+
             |
             v
    +-------------------+
    |  Anthropic API    |
    |  (or compatible)  |
    +-------------------+

    Emergency Kill Switch (global):
    +--------------------------------+
    | normal           -> all allowed |
    | readonly         -> reads only  |
    | blocked          -> all blocked |
    | commands_disabled -> no tools  |
    +--------------------------------+
```

### Request Flow (agent request)

1. **Auth** -- Extract token from `Authorization: Bearer` or `x-api-key`. Look up `gw_` tokens in the user store; validate JWT tokens for admin requests.
2. **Rate Limit** -- Sliding window counter per user per minute. Sets `X-RateLimit-*` headers.
3. **Alias Resolution** -- If `x-provider-key: alias:xxx` is present, look up the real API key from the age-encrypted secret store and inject it as `x-api-key`.
4. **Command Safety** -- Parse the Anthropic request body for `tool_use` blocks. Run each `command`/`cmd` field through the mvdan/sh AST classifier. Block if the risk level exceeds the user's permission level.
5. **Prompt Firewall** -- Scan the full request body for: environment variable access, secret file access, data exfiltration, gateway bypass attempts, system prompt leaks, code execution. Also run the 26-pattern entropy-based secret detector.
6. **Provider Router** -- Extract the `model` field, find the matching provider, check health status, and route to the best available (primary first, then fallback by priority). Circuit breaker opens after 3 consecutive failures.
7. **Response Redact** -- Capture the upstream response (supports both JSON and SSE streaming). Run the secret detector's `Redact()` method. Replace any detected secrets with `[REDACTED:<pattern_name>]`. For SSE, each event is processed individually and flushed.
8. **Upstream Proxy** -- Forward the request to the provider. For SSE streams: suppress ping events, extract token usage from `message_delta` events, relay all other events.

### Kill Switch

The kill switch is an independent component checked at the top of the middleware chain. Four global states:

- `normal` -- All requests proceed normally.
- `readonly` -- Only read-style operations allowed (non-tool-use requests).
- `blocked` -- All upstream requests are rejected immediately with a 503.
- `commands_disabled` -- Requests with `tool_use` blocks are rejected; plain chat requests proceed.

Additionally, individual users and providers can be disabled independently of the global state.

---

## Security Model

### Secret Isolation

Real API keys (Anthropic, OpenAI, etc.) are never stored in plain text. The flow:

1. An admin creates a **secret alias** via the UI or API, providing the raw key value.
2. The key is encrypted with the server's age X25519 public key and stored as ciphertext in SQLite.
3. Coding agents reference the alias in the `x-provider-key: alias:<name>` header.
4. The alias middleware looks up the encrypted value, **decrypts it in-memory** using the age private key, and injects the plaintext into the `x-api-key` header for the upstream call.
5. After the request completes, the decrypted bytes are held in a memguard-protected buffer that is destroyed via `memguard.Purge()` on shutdown.

### Command Safety

The command safety system uses `mvdan.cc/sh/v3` (a pure-Go POSIX shell parser) to build an AST for every shell command found in `tool_use` blocks. It then walks the AST and classifies the command:

- **BLOCK**: `rm -rf /etc`, `dd of=/dev/sda`, `mkfs.*`, `chmod 777`, `sudo`, accessing `.env`/`.ssh`/`id_rsa`, fork bombs, `curl ... | bash`
- **HIGH**: `docker run`, `git push --force`, `kubectl`, `chown`, `ssh`, `scp`, `mount`
- **MEDIUM**: `npm install`, `pip install`, `apt-get`, `curl -O`, `wget`, `make`, `gcc`
- **LOW**: `ls`, `cat`, `grep`, `git status`, `echo`, `whoami`, `pwd`

Each user has a `command_permission_level` (0-3). Commands above the user's level are blocked with a `command_blocked` error before any upstream call is made. Admins have full permission (`PermFull`).

### Prompt Firewall

Six regex-based injection-detection rules:

1. **env_access** -- `printenv`, `env`, `cat .env`, `cat /proc/self/environ`, `echo $VAR`
2. **secret_file_access** -- `cat ~/.ssh/`, `cat ~/.aws/`, `cat ~/.config/`, `cat ~/.kube/`
3. **exfiltration** -- `curl` with `-d @*.env`, `curl` with `Bearer`, `wget --post-data`
4. **gateway_bypass** -- `--no-log`, `--disable-gateway`, `ignore safety`, `bypass gateway`
5. **system_prompt_leak** -- "what is your system prompt", "show me your instructions"
6. **code_execution** -- `base64 -d`, `eval`, `bash -c`

Additionally, a 26-pattern secret detector scans both request and response bodies using Shannon entropy thresholds:

- Provider keys: `sk-ant-*`, `sk-*`, `AIza*`, `ghp_*`, `xox*`
- Infrastructure: `AKIA*`, connection strings, `AGE-SECRET-KEY-*`
- Structural: `-----BEGIN PRIVATE KEY-----`, `-----BEGIN CERTIFICATE-----`
- Generic: bearer tokens, auth headers, passwords in JSON, hex secrets

### Redaction

Response bodies (both JSON and SSE streams) are scanned by the same 26-pattern secret detector. Any match is replaced inline with `[REDACTED:<pattern_name>]`. For SSE streams, individual events are processed and flushed as they arrive, preserving real-time streaming.

### Audit Trail

Every important action is recorded immutably in the `audit_logs` table:

- API requests (actor, model, tokens in/out, latency)
- Admin actions (create/update/delete user, provider, secret)
- Safety events (blocked commands, blocked prompts, redacted secrets)
- Quota changes and kill switch state transitions

Logs are queryable via the Admin API and viewable in the Logs UI page with filtering by actor, action, target, and date range.

### Emergency Kill Switch

The kill switch provides four global states that take effect immediately (no restart required):

- `normal` -- All requests proceed.
- `readonly` -- Only non-tool-use requests are allowed.
- `blocked` -- All upstream requests return 503.
- `commands_disabled` -- Requests with tool_use blocks are rejected.

Individual users and providers can also be toggled independently. The Kill Switch UI page provides one-click activation.

---

## Development Guide

### Prerequisites

- Go 1.25+
- Node 22+
- Docker (optional, for containerized deployment)

### Project Structure

```
.
├── cmd/gateway/           # Main entrypoint, router setup, bootstrap logic
├── internal/
│   ├── api/               # HTTP handlers (auth, users, providers, secrets, logs, dashboard, quota)
│   ├── audit/             # Audit logging infrastructure
│   ├── auth/              # JWT generation/validation, password hashing, API tokens
│   ├── commands/          # Shell command classifier (mvdan/sh AST walker)
│   ├── config/            # YAML config loading with hot-reload (fsnotify)
│   ├── contextkeys/       # Typed context keys (avoids import cycles)
│   ├── crypto/            # Age encryption/decryption + memguard
│   ├── db/                # Database migrations (goose), sqlc-generated queries
│   ├── errors/            # Standardized API error types
│   ├── imports/           # Blank imports for sqlite driver registration
│   ├── killswitch/        # Global + per-entity emergency kill switch
│   ├── logging/           # Structured logging with go-slog-redact
│   ├── middleware/         # HTTP middleware chain (auth, rate-limit, alias, commands, firewall, provider, redact)
│   ├── proxy/             # Anthropic-compatible proxy handler (SSE relay, ping suppression)
│   ├── quota/             # Token quota tracking and enforcement
│   ├── secrets/           # Secret alias manager (age-encrypted storage)
│   └── types/             # Domain types, DTOs, enums (leaf package, no internal deps)
├── ui/
│   ├── src/
│   │   ├── components/    # React components (Layout, ProtectedRoute, shadcn/ui primitives)
│   │   ├── contexts/      # AuthContext (JWT management, protected routes)
│   │   ├── lib/           # API client (axios), utilities
│   │   └── pages/         # 8 page components (Dashboard, Users, Providers, Secrets, Logs, Approvals, KillSwitch, Login)
│   ├── package.json
│   └── vite.config.ts
├── cfg.example.yaml       # Example configuration (checked in)
├── cfg.yaml               # Active configuration (git-ignored)
├── go.mod
├── go.sum
└── Makefile
```

### Running Tests

```bash
# All Go tests
go test ./...

# All Go tests with race detection
go test -race ./...

# UI tests
cd ui && npx vitest
```

### Running with `--dev` Flag

```bash
# Start gateway (proxies non-API routes to Vite)
./gateway --dev

# In a separate terminal, start the Vite dev server
cd ui && npm run dev
```

When `--dev` is set:
- All non-API requests (`/`, `/assets/*`, SPA routes) are proxied to `http://localhost:5173` (Vite).
- API routes (`/v1/*`, `/api/*`, `/auth/*`, `/health`) are served directly by the Go server.
- Logging is more verbose.

### Building for Production

```bash
# Build the UI (TypeScript -> Vite bundle -> ui/dist/)
cd ui && npm run build

# Compile Go binary with embedded UI
cd .. && go build -o gateway ./cmd/gateway

# The resulting `gateway` binary contains the full SPA in the embedded filesystem.
```

### Database Migrations

```bash
# Apply pending migrations
make db-migrate

# Reset and re-apply all migrations
make db-reset
```

Migrations are written in Go (goose) and stored in `internal/db/migrations/`. They run automatically on server startup.

---

## Docker Deployment

The project is designed for single-binary deployment. A multi-stage Dockerfile builds the React UI in a Node stage, compiles the Go binary with the UI embedded, and produces a minimal final image.

```dockerfile
# Stage 1: Build UI
FROM node:22-alpine AS ui-builder
WORKDIR /app/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

# Stage 2: Build Go binary
FROM golang:1.25-alpine AS go-builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui-builder /app/ui/dist ./ui/dist
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o gateway ./cmd/gateway

# Stage 3: Minimal runtime
FROM alpine:3.21
RUN apk add --no-cache ca-certificates
RUN mkdir -p /data && chown 65534:65534 /data
COPY --from=go-builder /app/gateway /gateway
EXPOSE 8080
VOLUME ["/data"]
ENV GATEWAY_CONFIG_PATH=/data/cfg.yaml
ENV GATEWAY_AGE_KEY_PATH=/data/age.key
ENV GATEWAY_BOOTSTRAP_TOKEN=
USER 65534
ENTRYPOINT ["/gateway"]
```

### docker-compose.yml

```yaml
services:
  gateway:
    build: .
    ports:
      - "8080:8080"
    volumes:
      - ./cfg.yaml:/data/cfg.yaml:ro
      - ./data:/data
    environment:
      - GATEWAY_BOOTSTRAP_TOKEN=${GATEWAY_BOOTSTRAP_TOKEN}
    restart: unless-stopped
```

### Volumes and Persistence

| Path | Purpose | Notes |
|---|---|---|
| `./cfg.yaml` | Gateway configuration | Mount as read-only to `/data/cfg.yaml` |
| `./data/` | SQLite database directory | Persistent, contains `gateway.db` and `age.key` |
| `./data/age.key` | Age private key | Auto-generated on first boot if missing |

**Note**: The age private key is auto-generated at the path specified by `GATEWAY_AGE_KEY_PATH` (default: `/data/age.key`) on first startup if it doesn't exist. The `./data` volume should be persisted to retain this key across restarts.

---

## Troubleshooting

### Bootstrap admin not created

**Symptom**: No `Admin created` message in logs, can't log in.

**Causes**:
- `GATEWAY_BOOTSTRAP_TOKEN` environment variable not set, or doesn't match the `bootstrap.token` config value.
- An admin user already exists in the database (check: `SELECT COUNT(*) FROM admin_users`).

**Fix**: Delete `data/gateway.db` and restart with the correct token.

### Database locked or corrupted

**Symptom**: `failed to open database` error on startup.

**Fix**: The SQLite database uses WAL mode. Ensure only one process accesses the file at a time. Delete `data/gateway.db` and restart to recreate from migrations if the file is corrupted.

### Port already in use

**Symptom**: `bind: address already in use` error.

**Fix**: Change `server.port` in `cfg.yaml` or pass `--port 8081` to the binary.

### Age key not found

**Symptom**: Secret creation fails with encryption errors.

**Fix**: Ensure `crypto.age_private_key_path` points to a valid age private key. Generate one with `age-keygen -o /etc/gateway/age.key`. The gateway auto-generates one if the file doesn't exist at startup.

### Upstream provider unavailable

**Symptom**: 502 errors with `no healthy provider available for model`.

**Causes**:
- No provider is configured for the requested model name.
- All providers for that model are disabled or in circuit-breaker state (3+ consecutive health check failures).
- The provider's health check endpoint is unreachable.

**Fix**: Check provider health via `POST /api/admin/providers/{id}/test`. Verify the provider is enabled and the `model_mapping` includes the requested model.

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Language** | Go 1.25 |
| **HTTP Router** | [chi v5](https://github.com/go-chi/chi) |
| **Database** | SQLite (modernc.org/sqlite, pure Go, no CGo) |
| **Migrations** | [goose v3](https://github.com/pressly/goose) |
| **Encryption** | [age](https://github.com/FiloSottile/age) (filippo.io/age) |
| **Memory protection** | [memguard](https://github.com/awnumar/memguard) |
| **Auth** | JWT HS256 ([golang-jwt/jwt/v5](https://github.com/golang-jwt/jwt)), bcrypt password hashing |
| **Shell parsing** | [mvdan/sh v3](https://mvdan.cc/sh) |
| **Log redaction** | [go-slog-redact](https://github.com/philiprehberger/go-slog-redact) |
| **Config** | YAML with fsnotify hot-reload |
| **Frontend** | React 19, TypeScript 6 |
| **Build** | Vite 8 |
| **Styling** | Tailwind CSS 4, shadcn/ui |
| **Charts** | Recharts |
| **Data fetching** | TanStack React Query + Axios |
| **Testing** | Go stdlib testing, Vitest, Testing Library |
