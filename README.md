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

The example config (`cfg.example.yaml`) contains local-development defaults. Docker needs different values for several keys because the container runs as an unprivileged user (uid 65534) and config/database/key files live under `/data/`.

```bash
# 1. Copy and edit the config for Docker
cp cfg.example.yaml cfg.yaml
# Now edit cfg.yaml. The minimum changes needed:
#
#   server.host:        "0.0.0.0"           # Docker needs 0.0.0.0, not 127.0.0.1
#   database.path:      "/data/gateway.db"   # absolute path, not "data/gateway.db"
#   crypto.age_private_key_path: "/data/age.key"  # writable by uid 65534
#   admin_auth.jwt_secret: "<your-secret>"   # generate: openssl rand -hex 32
#   bootstrap.token:    "<your-token>"       # must match GATEWAY_BOOTSTRAP_TOKEN
#
# Create a .env file with the bootstrap token:
echo 'GATEWAY_BOOTSTRAP_TOKEN=your-secure-token' > .env
# Make sure the token in .env matches bootstrap.token in cfg.yaml.

# 2. Create the data directory with correct ownership
#    The container runs as uid 65534 (nobody). The host directory must be
#    writable by that uid, otherwise SQLite will fail with "unable to open
#    database file (14)".
mkdir -p data
chown 65534:65534 data
# (If chown fails without sudo, use a root container:
#  docker run --rm -v "$(pwd)/data:/mnt" alpine:3.21 chown 65534:65534 /mnt)

# 3. Build and start
docker compose up -d --build

# 4. Verify it is running
curl http://localhost:8088/health
# {"status":"ok"}

# 5. Find the generated admin credentials in the logs
docker compose logs gateway | grep "Admin created"
# Admin created. Username: admin, Password: <random-16-chars>

# 6. Open the admin UI in your browser
# (port 8088 is mapped to container port 8080)
open http://localhost:8088
```

On first startup the gateway will:

1. Read `cfg.yaml` from `/data/cfg.yaml` (the `GATEWAY_CONFIG_PATH` env var in the Dockerfile overrides the `-config` flag default).
2. Run SQLite migrations (goose) to create all 16 tables.
3. Generate an age X25519 keypair at `crypto.age_private_key_path` if it does not exist.
4. Create an `admin` user with a random 16-character password — only if `GATEWAY_BOOTSTRAP_TOKEN` matches `bootstrap.token` AND no admin users exist yet.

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
| `--config` | `cfg.yaml` (or `$GATEWAY_CONFIG_PATH`) | Path to YAML configuration file. Falls back to the `GATEWAY_CONFIG_PATH` environment variable if set. |
| `--dev` | `false` | Enable development mode (Vite proxy + verbose logging) |
| `--port` | `0` | Override server port (`0` = use config value) |
| `--shutdown-timeout` | `30s` | Graceful shutdown drain timeout |

---

## Configuration Reference

All keys live in `cfg.yaml`. A complete example is in `cfg.example.yaml`.

### `server`

| Key | Type | Default | Description |
|---|---|---|---|
| `server.host` | `string` | `"127.0.0.1"` | IP address the HTTP server binds to. Use `"0.0.0.0"` for Docker containers — `127.0.0.1` inside a container prevents port forwarding from the host. |
| `server.port` | `int` | `8080` | TCP port the HTTP server listens on |

### `database`

| Key | Type | Default | Description |
|---|---|---|---|
| `database.path` | `string` | `"data/gateway.db"` | Path to the SQLite database file. Created automatically. Use an absolute path (e.g. `"/data/gateway.db"`) in Docker to match the volume mount. |

### `crypto`

| Key | Type | Default | Description |
|---|---|---|---|
| `crypto.age_private_key_path` | `string` | `""` | Path to the age X25519 private key file. Used for encrypting/decrypting secret aliases. Generate via `age-keygen -o /data/age.key`. Must be writable by the gateway process user (uid 65534 in Docker). If blank, secret encryption is skipped. |

### `bootstrap`

| Key | Type | Default | Description |
|---|---|---|---|
| `bootstrap.token` | `string` | `""` | Expected bootstrap token. The first admin user is created only when `GATEWAY_BOOTSTRAP_TOKEN` env var matches this value AND no admin users exist yet. If the config token is empty and `GATEWAY_BOOTSTRAP_TOKEN` is set, production startup fails with a fatal error. Dev mode (`--dev`) skips bootstrap silently. |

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

### Defense in Depth

The gateway implements multiple security layers, each enforcing a specific protection domain. Requests pass through these layers in order:

1. **Authentication** -- API tokens (prefix `gw_`) or admin sessions (JWT)
2. **Rate Limiting** -- Per-user sliding window to prevent abuse
3. **Alias Resolution** -- Age-encrypted secret retrieval (never plaintext keys in transit)
4. **Command Safety** -- AST-based shell classification with user permission levels
5. **Prompt Firewall** -- Regex-based injection detection and entropy-based secret detection
6. **Egress Policy** -- SSRF prevention with blocklist for private/cloud IPs
7. **DLP Enforcement** -- Configurable block/redact/log modes with pattern matching
8. **Response Redaction** -- Inline secret replacement in JSON and SSE responses
9. **Audit Trail** -- Immutable chain-hashed logging of all events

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

### Bootstrap Security

The bootstrap token mechanism provides controlled first-admin creation with a fail-closed security posture:

**Fail-closed behavior** -- If `bootstrap.token` is configured in `cfg.yaml` but the `GATEWAY_BOOTSTRAP_TOKEN` environment variable is not set or does not match, the gateway refuses to start in production. This prevents accidental exposure with an unconfigured bootstrap token.

**One-time use** -- The bootstrap token creates exactly one admin user. After the first admin exists in the database, subsequent startup attempts with matching tokens are ignored silently.

**Token generation** -- Generate a secure bootstrap token before first startup:

```bash
# Generate a random 32-byte token encoded as base64url
openssl rand -base64 32
```

Store the token in your secrets manager or environment configuration. Never commit it to version control.

**Production checklist**:
- [ ] Set `bootstrap.token` in `cfg.yaml` before first startup
- [ ] Set `GATEWAY_BOOTSTRAP_TOKEN` environment variable at runtime
- [ ] Delete `data/gateway.db` if you need to re-bootstrap
- [ ] Rotate the bootstrap token periodically (creates new admin, retains existing admins)

### Session Management

Admin sessions use cookie-based authentication with defense against common session attacks:

| Protection | Implementation |
|---|---|
| Session fixation prevention | Session ID regenerated on login |
| Session revocation | Immediate invalidation via revoked_at timestamp |
| Refresh token rotation | New refresh token on each refresh; old token invalidated |
| CSRF protection | Double-submit cookie pattern with X-CSRF-Token header |
| Secure cookie flags | HttpOnly, Secure (production), SameSite=Strict |
| Constant-time comparison | All token comparisons use `crypto/subtle.ConstantTimeCompare` |
| Session listing | Admins can view and revoke their own active sessions |

**Cookie configuration**:
- `Name`: `gateway_session` (configurable)
- `Path`: `/api` (API routes only, not static assets)
- `Expires`: Configurable TTL (default 1 hour)
- `HttpOnly`: `true` (prevents JavaScript access)
- `Secure`: `true` in production, `false` in development
- `SameSite`: `Strict` (strict same-site cookies)

**Revoking sessions**:
```bash
# Via API
curl -X POST /api/admin/sessions/{sessionId}/revoke \
  -H "Authorization: Bearer $JWT"
```

### Agent Integration

The gateway exposes an Anthropic-compatible API for coding agents. Below are integration patterns for common agents.

**API token management**:
Agents receive `gw_...` prefixed tokens that are stored hashed in the database. The raw token is shown only once at creation time.

```
Authorization: Bearer gw_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
# or
x-api-key: gw_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

**Provider key aliasing**:
Agents should use alias-based provider keys to avoid embedding real API keys:

```
x-provider-key: alias:anthropic-production
```

The alias `anthropic-production` must be created by an admin first. The real API key is resolved server-side and never exposed to the agent.

**Example: claude-code integration**:
```bash
export ANTHROPIC_BASE_URL=https://your-gateway.example.com/v1
export ANTHROPIC_API_KEY=gw_your_agent_token_here

claude-code
```

**Example: aider integration**:
```bash
export ANTHROPIC_API_KEY=gw_your_agent_token_here

aider --model claude-sonnet-4-20250514 \
      --openai-api-base https://your-gateway.example.com/v1
```

**Example: gateway-exec wrapper script**:
```bash
#!/bin/bash
# Gateway exec wrapper for agents

export GATEWAY_URL="${GATEWAY_URL:-https://your-gateway.example.com}"
export ANTHROPIC_API_KEY="$1"

if [ -z "$ANTHROPIC_API_KEY" ]; then
    echo "Usage: $0 <gateway-token>" >&2
    exit 1
fi

export ANTHROPIC_BASE_URL="$GATEWAY_URL/v1"
export ANTHROPIC_API_KEY

shift
exec "$@"
```

**Rate limiting**:
Agents are subject to per-user rate limiting (sliding window). The following headers are returned on each response:

```
X-RateLimit-Limit: 60
X-RateLimit-Remaining: 45
X-RateLimit-Reset: 1700000000
```

If `X-RateLimit-Remaining` reaches 0, subsequent requests return 429 until the window resets.

**Quota tracking**:
Agent token usage is tracked against per-user daily and monthly quotas. Quota usage is queryable:

```bash
curl -H "Authorization: Bearer gw_token" https://gateway/api/me/quota
```

Response:
```json
{
  "daily_used": 45000,
  "daily_limit": 100000,
  "daily_remaining": 55000,
  "monthly_used": 450000,
  "monthly_limit": 2000000,
  "monthly_remaining": 1550000,
  "resets_at": "2025-06-14T00:00:00Z"
}
```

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

The project is designed for single-binary deployment. A multi-stage Dockerfile builds the React UI in a Node stage, compiles the Go binary with the UI embedded, and produces a minimal final image running as non-root user `65534` (nobody).

### Configuration for Docker

The example config (`cfg.example.yaml`) uses local-development defaults. Docker deployments **must** change three keys:

| Key | Local default | Docker value | Why |
|---|---|---|---|
| `server.host` | `127.0.0.1` | `0.0.0.0` | Docker cannot forward host ports to a loopback-only container. `0.0.0.0` binds all interfaces inside the container. |
| `database.path` | `data/gateway.db` | `/data/gateway.db` | Relative paths resolve against the CWD (`/app`), but the volume mount is at `/data`. Use an absolute path. |
| `crypto.age_private_key_path` | `/etc/gateway/age.key` | `/data/age.key` | The container runs as uid 65534 and cannot write to `/etc/gateway/`. `/data/` is the only writable mount. |
| `admin_auth.jwt_secret` | `""` | A generated secret | The validator requires at least one of `jwt_secret` or `jwt_key_path` to be set. Generate with `openssl rand -hex 32`. |
| `bootstrap.token` | `""` | Your chosen token | Must match the `GATEWAY_BOOTSTRAP_TOKEN` environment variable. If the env var is set and the config token is empty, the gateway refuses to start (fail-closed). |

### Data directory permissions

The `./data/` bind mount must be writable by uid 65534. SQLite needs write access to create the database file, WAL journal, and migration bookkeeping:

```bash
mkdir -p data
# Option A: chown (requires root/sudo)
chown 65534:65534 data
# Option B: use a root container as a one-shot helper
docker run --rm -v "$(pwd)/data:/mnt" alpine:3.21 chown 65534:65534 /mnt
```

Without this, the container logs will show `"unable to open database file (14)"` and `log.Fatalf` will exit, causing Docker to restart it in a crash loop.

### docker-compose.yml

```yaml
services:
  gateway:
    build: .
    ports:
      - "8088:8080"                             # host:container
    volumes:
      - ./cfg.yaml:/data/cfg.yaml               # config, read-only
      - ./data:/data                            # SQLite DB + age.key
    environment:
      - GATEWAY_BOOTSTRAP_TOKEN=${GATEWAY_BOOTSTRAP_TOKEN:-}
    healthcheck:
      test: ["CMD", "wget", "--no-verbose", "--tries=1", "--spider", "http://localhost:8080/health"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
```

Key points:

- **Port mapping**: `8088:8080` — the gateway listens on 8080 inside the container, exposed as 8088 on the host. Change the host port to whatever you prefer.
- **Config is read-only**: the `cfg.yaml` mount is intentionally read-only using the `:ro` flag (not shown in compose; add `:ro` for security in production).
- **`.env` file**: docker-compose reads `GATEWAY_BOOTSTRAP_TOKEN` from a `.env` file in the project root. Create one: `echo 'GATEWAY_BOOTSTRAP_TOKEN=your-token' > .env`.
- **Non-root**: the container runs as uid 65534 with `no-new-privileges`.
- **Only `/data/` is writable**: all other paths (rootfs, `/etc/`, `/app/`) are read-only at the Docker image level.

### What the Dockerfile provides

The runtime image sets these environment variables:

| Variable | Value | Purpose |
|---|---|---|
| `GATEWAY_CONFIG_PATH` | `/data/cfg.yaml` | Overrides the `-config` flag default so the binary finds config at the mount point |
| `GATEWAY_AGE_KEY_PATH` | `/data/age.key` | Default path for auto-generated age keypair |
| `GATEWAY_BOOTSTRAP_TOKEN` | `""` (overridden at runtime) | Bootstrap token injected from host environment |

### Volumes and Persistence

| Path | Purpose | Notes |
|---|---|---|
| `./cfg.yaml` | Gateway configuration | Mount as read-only to `/data/cfg.yaml` |
| `./data/` | SQLite database directory | Persistent, contains `gateway.db` and `age.key` |
| `./data/age.key` | Age private key | Auto-generated on first boot if `crypto.age_private_key_path` is set |

**Note**: The age private key is auto-generated at `crypto.age_private_key_path` on first startup if the file doesn't exist. The `./data` volume must be persisted to retain this key across container restarts — losing it makes all encrypted secrets unrecoverable.

---

## Troubleshooting

### Docker: `cfg.yaml: no such file or directory`

**Symptom**: Container exits immediately with `failed to load config: read config file: open cfg.yaml: no such file or directory`.

**Cause**: The `GATEWAY_CONFIG_PATH` environment variable is not reaching the binary, so the `-config` flag defaults to `cfg.yaml` (relative to CWD `/app/`), not `/data/cfg.yaml`.

**Fix**: Ensure the Dockerfile sets `ENV GATEWAY_CONFIG_PATH=/data/cfg.yaml` (present in the shipped image) and that `./cfg.yaml` is mounted to `/data/cfg.yaml` in docker-compose. Verify with `docker compose exec gateway env | grep CONFIG`.

### Docker: `unable to open database file (14)`

**Symptom**: Container restarts in a loop with `failed to open database: ping database: unable to open database file (14)`.

**Cause**: SQLite cannot write to the `/data/` directory because the host bind mount is owned by root, and the container runs as uid 65534.

**Fix**: Change the host `./data/` directory ownership to 65534:
```bash
chown 65534:65534 data/
# Or if chown is denied without sudo:
docker run --rm -v "$(pwd)/data:/mnt" alpine:3.21 chown 65534:65534 /mnt
```

### Docker: `bootstrap.token is required in production`

**Symptom**: Logs show `bootstrap: bootstrap.token is required in production when GATEWAY_BOOTSTRAP_TOKEN is set` but no admin is created.

**Cause**: The `.env` file or host environment provides `GATEWAY_BOOTSTRAP_TOKEN`, but `bootstrap.token` in `cfg.yaml` is empty. The gateway requires both to match — this is a fail-closed security design.

**Fix**: Set `bootstrap.token` in `cfg.yaml` to the same value as `GATEWAY_BOOTSTRAP_TOKEN`.

### Docker: `admin_auth must have either jwt_secret or jwt_key_path set`

**Symptom**: Container crashes with `validate config: admin_auth must have either jwt_secret or jwt_key_path set (not both empty)`.

**Cause**: Both `jwt_secret` and `jwt_key_path` are empty strings in `cfg.yaml`.

**Fix**: Generate a JWT secret and set it in `cfg.yaml`:
```yaml
admin_auth:
  jwt_secret: "$(openssl rand -hex 32)"
```

### Docker: `mkdir /etc/gateway: permission denied`

**Symptom**: Logs show `bootstrap: failed to create directory "/etc/gateway": mkdir /etc/gateway: permission denied`.

**Cause**: `crypto.age_private_key_path` is set to `/etc/gateway/age.key` but the container runs as uid 65534 and cannot write to `/etc/`.

**Fix**: Change `age_private_key_path` to `/data/age.key` (writable volume mount).

### Docker: health endpoint unreachable from host (`Connection reset by peer`)

**Symptom**: `curl http://localhost:8088/health` fails with `Connection reset by peer`, but `curl http://localhost:8080/health` works from inside the container.

**Cause**: `server.host` in `cfg.yaml` is `127.0.0.1`. Docker port forwarding cannot reach loopback addresses inside the container.

**Fix**: Change `server.host` to `0.0.0.0`.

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

**Fix**: Ensure `crypto.age_private_key_path` points to a valid age private key. Generate one with `age-keygen -o /data/age.key`. The gateway auto-generates one if the file doesn't exist at startup.

### Upstream provider unavailable

**Symptom**: 502 errors with `no healthy provider available for model`.

**Causes**:
- No provider is configured for the requested model name.
- All providers for that model are disabled or in circuit-breaker state (3+ consecutive health check failures).
- The provider's health check endpoint is unreachable.

**Fix**: Check provider health via `POST /api/admin/providers/{id}/test`. Verify the provider is enabled and the `model_mapping` includes the requested model.

---

## Operator Runbooks

### Managing DLP Modes

The DLP (Data Loss Prevention) system operates in three modes:

| Mode | Behavior | When to Use |
|---|---|---|
| `block` | Requests with detected secrets are rejected (400) | Production; strict security posture |
| `redact` | Detected secrets are replaced with `[REDACTED:pattern]` before upstream | Development or permissive environments |
| `log_only` | Detected secrets are logged but the request proceeds | Debugging; audit trails |

**Enabling runtime DLP overrides**:
DLP mode can be changed at runtime without restart if `AllowRuntimeOverrides: true` is set:

```bash
# Switch to log-only mode for debugging
curl -X PUT /api/admin/security/runtime/dlp \
  -H "Authorization: Bearer $JWT" \
  -H "Content-Type: application/json" \
  -d '{"enabled":true,"mode":"log_only"}'

# Switch back to block mode
curl -X PUT /api/admin/security/runtime/dlp \
  -H "Authorization: Bearer $JWT" \
  -H "Content-Type: application/json" \
  -d '{"enabled":true,"mode":"block"}'

# Disable override (revert to config default)
curl -X PUT /api/admin/security/runtime/dlp \
  -H "Authorization: Bearer $JWT" \
  -H "Content-Type: application/json" \
  -d '{"enabled":false}'
```

**Viewing current DLP config**:
```bash
curl /api/admin/security/config \
  -H "Authorization: Bearer $JWT"
```

### Managing Approval Policies

High-risk commands can require manual approval before execution.

**Approval lifecycle**:
1. Agent submits a request containing a high-risk command
2. Gateway returns `202 Accepted` with an approval ID
3. Admin reviews the command in the UI or via API
4. Admin approves or rejects the request
5. Agent retries the request with the approval ID

**Approving a pending command**:
```bash
curl -X POST /api/admin/approvals/{approvalId}/approve \
  -H "Authorization: Bearer $JWT" \
  -H "Content-Type: application/json" \
  -d '{"reason":"Approved for production deployment"}'
```

**Rejecting a pending command**:
```bash
curl -X POST /api/admin/approvals/{approvalId}/reject \
  -H "Authorization: Bearer $JWT" \
  -H "Content-Type: application/json" \
  -d '{"reason":"Command exceeds defined scope"}'
```

**Listing pending approvals**:
```bash
curl /api/admin/approvals \
  -H "Authorization: Bearer $JWT"
```

**Automatic expiry**:
Pending approvals expire automatically after the configured TTL (default 15 minutes). The expiry service runs on a configurable interval.

### Handling Security Incidents

**Incident: Unexpected secret in request or response**:
1. Check audit logs for the affected request
2. Identify the user who submitted the request
3. Review the user's command permission level
4. Consider temporarily disabling the user via kill switch
5. Rotate the affected secret if it was a real credential

```bash
# Disable a specific user
curl -X POST /api/admin/killswitch/user/{userId} \
  -H "Authorization: Bearer $JWT" \
  -d '{"enabled":false}'

# Enable after investigation
curl -X POST /api/admin/killswitch/user/{userId} \
  -H "Authorization: Bearer $JWT" \
  -d '{"enabled":true}'
```

**Incident: SSRF attempt detected**:
1. Check audit logs for the source IP and user
2. Block the source IP at the network level if attack continues
3. Review provider configuration for misconfigured base URLs

**Incident: Kill switch activated accidentally**:
```bash
# Check current state
curl /api/admin/killswitch

# Reset to normal
curl -X POST /api/admin/killswitch \
  -H "Authorization: Bearer $JWT" \
  -H "Content-Type: application/json" \
  -d '{"state":"normal"}'
```

### Verifying Audit Chain Integrity

The audit log maintains a cryptographic chain (similar to blockchain) where each record's hash includes the previous record's hash.

**Verify the entire chain**:
```bash
curl /api/admin/logs/verify \
  -H "Authorization: Bearer $JWT"
```

Response:
```json
{
  "chain_verified": true,
  "total_records": 1523,
  "verified_records": 1523,
  "failed_records": 0,
  "first_failure": null
}
```

**Verify a specific record**:
```json
{
  "record_id": 42,
  "actor": "admin",
  "action": "secret_create",
  "record_hash": "abc123...",
  "chain_verified": true,
  "verification": {
    "valid": true,
    "reason": "hash_matches"
  }
}
```

**Export audit logs for external analysis**:
```bash
curl "/api/admin/logs?since=2025-06-01T00:00:00Z&until=2025-06-30T23:59:59Z&limit=1000" \
  -H "Authorization: Bearer $JWT"
```

---

## Security Hardening Checklist

Deploy the gateway securely with this checklist:

### Network Security
- [ ] Bind gateway to `127.0.0.1` or internal interface only (not `0.0.0.0`) **except for Docker**, where `0.0.0.0` is required for port forwarding.
- [ ] Place gateway behind a reverse proxy (nginx, Caddy) for TLS termination
- [ ] Configure firewall rules to restrict access to the gateway port
- [ ] Use network segmentation to isolate the gateway from other services

### Authentication and Authorization
- [ ] Set a strong `bootstrap.token` in `cfg.yaml` before first startup
- [ ] Set `GATEWAY_BOOTSTRAP_TOKEN` environment variable to the same value (both must match) — never hardcode it
- [ ] Delete the initial admin and create a new one with a strong password
- [ ] Enable MFA for admin accounts (if supported by your IdP)
- [ ] Rotate admin passwords regularly
- [ ] Use short session TTLs for admin accounts (1 hour or less)
- [ ] Review active sessions periodically and revoke unused ones

### Secret Management
- [ ] Generate a new age key: `age-keygen -o /etc/gateway/age.key`
- [ ] Restrict age key file permissions: `chmod 600 /etc/gateway/age.key`
- [ ] Never store raw API keys in configuration files
- [ ] Use provider key aliases instead of embedding keys in requests
- [ ] Rotate API keys periodically (at provider level, then update alias)
- [ ] Audit secret usage via the Admin UI

### Command Safety
- [ ] Set `command_permission_level: 0` (PermLow) for untrusted agents
- [ ] Set `command_permission_level: 1` (PermMedium) for agents that need package installation
- [ ] Only grant `command_permission_level: 3` (PermFull) to fully trusted agents
- [ ] Review pending approvals regularly
- [ ] Set appropriate approval TTL (15 minutes is default)

### DLP Configuration
- [ ] Set `dlp.mode: block` in production
- [ ] Enable `allow_runtime_overrides: true` for operational flexibility
- [ ] Review DLP findings in audit logs
- [ ] Add custom patterns if your environment uses non-standard secret formats

### Egress Policy
- [ ] Verify provider base URLs do not point to private IPs
- [ ] Test SSRF protections with `http://127.0.0.1` and `http://169.254.169.254`
- [ ] Configure allowed redirect targets if providers use redirects

### Monitoring and Logging
- [ ] Enable structured logging (JSON format in production)
- [ ] Ship logs to a central log aggregation system
- [ ] Set up alerts for kill switch state changes
- [ ] Monitor quota usage to detect anomalies
- [ ] Verify audit chain integrity regularly
- [ ] Review blocked command events for policy violations

### Database Security
- [ ] Place `data/` directory on an encrypted filesystem
- [ ] Back up the database regularly
- [ ] Never expose the database file directly
- [ ] Use WAL mode (enabled by default) for concurrent access

### Docker/Container Security
- [ ] Run gateway as non-root user (UID 65534 is configured in Dockerfile)
- [ ] Ensure `./data/` host directory is owned by uid 65534 (or world-writable) so SQLite can create the database
- [ ] Mount configuration as read-only (`:ro`)
- [ ] Use read-only root filesystem where possible
- [ ] Scan container images for vulnerabilities regularly
- [ ] Pin base image versions (not `latest`)

### Regular Security Reviews
- [ ] Review audit logs weekly
- [ ] Check for unauthorized session activity
- [ ] Verify audit chain integrity monthly
- [ ] Update dependencies to patch security vulnerabilities
- [ ] Review user access and remove unused accounts
- [ ] Test incident response procedures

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
