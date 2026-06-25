# =============================================================================
# Stage 1: Build the React SPA UI
# =============================================================================
FROM node:22-alpine AS ui-builder
WORKDIR /app/ui

# Copy dependency manifests first for layer caching
COPY ui/package.json ui/package-lock.json ./
RUN npm ci

# Copy UI source and build configs
COPY ui/ ./
RUN npm run build

# =============================================================================
# Stage 2: Build the Go binary with embedded UI
# =============================================================================
FROM golang:1.25-alpine AS go-builder
WORKDIR /app

# Copy Go dependency manifests first for layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy full source tree
COPY . ./

# Copy built UI dist from ui-builder (required by //go:embed dist/* in ui/embed.go)
COPY --from=ui-builder /app/ui/dist/ ui/dist/

# Build statically-linked, stripped binary
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o gateway ./cmd/gateway

# =============================================================================
# Stage 3: Minimal hardened runtime image
# =============================================================================
FROM alpine:3.21

# Install CA certificates for HTTPS outbound calls (required for LLM provider calls)
RUN apk add --no-cache ca-certificates

# Create data directory owned by the non-root user (uid 65534 = nobody)
# This is the ONLY mutable write path in the image.
RUN mkdir -p /data && chown 65534:65534 /data

# Copy only the compiled binary from go-builder
COPY --from=go-builder /app/gateway /gateway

EXPOSE 8080

# /data is the only writable volume mount point.
# Holds: cfg.yaml (runtime config), gateway.db (SQLite), age.key (auto-generated).
# All other paths are read-only.
VOLUME ["/data"]

# -----------------------------------------------------------------------------
# Environment defaults
# -----------------------------------------------------------------------------
ENV GATEWAY_CONFIG_PATH=/data/cfg.yaml
ENV GATEWAY_AGE_KEY_PATH=/data/age.key
ENV GATEWAY_BOOTSTRAP_TOKEN=

# -----------------------------------------------------------------------------
# Security notes – production deployment checklist
# -----------------------------------------------------------------------------
#
# 1. CAPABILITY DROP
#    Drop all Linux capabilities; the gateway needs none.
#    docker run --cap-drop=ALL [--cap-add NET_BIND_SERVICE if binding <1024]
#
# 2. READ-ONLY ROOT FILESYSTEM
#    Mark the root filesystem read-only; only /data (and /tmp if needed) are writable.
#    docker run --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m
#
# 3. NO NEW PRIVILEGES
#    Prevent privilege escalation via setuid/setgid binaries.
#    docker run --security-opt=no-new-privileges:true
#
# 4. USER NAMESPACE REMAPPING (optional, advanced)
#    Remap container UID 0 to an unprivileged host UID range.
#    Set userns-remap in /etc/docker/daemon.json.
#
# 5. NETWORK ISOLATION
#    Create a dedicated bridge network; allow only outbound HTTPS (port 443).
#    docker network create --driver bridge gateway-net
#    docker run --network gateway-net --dns 8.8.8.8
#
# 6. RESOURCE LIMITS
#    Cap memory, CPU, and PID count to contain potential exploits.
#    docker run --memory=512m --memory-swap=512m --cpus=1.0 --pids-limit=64
#
# 7. SECRETS MANAGEMENT
#    Supply GATEWAY_BOOTSTRAP_TOKEN via environment, not baked into images.
#    Use Docker Swarm secrets, Kubernetes Secrets, or a vault injector.
#    NEVER commit tokens or keys to the image or docker-compose.yml.
#
# 8. EXPLICIT CONFIG MOUNT
#    Mount cfg.yaml read-only (:ro) so runtime config cannot be overwritten by
#    a compromised container. The /data volume must be a named volume or host
#    bind mount that persists the SQLite DB and age.key across restarts.
#
# Example production run command:
#   docker run --read-only \
#              --tmpfs /tmp:rw,noexec,nosuid,size=64m \
#              --cap-drop=ALL \
#              --security-opt=no-new-privileges:true \
#              --memory=512m --memory-swap=512m \
#              --cpus=1.0 --pids-limit=64 \
#              --network gateway-net \
#              -v ./cfg.yaml:/data/cfg.yaml:ro \
#              -v gateway-data:/data \
#              -e GATEWAY_BOOTSTRAP_TOKEN \
#              gateway:latest
#
# -----------------------------------------------------------------------------

USER 65534
WORKDIR /app
ENTRYPOINT ["/gateway"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["wget", "--no-verbose", "--tries=1", "--spider", "http://localhost:8080/health"]
