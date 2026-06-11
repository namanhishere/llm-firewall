# Stage 1: Build the React SPA UI
FROM node:22-alpine AS ui-builder
WORKDIR /app/ui

# Copy dependency manifests first for layer caching
COPY ui/package.json ui/package-lock.json ./
RUN npm ci

# Copy UI source and build configs
COPY ui/ ./
RUN npm run build

# Stage 2: Build the Go binary with embedded UI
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

# Stage 3: Minimal runtime image
FROM alpine:3.21

# Install CA certificates for HTTPS outbound calls
RUN apk add --no-cache ca-certificates

# Create data directory owned by nobody (uid 65534)
RUN mkdir -p /data && chown 65534:65534 /data

# Copy only the compiled binary from go-builder
COPY --from=go-builder /app/gateway /gateway

EXPOSE 8080
VOLUME ["/data"]

ENV GATEWAY_CONFIG_PATH=/data/cfg.yaml
ENV GATEWAY_AGE_KEY_PATH=/data/age.key
ENV GATEWAY_BOOTSTRAP_TOKEN=

USER 65534
ENTRYPOINT ["/gateway"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["wget", "--no-verbose", "--tries=1", "--spider", "http://localhost:8080/health"]
