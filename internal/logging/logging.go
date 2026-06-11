// Package logging provides a structured JSON logger based on log/slog with
// automatic secret redaction via go-slog-redact, context-based request ID
// propagation, and an HTTP logging middleware.
package logging

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	slogredact "github.com/philiprehberger/go-slog-redact"
)

// contextKey is an unexported type to avoid collisions with other packages.
type contextKey string

const requestIDKey contextKey = "request_id"

// additionalKeys lists attribute keys that should be redacted beyond the
// library's built-in defaults.
var additionalKeys = []string{
	"bearer",
	"x-api-key",
	"age1",
	"encrypted_value",
}

// isSensitiveValue checks whether a string value looks like a known secret
// format. Used by WithValueRedaction to catch secrets logged under
// unexpected key names.
func isSensitiveValue(s string) bool {
	// Anthropic / OpenAI sk- prefix
	if strings.HasPrefix(s, "sk-") {
		return true
	}
	// JWT tokens
	if strings.HasPrefix(s, "eyJ") {
		return true
	}
	// Age encryption keys
	if strings.HasPrefix(s, "AGE-SECRET-KEY-1") {
		return true
	}
	// GitHub personal access tokens
	if strings.HasPrefix(s, "ghp_") || strings.HasPrefix(s, "gho_") {
		return true
	}
	// AWS access keys
	if (strings.HasPrefix(s, "AKIA") || strings.HasPrefix(s, "ASIA")) && len(s) == 20 {
		return true
	}
	return false
}

// NewLogger creates a slog.Logger that writes JSON to os.Stdout. The level
// parameter accepts "debug", "info", "warn", or "error" (defaults to "info").
// The format parameter is reserved for future use; output is always JSON.
//
// Sensitive values are automatically redacted: key-based patterns (password,
// secret, token, api_key, etc.) and value-based patterns (sk-*, JWT tokens,
// AGE keys, GitHub/AWS tokens). Redacted values show only the last 4
// characters via PartialMask.
func NewLogger(level, format string) *slog.Logger {
	return newLoggerWithWriter(level, os.Stdout)
}

// newLoggerWithWriter is the internal constructor that accepts an arbitrary
// io.Writer, mainly used by tests so they can capture log output.
func newLoggerWithWriter(level string, w io.Writer) *slog.Logger {
	l := parseLevel(level)

	baseHandler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: l,
	})

	opts := []slogredact.Option{
		slogredact.WithAdditionalKeys(additionalKeys...),
		slogredact.WithMask(slogredact.PartialMask(4)),
		slogredact.WithValueRedaction(func(key string, val slog.Value) bool {
			return isSensitiveValue(val.String())
		}),
	}

	return slog.New(slogredact.New(baseHandler, opts...))
}

// parseLevel converts a string to slog.Level, defaulting to Info.
func parseLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "info":
		return slog.LevelInfo
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// WithRequestID stores a request ID in the context.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// RequestIDFromContext extracts the request ID previously stored with
// WithRequestID. Returns an empty string if none was set.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey).(string)
	return id
}

// responseWriter wraps http.ResponseWriter to capture the status code.
type responseWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

// WriteHeader records the status code and delegates to the underlying writer.
func (rw *responseWriter) WriteHeader(code int) {
	if rw.wroteHeader {
		return
	}
	rw.statusCode = code
	rw.wroteHeader = true
	rw.ResponseWriter.WriteHeader(code)
}

// Write captures a 200 status if WriteHeader hasn't been called yet (implicit
// first-write behavior of net/http).
func (rw *responseWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.statusCode = http.StatusOK
		rw.wroteHeader = true
	}
	return rw.ResponseWriter.Write(b)
}

// LoggingMiddleware returns an HTTP middleware that logs every request with
// method, path, status, duration, and request_id (extracted from the request
// context via RequestIDFromContext).
func LoggingMiddleware(logger *slog.Logger) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			wrapped := &responseWriter{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
			}

			next.ServeHTTP(wrapped, r)

			duration := time.Since(start)
			requestID := RequestIDFromContext(r.Context())

			logger.Info("request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", wrapped.statusCode,
				"duration", duration.String(),
				"request_id", requestID,
			)
		})
	}
}
