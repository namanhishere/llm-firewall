package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// captureLogger creates a logger that writes to buf instead of stdout.
func captureLogger(buf *bytes.Buffer) *slog.Logger {
	return newLoggerWithWriter("debug", buf)
}

// TestRedactAPIKey verifies that sk- prefixed API keys are redacted with
// only the last 4 characters visible.
func TestRedactAPIKey(t *testing.T) {
	var buf bytes.Buffer
	logger := captureLogger(&buf)

	logger.Info("test", "api_key", "sk-ant-secret1234")

	output := buf.String()
	t.Logf("log output: %s", output)

	// Must NOT contain the full secret
	if strings.Contains(output, "sk-ant-secret1234") {
		t.Errorf("full secret leaked into log output")
	}
	// Must show last 4 chars via PartialMask(4)
	if !strings.Contains(output, "1234") {
		t.Errorf("expected last 4 characters '1234' to be visible in output, got: %s", output)
	}
	// Must have redaction asterisks
	if !strings.Contains(output, "***") {
		t.Errorf("expected redaction asterisks in output, got: %s", output)
	}

	// Verify output is valid JSON
	var m map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
}

// TestRedactJWT verifies that JWT tokens are redacted. Since "token" is
// a key-based pattern, PartialMask(4) shows the last 4 characters.
func TestRedactJWT(t *testing.T) {
	var buf bytes.Buffer
	logger := captureLogger(&buf)

	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.rTCH8cLoGxAm_xw68z-zB"
	logger.Info("test", "token", jwt)

	output := buf.String()
	t.Logf("log output: %s", output)

	// Must NOT contain the full JWT
	if strings.Contains(output, jwt) {
		t.Errorf("JWT leaked into log output")
	}
	// PartialMask(4) still masks, showing only last 4
	if !strings.Contains(output, "***") {
		t.Errorf("expected redaction asterisks in output, got: %s", output)
	}

	// Verify output is valid JSON
	var m map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
}

// TestJWTValueRedaction verifies value-based redaction catches a JWT logged
// under a non-sensitive key name.
func TestJWTValueRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger := captureLogger(&buf)

	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.rTCH8cLoGxAm_xw68z-zB"
	logger.Info("test", "data", jwt)

	output := buf.String()
	t.Logf("log output: %s", output)

	if strings.Contains(output, jwt) {
		t.Errorf("JWT value leaked under non-sensitive key")
	}
	if !strings.Contains(output, "***") {
		t.Errorf("expected redaction asterisks in output, got: %s", output)
	}

	var m map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
}

// TestNonSensitiveFieldsPassThrough verifies that normal (non-secret) fields
// are logged as-is.
func TestNonSensitiveFieldsPassThrough(t *testing.T) {
	var buf bytes.Buffer
	logger := captureLogger(&buf)

	logger.Info("test",
		"user", "alice",
		"action", "login",
		"status", 200,
	)

	output := buf.String()
	t.Logf("log output: %s", output)

	if !strings.Contains(output, "alice") {
		t.Errorf("non-sensitive field 'user' was altered, got: %s", output)
	}
	if !strings.Contains(output, "login") {
		t.Errorf("non-sensitive field 'action' was altered, got: %s", output)
	}

	var m map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
}

// TestJSONFormat verifies each log line is valid JSON with expected slog keys.
func TestJSONFormat(t *testing.T) {
	var buf bytes.Buffer
	logger := captureLogger(&buf)

	logger.Info("hello world", "key", "value")

	output := buf.String()
	t.Logf("log output: %s", output)

	var m map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}

	msg, ok := m["msg"].(string)
	if !ok || msg != "hello world" {
		t.Errorf("expected msg='hello world', got %v", m["msg"])
	}

	level, ok := m["level"].(string)
	if !ok || level != "INFO" {
		t.Errorf("expected level='INFO', got %v", m["level"])
	}

	val, ok := m["key"].(string)
	if !ok || val != "value" {
		t.Errorf("expected key='value', got %v", m["key"])
	}
}

// TestRequestIDContext verifies WithRequestID / RequestIDFromContext.
func TestRequestIDContext(t *testing.T) {
	ctx := context.Background()

	if id := RequestIDFromContext(ctx); id != "" {
		t.Errorf("expected empty request ID from bare context, got %q", id)
	}

	ctx = WithRequestID(ctx, "req-12345")
	if id := RequestIDFromContext(ctx); id != "req-12345" {
		t.Errorf("expected 'req-12345', got %q", id)
	}
}

// TestLoggingMiddleware verifies that the HTTP middleware logs method, path,
// status, duration, and request_id. Uses httptest.NewRecorder to avoid
// HTTP transport stripping context values.
func TestLoggingMiddleware(t *testing.T) {
	var buf bytes.Buffer
	logger := captureLogger(&buf)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		w.Write([]byte("ok"))
	})

	middleware := LoggingMiddleware(logger)
	wrappedHandler := middleware(handler)

	ctx := WithRequestID(context.Background(), "rq-mw-001")
	req := httptest.NewRequest(http.MethodPost, "/api/test", nil)
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	wrappedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusTeapot {
		t.Fatalf("expected 418, got %d", w.Code)
	}

	output := buf.String()
	t.Logf("middleware log output: %s", output)

	checks := map[string]string{
		"method":     `"method"`,
		"path":       `"/api/test"`,
		"status":     "418",
		"duration":   `"duration"`,
		"request_id": `"rq-mw-001"`,
	}

	for field, expected := range checks {
		if !strings.Contains(output, expected) {
			t.Errorf("expected %s containing %q in log output, got: %s", field, expected, output)
		}
	}

	var m map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
}

// TestKeyBasedRedaction verifies all key-based patterns trigger redaction
// with PartialMask(4) showing last 4 characters.
func TestKeyBasedRedaction(t *testing.T) {
	tests := []string{
		"password",
		"secret",
		"token",
		"api_key",
		"apikey",
		"authorization",
		"bearer",
		"private_key",
		"x-api-key",
		"age1",
		"encrypted_value",
	}

	for _, key := range tests {
		t.Run(key, func(t *testing.T) {
			var buf bytes.Buffer
			logger := captureLogger(&buf)

			secret := "super-secret-value-12345"
			logger.Info("test", key, secret)

			output := buf.String()

			if strings.Contains(output, secret) {
				t.Errorf("key %q: secret value leaked (full match)", key)
			}
			if !strings.Contains(output, "2345") {
				t.Errorf("key %q: expected last 4 chars '2345' to be visible, got: %s", key, output)
			}
			if !strings.Contains(output, "***") {
				t.Errorf("key %q: expected redaction asterisks, got: %s", key, output)
			}
		})
	}
}

// TestValueBasedRedaction verifies value-based patterns trigger redaction
// regardless of key name.
func TestValueBasedRedaction(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"sk-prefix", "sk-ant-api03-abcdefgh"},
		{"JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.rTCH8cLoGxAm_xw68z-zB"},
		{"AGE key", "AGE-SECRET-KEY-1q7z8x9c0v1b2n3m4a5s6d7f8g9h0j1k2l3z4x5c6v7b8"},
		{"GitHub classic token", "ghp_1A2b3C4d5E6f7G8h9I0jK1l2M3n4O5p6Q7r8S9t"},
		{"GitHub OAuth token", "gho_abcdefghijklmnopqrstuvwxyz12345678901234"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := captureLogger(&buf)

			// Use a harmless key name so only value-based redaction applies
			logger.Info("test", "data", tc.value)

			output := buf.String()

			if strings.Contains(output, tc.value) {
				t.Errorf("value %q: full secret value leaked", tc.name)
			}
			if !strings.Contains(output, "***") {
				t.Errorf("value %q: expected redaction asterisks in output, got: %s", tc.name, output)
			}

			var m map[string]interface{}
			if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
				t.Fatalf("output is not valid JSON: %v", err)
			}
		})
	}
}

// TestAWSKeyRedaction verifies AWS key format triggers value-based redaction.
func TestAWSKeyRedaction(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"AKIA 20 chars", "AKIAIOSFODNN7EXAMPLE"},
		{"ASIA 20 chars", "ASIAJQWLETUV2D7JXNYQ"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := captureLogger(&buf)

			logger.Info("test", "credential", tc.value)

			output := buf.String()

			if strings.Contains(output, tc.value) {
				t.Errorf("AWS key %q: full secret leaked", tc.name)
			}
			if !strings.Contains(output, "***") {
				t.Errorf("AWS key %q: expected redaction asterisks, got: %s", tc.name, output)
			}

			var m map[string]interface{}
			if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
				t.Fatalf("output is not valid JSON: %v", err)
			}
		})
	}

	// Verify a non-AWS 20-char string is NOT redacted
	t.Run("non-AWS 20 chars", func(t *testing.T) {
		var buf bytes.Buffer
		logger := captureLogger(&buf)

		normal := "NOT-AWSKEY-123456789"
		logger.Info("test", "data", normal)

		output := buf.String()

		if !strings.Contains(output, normal) {
			t.Errorf("non-AWS 20-char value was incorrectly redacted: %s", output)
		}
	})
}
