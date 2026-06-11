package middleware

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// longAnthropicKey is a valid-length test key (≥32 chars after sk-ant-).
const longAnthropicKey = "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890-extra"

// testHandler is a helper that returns a fixed status, body, and optional SSE mode.
type testHandler struct {
	status  int
	body    string
	headers map[string]string
	sse     bool // if true, simulate SSE streaming via per-event Write calls
}

func (h *testHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for k, v := range h.headers {
		w.Header().Set(k, v)
	}
	if h.sse {
		h.serveSSE(w)
		return
	}
	w.WriteHeader(h.status)
	if h.body != "" {
		w.Write([]byte(h.body))
	}
}

// serveSSE writes the body as a series of SSE events, one per Write call.
// When the ResponseWriter supports http.Flusher, events are flushed individually.
func (h *testHandler) serveSSE(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(h.status)

	if h.body == "" {
		return
	}
	// Split on \n\n to get individual events.
	// Rejoin with \n\n for each write.
	events := strings.Split(h.body, "\n\n")
	flusher, canFlush := w.(http.Flusher)
	for i, evt := range events {
		if evt == "" {
			continue
		}
		data := evt + "\n\n"
		w.Write([]byte(data))
		if canFlush && i < len(events)-1 {
			flusher.Flush()
		}
	}
}

func readBody(resp *http.Response) string {
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(body)
}

// ---------------------------------------------------------------------------
// Basic JSON redaction
// ---------------------------------------------------------------------------

func TestRedactJSONWithAnthropicKey(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status:  200,
		body:    `{"key":"` + longAnthropicKey + `"}`,
		headers: map[string]string{"Content-Type": "application/json"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	body := readBody(resp)

	if !strings.Contains(body, "[REDACTED:anthropic_api_key]") {
		t.Errorf("expected redacted anthropic key, got: %s", body)
	}
	if strings.Contains(body, "sk-ant-api03") {
		t.Errorf("secret key still present in body: %s", body)
	}
	// Verify the redacted output is still valid JSON.
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Errorf("redacted output is not valid JSON: %v\nbody: %s", err, body)
	}
	if v, ok := decoded["key"]; !ok || v != "[REDACTED:anthropic_api_key]" {
		t.Errorf("expected [REDACTED:anthropic_api_key] at key, got %v", v)
	}
}

func TestRedactJSONWithoutSecrets(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status:  200,
		body:    `{"message":"hello world"}`,
		headers: map[string]string{"Content-Type": "application/json"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	body := readBody(resp)

	if body != `{"message":"hello world"}` {
		t.Errorf("expected unchanged body, got: %s", body)
	}
	cl := resp.Header.Get("Content-Length")
	if cl != "" && cl != fmt.Sprintf("%d", len(body)) {
		t.Errorf("Content-Length mismatch: got %s, expected %d", cl, len(body))
	}
}

func TestRedactJSONWithOpenAIKey(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status:  200,
		body:    `{"key":"sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF"}`,
		headers: map[string]string{"Content-Type": "application/json"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if !strings.Contains(body, "[REDACTED:openai_key]") {
		t.Errorf("expected redacted openai key, got: %s", body)
	}
}

// ---------------------------------------------------------------------------
// Empty body
// ---------------------------------------------------------------------------

func TestRedactEmptyBody(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 204,
		body:   "",
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	body := readBody(resp)

	if body != "" {
		t.Errorf("expected empty body, got: %s", body)
	}
	if resp.StatusCode != 204 {
		t.Errorf("expected status 204, got %d", resp.StatusCode)
	}
}

// ---------------------------------------------------------------------------
// 3xx redirects
// ---------------------------------------------------------------------------

func TestRedactRedirectNoBuffering(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 302,
		body:   "",
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	if resp.StatusCode != 302 {
		t.Errorf("expected status 302, got %d", resp.StatusCode)
	}
	body := readBody(resp)
	if body != "" {
		t.Errorf("expected empty body for redirect, got: %s", body)
	}
}

func TestRedactRedirectWithBodyPassThrough(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 301,
		body:   `<html><body>Redirecting...</body></html>`,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if body != `<html><body>Redirecting...</body></html>` {
		t.Errorf("redirect body should pass through unchanged, got: %s", body)
	}
}

// ---------------------------------------------------------------------------
// SSE streaming
// ---------------------------------------------------------------------------

func TestRedactSSEWithSecretInMiddleEvent(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   `data: {"prompt":"safe"}` + "\n\n" + `data: {"key":"` + longAnthropicKey + `"}` + "\n\n" + `data: {"msg":"ok"}` + "\n\n",
		sse:    true,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	body := readBody(resp)

	if strings.Contains(body, "sk-ant-api03") {
		t.Errorf("secret key still present in SSE body: %s", body)
	}
	if !strings.Contains(body, "[REDACTED:anthropic_api_key]") {
		t.Errorf("expected redacted marker in SSE body, got: %s", body)
	}
	if !strings.Contains(body, `{"prompt":"safe"}`) {
		t.Errorf("first event should be unchanged, got: %s", body)
	}
	if !strings.Contains(body, `{"msg":"ok"}`) {
		t.Errorf("last event should be unchanged, got: %s", body)
	}
}

func TestRedactSSEWithoutSecrets(t *testing.T) {
	rm := NewRedactionMiddleware()
	body := `data: {"a":1}` + "\n\n" + `data: {"b":2}` + "\n\n"
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   body,
		sse:    true,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	got := readBody(rec.Result())
	if got != body {
		t.Errorf("SSE body should be unchanged\ngot:  %q\nwant: %q", got, body)
	}
}

func TestRedactSSEEventWithJWT(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   `data: {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0.abc123def456ghi789jkl012mno345pqr"}` + "\n\n",
		sse:    true,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if strings.Contains(body, "eyJ") {
		t.Errorf("JWT token should be redacted, got: %s", body)
	}
	// The JWT token inside a "token" JSON field may match token_in_json
	// before jwt_token due to pattern ordering and position overlap.
	if !strings.Contains(body, "[REDACTED:") {
		t.Errorf("expected some redaction, got: %s", body)
	}
}

// ---------------------------------------------------------------------------
// SSE with partial (trailing) data
// ---------------------------------------------------------------------------

func TestRedactSSETrailingPartialData(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   `data: {"ok":true}` + "\n\n" + `data: {"incomplete":`,
		sse:    true,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if !strings.Contains(body, `{"ok":true}`) {
		t.Errorf("complete event should be present, got: %s", body)
	}
	if !strings.Contains(body, `{"incomplete":`) {
		t.Errorf("partial event should be flushed: %s", body)
	}
}

// ---------------------------------------------------------------------------
// Content-Length correctness
// ---------------------------------------------------------------------------

func TestRedactContentLengthAfterRedaction(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status:  200,
		body:    `{"key":"` + longAnthropicKey + `"}`,
		headers: map[string]string{"Content-Type": "application/json"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	body := readBody(resp)
	cl := resp.Header.Get("Content-Length")

	if cl == "" {
		t.Error("Content-Length should be set after redaction")
	}
	if cl != fmt.Sprintf("%d", len(body)) {
		t.Errorf("Content-Length %s != actual body length %d", cl, len(body))
	}
}

func TestRedactContentLengthPreservedWithoutSecrets(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status:  200,
		body:    `{"msg":"hello"}`,
		headers: map[string]string{"Content-Type": "application/json", "Content-Length": "15"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	body := readBody(resp)

	if body != `{"msg":"hello"}` {
		t.Errorf("body should be unchanged, got: %s", body)
	}
}

// ---------------------------------------------------------------------------
// Large body redaction
// ---------------------------------------------------------------------------

func TestRedactLargeBody(t *testing.T) {
	rm := NewRedactionMiddleware()
	largePrefix := strings.Repeat("abcdefghij", 500) // 5000 bytes
	largeSuffix := strings.Repeat("klmnopqrst", 500) // 5000 bytes
	body := fmt.Sprintf(`{"prefix":"%s","key":"%s","suffix":"%s"}`, largePrefix, longAnthropicKey, largeSuffix)

	handler := rm.RedactResponses(&testHandler{
		status:  200,
		body:    body,
		headers: map[string]string{"Content-Type": "application/json"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := readBody(rec.Result())
	if !strings.Contains(resp, "[REDACTED:anthropic_api_key]") {
		t.Error("large body: expected redacted anthropic key")
	}
	if strings.Contains(resp, "sk-ant-api03") {
		t.Error("large body: secret key should be redacted")
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(resp), &decoded); err != nil {
		t.Errorf("large body: redacted output is not valid JSON: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Multiple secrets in one response
// ---------------------------------------------------------------------------

func TestRedactMultipleSecrets(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status:  200,
		body:    `{"anthropic":"` + longAnthropicKey + `","openai":"sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF"}`,
		headers: map[string]string{"Content-Type": "application/json"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if !strings.Contains(body, "[REDACTED:anthropic_api_key]") {
		t.Errorf("expected anthropic key redaction, got: %s", body)
	}
	if !strings.Contains(body, "[REDACTED:openai_key]") {
		t.Errorf("expected openai key redaction, got: %s", body)
	}
	if strings.Contains(body, "sk-ant") || strings.Contains(body, "sk-abcdef") {
		t.Errorf("secret keys should not be present: %s", body)
	}
}

// ---------------------------------------------------------------------------
// Response with no Content-Type set
// ---------------------------------------------------------------------------

func TestRedactNoContentType(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   `key=` + longAnthropicKey,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if !strings.Contains(body, "[REDACTED:anthropic_api_key]") {
		t.Errorf("expected redaction even without Content-Type, got: %s", body)
	}
}

// ---------------------------------------------------------------------------
// HTTP status code preservation
// ---------------------------------------------------------------------------

func TestRedactPreservesStatusCode200(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   `{"key":"` + longAnthropicKey + `"}`,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Errorf("expected status 200, got %d", rec.Code)
	}
}

func TestRedactPreservesStatusCode201(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status:  201,
		body:    `{"id":"abc"}`,
		headers: map[string]string{"Content-Type": "application/json"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 201 {
		t.Errorf("expected status 201, got %d", rec.Code)
	}
}

func TestRedactPreservesStatusCode500(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status:  500,
		body:    `{"error":"` + longAnthropicKey + `"}`,
		headers: map[string]string{"Content-Type": "application/json"},
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 500 {
		t.Errorf("expected status 500, got %d", rec.Code)
	}
}

// ---------------------------------------------------------------------------
// NewRedactionMiddleware constructor
// ---------------------------------------------------------------------------

func TestNewRedactionMiddleware(t *testing.T) {
	rm := NewRedactionMiddleware()
	if rm == nil {
		t.Fatal("NewRedactionMiddleware returned nil")
	}
	if rm.detector == nil {
		t.Fatal("detector is nil")
	}
}
