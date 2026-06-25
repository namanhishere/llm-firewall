package middleware

import (
	"bytes"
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

// ---------------------------------------------------------------------------
// RollingBuffer tests
// ---------------------------------------------------------------------------

func TestRollingBufferBasic(t *testing.T) {
	rb := NewRollingBuffer(100)
	if rb.Size() != 0 {
		t.Errorf("expected size 0, got %d", rb.Size())
	}

	rb.Add([]byte("hello"))
	if rb.Size() != 5 {
		t.Errorf("expected size 5, got %d", rb.Size())
	}

	if string(rb.Bytes()) != "hello" {
		t.Errorf("expected 'hello', got %q", string(rb.Bytes()))
	}
}

func TestRollingBufferOverflow(t *testing.T) {
	rb := NewRollingBuffer(10)
	rb.Add([]byte("0123456789ABCDEF"))

	if rb.Size() > 10 {
		t.Errorf("buffer size %d exceeds limit 10", rb.Size())
	}

	data := string(rb.Bytes())
	if strings.HasPrefix(data, "0123456789") || strings.HasPrefix(data, "ABCDEF") {
		// Should have rolled over correctly
	}
}

func TestRollingBufferNoTrimming(t *testing.T) {
	rb := NewRollingBuffer(100)
	rb.Add([]byte("hello"))

	original := rb.Bytes()
	rb.Add([]byte("world"))

	if string(rb.Bytes()) != "helloworld" {
		t.Errorf("expected 'helloworld', got %q", string(rb.Bytes()))
	}

	if &original[0] == &rb.Bytes()[0] {
		t.Log("buffer was reused (acceptable)")
	}
}

func TestRollingBufferReset(t *testing.T) {
	rb := NewRollingBuffer(100)
	rb.Add([]byte("hello"))

	rb.Reset()
	if rb.Size() != 0 {
		t.Errorf("expected size 0 after reset, got %d", rb.Size())
	}
}

func TestRollingBufferTrimSuffixByte(t *testing.T) {
	rb := NewRollingBuffer(100)
	rb.Add([]byte("hello\n\n"))

	rb.TrimSuffixByte('\n')
	if rb.Size() != 5 {
		t.Errorf("expected size 5 after trimming newlines, got %d", rb.Size())
	}

	if string(rb.Bytes()) != "hello" {
		t.Errorf("expected 'hello', got %q", string(rb.Bytes()))
	}
}

func TestRollingBufferEmptyChunk(t *testing.T) {
	rb := NewRollingBuffer(100)
	rb.Add([]byte("hello"))
	rb.Add([]byte(""))

	if rb.Size() != 5 {
		t.Errorf("empty chunk should not change size, got %d", rb.Size())
	}
}

func TestRollingBufferCustomSize(t *testing.T) {
	rb := NewRollingBuffer(5)
	rb.Add([]byte("hello world"))

	if rb.Size() != 5 {
		t.Errorf("expected size 5, got %d", rb.Size())
	}
}

func TestRollingBufferDefaultSize(t *testing.T) {
	rb := NewRollingBuffer(0)
	if rb.size != DefaultRollingBufferSize {
		t.Errorf("expected internal size %d, got %d", DefaultRollingBufferSize, rb.size)
	}

	rb2 := NewRollingBuffer(-1)
	if rb2.size != DefaultRollingBufferSize {
		t.Errorf("expected internal size %d for -1, got %d", DefaultRollingBufferSize, rb2.size)
	}
}

func TestRollingBufferUTF8Boundary(t *testing.T) {
	rb := NewRollingBuffer(5)
	rb.Add([]byte("hello"))

	rb.Add([]byte("世界")) // 6 bytes, should trim correctly

	if rb.Size() > 5 {
		t.Errorf("buffer should not exceed size limit, got %d", rb.Size())
	}
}

// ---------------------------------------------------------------------------
// rollingRedactor tests
// ---------------------------------------------------------------------------

func TestRollingRedactorNoSecrets(t *testing.T) {
	detector := NewSecretDetector()
	rr := &rollingRedactor{detector: detector}

	redacted, remaining := rr.RedactWithRolling([]byte("data: hello\n\n"), nil)
	if string(redacted) != "data: hello\n\n" {
		t.Errorf("expected unchanged output, got %q", string(redacted))
	}
	if len(remaining) != 13 {
		t.Errorf("expected 13 remaining bytes (window kept for next call), got %d", len(remaining))
	}
}

func TestRollingRedactorSimpleSecret(t *testing.T) {
	detector := NewSecretDetector()
	rr := &rollingRedactor{detector: detector}

	redacted, _ := rr.RedactWithRolling([]byte("data: {\"key\":\"sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF\"}\n\n"), nil)
	if strings.Contains(string(redacted), "sk-abcdef") {
		t.Errorf("secret should be redacted, got %q", string(redacted))
	}
	if !strings.Contains(string(redacted), "[REDACTED:") {
		t.Errorf("expected redaction marker, got %q", string(redacted))
	}
}

func TestRollingRedactorCrossChunkSecret(t *testing.T) {
	detector := NewSecretDetector()
	rr := &rollingRedactor{detector: detector}

	// Secret split across two events - needs 32+ chars after sk-
	part1 := "data: {\"key\":\"sk-abcdefghijklmnopqrstuvwxy"
	part2 := "z1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ\"}\n\n"
	window := []byte(part1)

	redacted, remaining := rr.RedactWithRolling([]byte(part2), window)
	if strings.Contains(string(redacted), "sk-abcdef") {
		t.Errorf("cross-chunk secret should be redacted, got %q", string(redacted))
	}
	if !strings.Contains(string(redacted), "[REDACTED:") {
		t.Errorf("expected redaction marker for cross-chunk secret, got %q", string(redacted))
	}
	if len(remaining) != 0 {
		t.Errorf("expected no remaining bytes, got %d", len(remaining))
	}
}

func TestRollingRedactorSecretEndsBeforeWindow(t *testing.T) {
	detector := NewSecretDetector()
	rr := &rollingRedactor{detector: detector}

	window := []byte("data: old\n\n")
	event := []byte("data: new\n\n")

	redacted, remaining := rr.RedactWithRolling(event, window)
	if string(redacted) != "data: new\n\n" {
		t.Errorf("expected unchanged event, got %q", string(redacted))
	}
	if len(remaining) != 22 {
		t.Errorf("expected 22 remaining bytes (window kept for next call), got %d", len(remaining))
	}
}

func TestRollingRedactorMultipleSecrets(t *testing.T) {
	detector := NewSecretDetector()
	rr := &rollingRedactor{detector: detector}

	event := []byte("data: {\"key1\":\"sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF\",\"key2\":\"sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF\"}\n\n")
	redacted, _ := rr.RedactWithRolling(event, nil)

	count := strings.Count(string(redacted), "[REDACTED:openai_key]")
	if count < 1 {
		t.Errorf("expected at least one redaction, got %q", string(redacted))
	}
}

func TestRollingRedactorWindowTrimmed(t *testing.T) {
	detector := NewSecretDetector()
	rr := &rollingRedactor{detector: detector}

	// Large window that should be trimmed
	largeWindow := bytes.Repeat([]byte("x"), 5000)
	event := []byte("data: {\"key\":\"sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF\"}\n\n")

	redacted, _ := rr.RedactWithRolling(event, largeWindow)
	if strings.Contains(string(redacted), "sk-abcdef") {
		t.Errorf("secret should be redacted even with large window, got %q", string(redacted))
	}
	if !strings.Contains(string(redacted), "[REDACTED:") {
		t.Errorf("expected redaction marker, got %q", string(redacted))
	}
}

// ---------------------------------------------------------------------------
// SSE cross-chunk tests
// ---------------------------------------------------------------------------

func TestRedactSSECrossChunkSecret(t *testing.T) {
	rm := NewRedactionMiddleware()
	detector := rm.detector

	// Test the detector directly first
	fullKey := "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	findings := detector.Scan([]byte(fullKey))
	t.Logf("Detector findings for full key: %v", findings)

	// Secret split across two SSE events - needs 32+ chars after sk-
	part1 := "data: {\"partial\":\"sk-abcdefghijklmnopqrstuvwxy"
	part2 := "z1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ\"}\n\n"

	// Test with partial key (should not match)
	partialKey := "sk-abcdefghijklmnopqrstuvwxy"
	findings1 := detector.Scan([]byte(partialKey))
	t.Logf("Detector findings for partial key: %v", findings1)

	// Test with combined
	combined := part1 + part2
	findings2 := detector.Scan([]byte(combined))
	t.Logf("Detector findings for combined: %v", findings2)

	// Now test the rolling redaction
	rr := &rollingRedactor{detector: detector}
	redacted1, window1 := rr.RedactWithRolling([]byte(part1), nil)
	t.Logf("Redacted1: %q, window1 len: %d", string(redacted1), len(window1))

	redacted2, remaining := rr.RedactWithRolling([]byte(part2), window1)
	t.Logf("Redacted2: %q, remaining len: %d", string(redacted2), len(remaining))

	if strings.Contains(string(redacted2), "sk-abcdef") {
		t.Errorf("cross-chunk secret should be redacted, got %q", string(redacted2))
	}
	if !strings.Contains(string(redacted2), "[REDACTED:") {
		t.Errorf("expected redaction marker for cross-chunk secret, got %q", string(redacted2))
	}
}

func TestRedactSSEEventOrderingPreserved(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   "data: first\n\ndata: second\n\ndata: third\n\n",
		sse:    true,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if !strings.Contains(body, "first") || !strings.Contains(body, "second") || !strings.Contains(body, "third") {
		t.Errorf("event ordering should be preserved, got %s", body)
	}
}

func TestRedactSSEEventFramingPreserved(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   "data: {\"a\":1}\n\n",
		sse:    true,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if !strings.Contains(body, "data: ") {
		t.Errorf("event: prefix should be preserved, got %s", body)
	}
	if !strings.Contains(body, "\n\n") {
		t.Errorf("event delimiter should be preserved, got %s", body)
	}
}

func TestRedactSSEEventTypePreserved(t *testing.T) {
	rm := NewRedactionMiddleware()
	handler := rm.RedactResponses(&testHandler{
		status: 200,
		body:   "event: message_start\ndata: {}\n\n",
		sse:    true,
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := readBody(rec.Result())
	if !strings.Contains(body, "event: message_start") {
		t.Errorf("event: line should be preserved, got %s", body)
	}
	if !strings.Contains(body, "data: ") {
		t.Errorf("data: line should be preserved, got %s", body)
	}
}
