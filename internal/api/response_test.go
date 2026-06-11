package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/example/local-ai-gateway/internal/errors"
)

// ---- WriteJSON ----

func TestWriteJSON_SetsContentTypeHeader(t *testing.T) {
	w := httptest.NewRecorder()
	WriteJSON(w, 200, map[string]string{"status": "ok"})
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

func TestWriteJSON_StatusAndBody(t *testing.T) {
	w := httptest.NewRecorder()
	payload := map[string]string{"key": "value"}
	WriteJSON(w, 201, payload)

	if w.Code != 201 {
		t.Errorf("status = %d, want 201", w.Code)
	}

	var decoded map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("failed to decode body: %v", err)
	}
	if decoded["key"] != "value" {
		t.Errorf("body key = %q, want value", decoded["key"])
	}
}

func TestWriteJSON_SerializableStruct(t *testing.T) {
	w := httptest.NewRecorder()
	type S struct {
		Name string `json:"name"`
		Age  int    `json:"age"`
	}
	WriteJSON(w, 200, S{Name: "Alice", Age: 30})

	var decoded S
	json.Unmarshal(w.Body.Bytes(), &decoded)
	if decoded.Name != "Alice" || decoded.Age != 30 {
		t.Errorf("decoded = %+v, want {Alice 30}", decoded)
	}
}

// ---- WriteError ----

func TestWriteError_APIError_UsesStatusCode(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, errors.ErrUnauthorized("Missing token"))

	if w.Code != 401 {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("body decode: %v", err)
	}
	errObj := raw["error"].(map[string]interface{})
	if errObj["code"] != "unauthorized" {
		t.Errorf("code = %v, want unauthorized", errObj["code"])
	}
}

func TestWriteError_APIError_Forbidden(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, errors.ErrForbidden("No access"))

	if w.Code != 403 {
		t.Errorf("status = %d, want 403", w.Code)
	}
}

func TestWriteError_APIError_RateLimited(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, errors.ErrRateLimited("Slow down", 60))

	if w.Code != 429 {
		t.Errorf("status = %d, want 429", w.Code)
	}
	var raw map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &raw)
	errObj := raw["error"].(map[string]interface{})
	if errObj["code"] != "rate_limited" {
		t.Errorf("code = %v, want rate_limited", errObj["code"])
	}
}

func TestWriteError_NonAPIError_DefaultsTo500(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, &json.InvalidUTF8Error{}) // some non-APIError

	if w.Code != 500 {
		t.Errorf("status = %d, want 500 for non-APIError", w.Code)
	}

	var raw map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &raw)
	errObj := raw["error"].(map[string]interface{})
	if errObj["code"] != "internal_error" {
		t.Errorf("code = %v, want internal_error", errObj["code"])
	}
}

func TestWriteError_NilError(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, nil)
	if w.Code != 500 {
		t.Errorf("status = %d, want 500 for nil error", w.Code)
	}
	// should not panic; body may be empty or generic error
}

// ---- WriteSSE ----

func TestWriteSSE_EventAndData(t *testing.T) {
	w := httptest.NewRecorder()
	data := map[string]string{"delta": "hello"}
	WriteSSE(w, "message_delta", data)

	body := w.Body.String()
	if !strings.HasPrefix(body, "event: message_delta\n") {
		t.Errorf("body does not start with event line: %q", body)
	}
	if !strings.Contains(body, "\ndata: ") {
		t.Errorf("body missing data line: %q", body)
	}
	if !strings.HasSuffix(body, "\n\n") {
		t.Errorf("body does not end with double newline: %q", body)
	}
}

func TestWriteSSE_JSONDataIsValid(t *testing.T) {
	w := httptest.NewRecorder()
	payload := map[string]interface{}{
		"type":    "content_block_delta",
		"content": "Hi there",
	}
	WriteSSE(w, "content_block_delta", payload)

	body := w.Body.String()
	// Extract the part after "data: "
	idx := strings.Index(body, "data: ")
	if idx < 0 {
		t.Fatal("no data line found")
	}
	jsonPart := body[idx+6:] // after "data: "
	jsonPart = strings.TrimRight(jsonPart, "\n") // strip trailing newlines

	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(jsonPart), &decoded); err != nil {
		t.Fatalf("JSON decode of SSE data: %v\nRaw: %q", err, jsonPart)
	}
	if decoded["type"] != "content_block_delta" {
		t.Errorf("decoded type = %v", decoded["type"])
	}
}

func TestWriteSSE_MultipleEvents(t *testing.T) {
	w := httptest.NewRecorder()
	WriteSSE(w, "ping", map[string]string{"ts": "1"})
	WriteSSE(w, "ping", map[string]string{"ts": "2"})

	body := w.Body.String()
	// Should contain two SSE messages separated by \n\n
	events := strings.Split(body, "\n\n")
	if len(events) < 2 {
		t.Fatalf("expected at least 2 SSE messages separated by \\n\\n, got %d: %q", len(events), body)
	}
}

// ---- WriteSSERaw ----

func TestWriteSSERaw_NoJSONEncoding(t *testing.T) {
	w := httptest.NewRecorder()
	rawData := []byte(`{"already":"json"}`)
	WriteSSERaw(w, "raw_event", rawData)

	body := w.Body.String()
	if !strings.Contains(body, "event: raw_event\n") {
		t.Error("missing event line")
	}
	if !strings.Contains(body, `data: {"already":"json"}`) {
		t.Errorf("data should be raw JSON, got: %q", body)
	}
	if !strings.HasSuffix(body, "\n\n") {
		t.Error("missing double newline terminator")
	}
}

func TestWriteSSERaw_EmptyData(t *testing.T) {
	w := httptest.NewRecorder()
	WriteSSERaw(w, "done", []byte{})

	body := w.Body.String()
	expected := "event: done\ndata: \n\n"
	if body != expected {
		t.Errorf("body = %q, want %q", body, expected)
	}
}

// ---- Header setting for SSE ----

func TestWriteSSE_SetsContentTypeForSSE(t *testing.T) {
	w := httptest.NewRecorder()
	WriteSSE(w, "test", map[string]string{"x": "y"})
	if ct := w.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}
}

func TestWriteJSON_DoesNotSetSSEContentType(t *testing.T) {
	w := httptest.NewRecorder()
	WriteJSON(w, 200, "hello")
	if ct := w.Header().Get("Content-Type"); ct == "text/event-stream" {
		t.Error("WriteJSON should NOT set text/event-stream")
	}
}
