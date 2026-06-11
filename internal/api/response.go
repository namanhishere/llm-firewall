// Package api provides HTTP response helper functions for writing JSON, SSE, and error responses.
package api

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/example/local-ai-gateway/internal/errors"
)

// WriteJSON writes data as JSON with the given HTTP status code.
// Sets Content-Type: application/json.
func WriteJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		// Encoding error — best-effort fallback. The header is already sent.
		// This is extremely rare (e.g. channel/chan in data).
		fmt.Fprintf(w, `{"error":{"code":"internal_error","message":"failed to encode response"}}`)
	}
}

// WriteError writes an error response. If err is a *errors.APIError, its
// StatusCode and MarshalJSON are used. Otherwise a generic 500 internal_error
// is returned. A nil error also produces 500.
func WriteError(w http.ResponseWriter, err error) {
	var status int = http.StatusInternalServerError
	body := []byte(`{"error":{"code":"internal_error","message":"Internal server error"}}`)

	if err != nil {
		if e, ok := err.(*errors.APIError); ok {
			status = e.StatusCode
			b, marshalErr := e.MarshalJSON()
			if marshalErr == nil {
				body = b
			}
		}
	}
	// If err is nil or not an APIError, defaults to 500.

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

// WriteSSE writes a Server-Sent Event with JSON-encoded data.
// Format: event: <event>\ndata: <json>\n\n
// Sets Content-Type: text/event-stream.
func WriteSSE(w http.ResponseWriter, event string, data interface{}) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		jsonData = []byte(`{"error":"marshal failed"}`)
	}
	WriteSSERaw(w, event, jsonData)
}

// WriteSSERaw writes a Server-Sent Event with raw byte data (no JSON encoding).
// Format: event: <event>\ndata: <data>\n\n
// Sets Content-Type: text/event-stream.
func WriteSSERaw(w http.ResponseWriter, event string, data []byte) {
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, string(data))
}
