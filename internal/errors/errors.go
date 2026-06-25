// Package errors provides structured API error types for HTTP responses.
// All errors follow the Anthropic-compatible nested JSON format: {"error": {...}}.
package errors

import (
	"encoding/json"
)

// APIError is a structured HTTP API error.
// StatusCode is NOT serialized into JSON – it is used by WriteError to set the HTTP response status.
// Code and Message appear inside the nested "error" object.
// Details carries any extra fields (e.g., retry_after, risk_level, reason) that are flattened into the "error" object.
type APIError struct {
	StatusCode int                    `json:"-"`
	Code       string                 `json:"code"`
	Message    string                 `json:"message"`
	Details    map[string]interface{} `json:"-"`
}

// Error implements the error interface.
func (e *APIError) Error() string {
	return e.Message
}

// Unwrap returns nil so that errors.Is/As work via the default error interface chain.
// APIError does not wrap other errors by default.
func (e *APIError) Unwrap() error {
	return nil
}

// MarshalJSON produces the Anthropic-compatible format:
//
//	{"error":{"code":"...","message":"...", ...details...}}
//
// Details are flattened into the "error" object.
func (e *APIError) MarshalJSON() ([]byte, error) {
	inner := map[string]interface{}{
		"code":    e.Code,
		"message": e.Message,
	}
	for k, v := range e.Details {
		// Skip overwriting code/message from details (safety).
		if k == "code" || k == "message" {
			continue
		}
		inner[k] = v
	}
	return json.Marshal(map[string]interface{}{
		"error": inner,
	})
}

// ---- Predefined constructors ----

// ErrUnauthorized returns a 401 Unauthorized error.
func ErrUnauthorized(msg string) *APIError {
	return &APIError{StatusCode: 401, Code: "unauthorized", Message: msg}
}

// ErrForbidden returns a 403 Forbidden error.
func ErrForbidden(msg string) *APIError {
	return &APIError{StatusCode: 403, Code: "forbidden", Message: msg}
}

// ErrNotFound returns a 404 Not Found error.
func ErrNotFound(msg string) *APIError {
	return &APIError{StatusCode: 404, Code: "not_found", Message: msg}
}

// ErrRateLimited returns a 429 Too Many Requests error with retry_after detail.
func ErrRateLimited(msg string, retryAfter int) *APIError {
	return &APIError{
		StatusCode: 429,
		Code:       "rate_limited",
		Message:    msg,
		Details: map[string]interface{}{
			"retry_after": retryAfter,
		},
	}
}

// ErrQuotaExceeded returns a 429 Too Many Requests error for quota exhaustion.
func ErrQuotaExceeded(msg string) *APIError {
	return &APIError{StatusCode: 429, Code: "quota_exceeded", Message: msg}
}

// ErrCommandBlocked returns a 403 Forbidden error for blocked commands.
func ErrCommandBlocked(msg, riskLevel, reason string) *APIError {
	return &APIError{
		StatusCode: 403,
		Code:       "command_blocked",
		Message:    msg,
		Details: map[string]interface{}{
			"risk_level": riskLevel,
			"reason":     reason,
		},
	}
}

// ErrProviderUnavailable returns a 502 Bad Gateway error.
func ErrProviderUnavailable(msg string) *APIError {
	return &APIError{StatusCode: 502, Code: "provider_unavailable", Message: msg}
}

// ErrInternalServer returns a 500 Internal Server Error.
func ErrInternalServer(msg string) *APIError {
	return &APIError{StatusCode: 500, Code: "internal_error", Message: msg}
}

// ErrValidation returns a 400 Bad Request error for validation failures.
func ErrValidation(msg string) *APIError {
	return &APIError{StatusCode: 400, Code: "validation_error", Message: msg}
}

// ErrDLPViolation returns a 400 Bad Request error for DLP policy violations.
// The details map includes the matched pattern IDs for client feedback.
func ErrDLPViolation(patterns []string) *APIError {
	return &APIError{
		StatusCode: 400,
		Code:       "dlp_violation",
		Message:    "request contains prohibited content",
		Details: map[string]interface{}{
			"matched_patterns": patterns,
		},
	}
}
