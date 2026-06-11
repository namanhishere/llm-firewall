package errors

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// ---- APIError basic construction ----

func TestAPIError_ErrorMethod(t *testing.T) {
	e := &APIError{
		StatusCode: 401,
		Code:       "unauthorized",
		Message:    "Authentication required",
	}
	if e.Error() != "Authentication required" {
		t.Errorf("Error() = %q, want %q", e.Error(), "Authentication required")
	}
}

// ---- MarshalJSON: Anthropic-compatible nested format ----

func TestAPIError_MarshalJSON_NestedStructure(t *testing.T) {
	e := &APIError{
		StatusCode: 401,
		Code:       "unauthorized",
		Message:    "Authentication required",
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("MarshalJSON failed: %v", err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}

	errorObj, ok := raw["error"].(map[string]interface{})
	if !ok {
		t.Fatalf(`expected top-level key "error", got %v`, raw)
	}
	if errorObj["code"] != "unauthorized" {
		t.Errorf("error.code = %v, want unauthorized", errorObj["code"])
	}
	if errorObj["message"] != "Authentication required" {
		t.Errorf("error.message = %v, want Authentication required", errorObj["message"])
	}
}

func TestAPIError_MarshalJSON_WithDetails(t *testing.T) {
	e := &APIError{
		StatusCode: 403,
		Code:       "command_blocked",
		Message:    "Command blocked by safety policy",
		Details: map[string]interface{}{
			"risk_level": "high",
			"reason":     "contains prohibited pattern",
		},
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("MarshalJSON failed: %v", err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	errorObj := raw["error"].(map[string]interface{})
	if errorObj["risk_level"] != "high" {
		t.Errorf("risk_level = %v, want high", errorObj["risk_level"])
	}
	if errorObj["reason"] != "contains prohibited pattern" {
		t.Errorf("reason = %v, want contains prohibited pattern", errorObj["reason"])
	}
}

func TestAPIError_MarshalJSON_StatusCodeNotInJSON(t *testing.T) {
	e := &APIError{
		StatusCode: 401,
		Code:       "unauthorized",
		Message:    "no",
	}
	b, _ := json.Marshal(e)
	var raw map[string]interface{}
	json.Unmarshal(b, &raw)
	errorObj := raw["error"].(map[string]interface{})
	if _, exists := errorObj["status_code"]; exists {
		t.Error("status_code should NOT appear in JSON body")
	}
}

// ---- errors.Is compatibility ----

func TestAPIError_ErrorsIs_Unwrap(t *testing.T) {
	base := &APIError{StatusCode: 404, Code: "not_found", Message: "missing"}
	wrapped := fmt.Errorf("wrap: %w", base)

	var apiErr *APIError
	if !errors.As(wrapped, &apiErr) {
		t.Fatal("errors.As should find *APIError")
	}
	if apiErr.Code != "not_found" {
		t.Errorf("Code = %q, want not_found", apiErr.Code)
	}
}

func TestAPIError_ErrorsIs_Direct(t *testing.T) {
	base := &APIError{StatusCode: 500, Code: "internal_error", Message: "boom"}
	wrapped := fmt.Errorf("wrap: %w", base)
	if !errors.Is(wrapped, base) {
		t.Error("errors.Is should match wrapped APIError")
	}
}

// ---- Predefined constructors ----

func TestErrUnauthorized(t *testing.T) {
	e := ErrUnauthorized("Authentication required")
	assertAPIError(t, e, 401, "unauthorized", "Authentication required")
}

func TestErrForbidden(t *testing.T) {
	e := ErrForbidden("Access denied")
	assertAPIError(t, e, 403, "forbidden", "Access denied")
}

func TestErrNotFound(t *testing.T) {
	e := ErrNotFound("Resource not found")
	assertAPIError(t, e, 404, "not_found", "Resource not found")
}

func TestErrRateLimited(t *testing.T) {
	e := ErrRateLimited("Too many requests", 30)
	if e.StatusCode != 429 {
		t.Errorf("StatusCode = %d, want 429", e.StatusCode)
	}
	if e.Code != "rate_limited" {
		t.Errorf("Code = %q, want rate_limited", e.Code)
	}
	if e.Message != "Too many requests" {
		t.Errorf("Message = %q, want Too many requests", e.Message)
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	json.Unmarshal(b, &raw)
	errObj := raw["error"].(map[string]interface{})
	if errObj["retry_after"] != float64(30) {
		t.Errorf("retry_after = %v, want 30", errObj["retry_after"])
	}
}

func TestErrQuotaExceeded(t *testing.T) {
	e := ErrQuotaExceeded("Quota limit reached")
	assertAPIError(t, e, 429, "quota_exceeded", "Quota limit reached")
}

func TestErrCommandBlocked(t *testing.T) {
	e := ErrCommandBlocked("Blocked", "high", "contains dangerous pattern")
	if e.StatusCode != 403 {
		t.Errorf("StatusCode = %d, want 403", e.StatusCode)
	}
	if e.Code != "command_blocked" {
		t.Errorf("Code = %q, want command_blocked", e.Code)
	}
	if e.Details["risk_level"] != "high" {
		t.Errorf("risk_level = %v, want high", e.Details["risk_level"])
	}
	if e.Details["reason"] != "contains dangerous pattern" {
		t.Errorf("reason = %v, want contains dangerous pattern", e.Details["reason"])
	}
}

func TestErrProviderUnavailable(t *testing.T) {
	e := ErrProviderUnavailable("Provider down")
	assertAPIError(t, e, 502, "provider_unavailable", "Provider down")
}

func TestErrInternalServer(t *testing.T) {
	e := ErrInternalServer("Something went wrong")
	assertAPIError(t, e, 500, "internal_error", "Something went wrong")
}

func TestErrValidation(t *testing.T) {
	e := ErrValidation("Invalid input")
	assertAPIError(t, e, 400, "validation_error", "Invalid input")
}

// ---- helper ----

func assertAPIError(t *testing.T, e *APIError, wantStatus int, wantCode, wantMsg string) {
	t.Helper()
	if e.StatusCode != wantStatus {
		t.Errorf("StatusCode = %d, want %d", e.StatusCode, wantStatus)
	}
	if e.Code != wantCode {
		t.Errorf("Code = %q, want %q", e.Code, wantCode)
	}
	if e.Message != wantMsg {
		t.Errorf("Message = %q, want %q", e.Message, wantMsg)
	}
}
