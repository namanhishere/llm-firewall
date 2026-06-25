// Package api provides HTTP handlers for the gateway API.
package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/commands"
	"github.com/example/local-ai-gateway/internal/types"
)

func TestIsLocalIP(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"IPv4 loopback exact", "127.0.0.1", true},
		{"IPv4 loopback 127.0.0.2", "127.0.0.2", true},
		{"IPv4 loopback 127.255.255.255", "127.255.255.255", true},
		{"IPv6 loopback", "::1", true},
		{"empty string", "", false},
		{"non-loopback IPv4", "192.168.1.1", false},
		{"non-loopback IPv6", "2001:db8::1", false},
		{"localhost string", "localhost", false}, // not a valid IP
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isLocalIP(tt.ip)
			if result != tt.expected {
				t.Errorf("isLocalIP(%q) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestGetClientIP(t *testing.T) {
	tests := []struct {
		name           string
		headers        map[string]string
		remoteAddr     string
		expectedIP     string
	}{
		{
			name:       "X-Forwarded-For single",
			headers:    map[string]string{"X-Forwarded-For": "192.168.1.1"},
			remoteAddr: "127.0.0.1:8080",
			expectedIP: "192.168.1.1",
		},
		{
			name:       "X-Forwarded-For multiple",
			headers:    map[string]string{"X-Forwarded-For": "192.168.1.1, 10.0.0.1"},
			remoteAddr: "127.0.0.1:8080",
			expectedIP: "192.168.1.1",
		},
		{
			name:       "X-Real-IP",
			headers:    map[string]string{"X-Real-IP": "10.0.0.5"},
			remoteAddr: "127.0.0.1:8080",
			expectedIP: "10.0.0.5",
		},
		{
			name:       "RemoteAddr fallback",
			headers:    map[string]string{},
			remoteAddr: "192.168.1.100:8080",
			expectedIP: "192.168.1.100",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			req.RemoteAddr = tt.remoteAddr

			result := getClientIP(req)
			if result != tt.expectedIP {
				t.Errorf("getClientIP() = %q, want %q", result, tt.expectedIP)
			}
		})
	}
}

func TestLocalRateLimiter(t *testing.T) {
	limiter := NewLocalRateLimiter(5, 1*time.Minute)

	// First 5 requests should be allowed
	for i := 0; i < 5; i++ {
		if !limiter.Allow("127.0.0.1") {
			t.Errorf("Request %d should be allowed", i+1)
		}
	}

	// 6th request should be blocked
	if limiter.Allow("127.0.0.1") {
		t.Error("6th request should be rate limited")
	}

	// Different IP should be allowed
	if !limiter.Allow("127.0.0.2") {
		t.Error("Different IP should be allowed")
	}

	// Check remaining
	remaining := limiter.Remaining("127.0.0.1")
	if remaining != 0 {
		t.Errorf("Remaining for rate-limited IP = %d, want 0", remaining)
	}

	remaining = limiter.Remaining("127.0.0.2")
	if remaining != 4 {
		t.Errorf("Remaining for new IP = %d, want 4", remaining)
	}
}

func TestHandleDecision_LocalOnly(t *testing.T) {
	handler := NewExecDecisionHandler(nil, nil)

	// Create request from non-local IP
	reqBody := ExecDecisionRequest{
		Command:   "ls",
		UserID:    "user1",
		RequestID: "req1",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/local/exec/decision", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.168.1.1:8080"

	w := httptest.NewRecorder()
	handler.HandleDecision(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("Expected status 403, got %d", w.Code)
	}
}

func TestHandleDecision_Validation(t *testing.T) {
	handler := NewExecDecisionHandler(nil, nil)

	tests := []struct {
		name     string
		body     ExecDecisionRequest
		expected int
	}{
		{
			name: "missing command",
			body: ExecDecisionRequest{
				UserID:    "user1",
				RequestID: "req1",
			},
			expected: http.StatusBadRequest,
		},
		{
			name: "missing user_id",
			body: ExecDecisionRequest{
				Command:   "ls",
				RequestID: "req1",
			},
			expected: http.StatusBadRequest,
		},
		{
			name: "missing request_id",
			body: ExecDecisionRequest{
				Command: "ls",
				UserID:  "user1",
			},
			expected: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bodyBytes, _ := json.Marshal(tt.body)
			req := httptest.NewRequest("POST", "/api/local/exec/decision", bytes.NewReader(bodyBytes))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = "127.0.0.1:8080"

w := httptest.NewRecorder()
	handler.HandleReport(w, req)

			if w.Code != tt.expected {
				t.Errorf("Expected status %d, got %d", tt.expected, w.Code)
			}
		})
	}
}

func TestHandleDecision_LowRiskAllows(t *testing.T) {
	handler := NewExecDecisionHandler(nil, nil)

	reqBody := ExecDecisionRequest{
		Command:   "ls",
		UserID:    "user1",
		RequestID: "req1",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/local/exec/decision", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:8080"

	w := httptest.NewRecorder()
	handler.HandleDecision(w, req)

	if w.Code != http.StatusOK {
		body := w.Body.String()
		t.Errorf("Expected status 200, got %d, body: %s", w.Code, body)
	}

	var resp ExecDecisionResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Decision != "allow" {
		t.Errorf("Expected decision 'allow', got %q", resp.Decision)
	}
}

func TestHandleDecision_BlockRiskBlocks(t *testing.T) {
	handler := NewExecDecisionHandler(nil, nil)

	fullCmd := "rm -rf /etc/passwd"
	classification := commands.Classify(fullCmd, types.PermLow)
	if classification.RiskLevel != types.RiskBlock {
		t.Fatalf("classifier returned %q, want BLOCK for %q", classification.RiskLevel, fullCmd)
	}

	reqBody := ExecDecisionRequest{
		Command:   "rm",
		Args:      []string{"-rf", "/etc/passwd"},
		UserID:    "user1",
		RequestID: "req1",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/local/exec/decision", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:8080"

	w := httptest.NewRecorder()
	handler.HandleDecision(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d, body: %s", w.Code, w.Body.String())
	}

	var resp ExecDecisionResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v, body: %s", err, w.Body.String())
	}

	if resp.Decision != "block" {
		t.Errorf("Expected decision 'block', got %q", resp.Decision)
	}
}

func TestHandleReport_LocalOnly(t *testing.T) {
	handler := NewExecDecisionHandler(nil, nil)

	reqBody := ExecReportRequest{
		ApprovalID: 1,
		Result:     "executed",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/local/exec/report", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.168.1.1:8080"

	w := httptest.NewRecorder()
	handler.HandleReport(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("Expected status 403, got %d", w.Code)
	}
}

func TestHandleReport_Validation(t *testing.T) {
	handler := NewExecDecisionHandler(nil, nil)

	tests := []struct {
		name     string
		body     ExecReportRequest
		expected int
	}{
		{
			name: "missing approval_id",
			body: ExecReportRequest{
				Result: "executed",
			},
			expected: http.StatusBadRequest,
		},
		{
			name: "missing result",
			body: ExecReportRequest{
				ApprovalID: 1,
			},
			expected: http.StatusBadRequest,
		},
		{
			name: "invalid result",
			body: ExecReportRequest{
				ApprovalID: 1,
				Result:    "invalid",
			},
			expected: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bodyBytes, _ := json.Marshal(tt.body)
			req := httptest.NewRequest("POST", "/api/local/exec/report", bytes.NewReader(bodyBytes))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = "127.0.0.1:8080"

			w := httptest.NewRecorder()
			handler.HandleReport(w, req)

			if w.Code != tt.expected {
				t.Errorf("Expected status %d, got %d", tt.expected, w.Code)
			}
		})
	}
}

func TestHandleReport_Success(t *testing.T) {
	handler := NewExecDecisionHandler(nil, nil)

	reqBody := ExecReportRequest{
		ApprovalID: 1,
		Result:     "executed",
		Output:     "command output",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest("POST", "/api/local/exec/report", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:8080"

	w := httptest.NewRecorder()
	handler.HandleReport(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d, body: %s", w.Code, w.Body.String())
	}

	var resp ExecReportResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Message != "report recorded" {
		t.Errorf("Expected message 'report recorded', got %q", resp.Message)
	}
}
