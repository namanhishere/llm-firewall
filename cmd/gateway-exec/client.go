// Package main provides the gateway-exec CLI tool for local command execution
// with gateway approval.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// GatewayClient communicates with the local AI gateway for command decisions.
type GatewayClient struct {
	baseURL    string
	httpClient *http.Client
}

// ExecDecision represents the gateway's decision on a command execution request.
type ExecDecision struct {
	Decision   string `json:"decision"` // "allow", "block", "require_approval"
	Reason     string `json:"reason,omitempty"`
	ApprovalID int64  `json:"approval_id,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
}

// ExecDecisionRequest is sent to the gateway when requesting a command decision.
type ExecDecisionRequest struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Source  string   `json:"source"`
}

// ApprovalStatus represents the current status of a pending approval.
type ApprovalStatus struct {
	ID         int64  `json:"id"`
	Status     string `json:"status"` // "pending", "approved", "rejected", "expired"
	ApprovedBy string `json:"approved_by,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// NewGatewayClient creates a new gateway client connecting to the specified base URL.
func NewGatewayClient(baseURL string) *GatewayClient {
	return &GatewayClient{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// RequestDecision sends a command execution decision request to the gateway.
// Returns the decision (allow/block/require_approval) and any approval details.
func (c *GatewayClient) RequestDecision(ctx context.Context, command string, args []string) (*ExecDecision, error) {
	reqBody := ExecDecisionRequest{
		Command: command,
		Args:    args,
		Source:  "gateway-exec",
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	url := c.baseURL + "/api/local/exec/decision"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request decision: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusServiceUnavailable {
		return nil, fmt.Errorf("gateway unavailable")
	}

	if resp.StatusCode != http.StatusOK {
		var apiErr struct {
			Message string `json:"message"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&apiErr); err == nil && apiErr.Message != "" {
			return nil, fmt.Errorf("gateway error: %s", apiErr.Message)
		}
		return nil, fmt.Errorf("gateway returned status %d", resp.StatusCode)
	}

	var decision ExecDecision
	if err := json.NewDecoder(resp.Body).Decode(&decision); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}

	return &decision, nil
}

// WaitForApproval polls the gateway for approval status until approved, rejected, or timeout.
// Returns the final approval status.
func (c *GatewayClient) WaitForApproval(ctx context.Context, approvalID int64, timeout time.Duration) (*ApprovalStatus, error) {
	deadline := time.Now().Add(timeout)
	pollInterval := 2 * time.Second

	url := c.baseURL + fmt.Sprintf("/api/local/exec/approval/%d", approvalID)

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("approval timeout after %v", timeout)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			// Network error - wait and retry
			time.Sleep(pollInterval)
			continue
		}

		var status ApprovalStatus
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
				resp.Body.Close()
				time.Sleep(pollInterval)
				continue
			}
		}
		resp.Body.Close()

		// Check if approval is resolved
		switch status.Status {
		case "approved":
			return &status, nil
		case "rejected":
			return &status, nil
		case "expired":
			return &status, nil
		}

		// Still pending - wait before next poll
		time.Sleep(pollInterval)
	}
}

// ReportResult reports the execution result back to the gateway for auditing.
func (c *GatewayClient) ReportResult(ctx context.Context, approvalID int64, success bool, exitCode int, errorMsg string) error {
	reqBody := struct {
		ApprovalID int64  `json:"approval_id"`
		Success    bool   `json:"success"`
		ExitCode   int    `json:"exit_code"`
		ErrorMsg   string `json:"error_msg,omitempty"`
	}{
		ApprovalID: approvalID,
		Success:    success,
		ExitCode:   exitCode,
		ErrorMsg:   errorMsg,
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshal result: %w", err)
	}

	url := c.baseURL + "/api/local/exec/result"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(jsonBody))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("report result: %w", err)
	}
	defer resp.Body.Close()

	// Log but don't fail on reporting errors
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway returned status %d", resp.StatusCode)
	}

	return nil
}
