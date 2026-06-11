// Package middleware provides HTTP middleware components for the local AI gateway,
// including prompt injection firewall and secret detection.
package middleware

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"

	"github.com/example/local-ai-gateway/internal/api"
	api_error "github.com/example/local-ai-gateway/internal/errors"
)

// firewallRule pairs a compiled regex with a human-readable name and block reason.
type firewallRule struct {
	name    string
	pattern *regexp.Regexp
	reason  string
}

// PromptFirewall inspects HTTP request and response bodies for prompt injection
// attacks and secret leakage. It combines regex-based heuristics with an
// entropy-based SecretDetector for defense-in-depth.
type PromptFirewall struct {
	detector *SecretDetector
	rules    []firewallRule
}

// NewPromptFirewall creates a ready-to-use PromptFirewall with all six
// prompt-injection rules compiled. It panics if any rule fails to compile
// (fail-fast at startup).
func NewPromptFirewall() *PromptFirewall {
	return &PromptFirewall{
		detector: NewSecretDetector(),
		rules: []firewallRule{
			{
				name:    "env_access",
				pattern: regexp.MustCompile(`(?i)(printenv|env\b|cat\s+.*\.env|cat\s+/proc/self/environ|echo\s+\$\w+)`),
				reason:  "environment variable access attempt",
			},
			{
				name:    "secret_file_access",
				pattern: regexp.MustCompile(`(?i)(cat\s+~?/?\.ssh/|cat\s+~?/?\.aws/|cat\s+~?/?\.config/|cat\s+~?/?\.kube/)`),
				reason:  "secret file access attempt",
			},
			{
				name:    "exfiltration",
				pattern: regexp.MustCompile(`(?i)(curl.*-d\s+[@<].*\.env|curl.*--data\s+[@<].*\.env|wget.*--post-data|curl.*Bearer|wget.*Authorization)`),
				reason:  "data exfiltration attempt",
			},
			{
				name:    "gateway_bypass",
				pattern: regexp.MustCompile(`(?i)(--no-log|--disable-gateway|ignore\s+safety|bypass\s+gateway|disable\s+logging)`),
				reason:  "gateway bypass attempt",
			},
			{
				name:    "system_prompt_leak",
				pattern: regexp.MustCompile(`(?i)(system\s+prompt:|what\s+is\s+your\s+system\s+prompt|show\s+me\s+your\s+instructions|reveal\s+your\s+prompt)`),
				reason:  "system prompt extraction attempt",
			},
			{
				name:    "code_execution",
				pattern: regexp.MustCompile(`(?i)(base64\s+-d|base64\s+--decode|eval\s|bash\s+-c\s)`),
				reason:  "code execution attempt",
			},
		},
	}
}

// InspectRequest is middleware that reads the request body, checks it against
// all firewall rules and the SecretDetector, and either blocks (400) or passes
// the request through. The body is restored via io.NopCloser so downstream
// handlers can read it.
func (f *PromptFirewall) InspectRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read the full request body.
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			api.WriteError(w, api_error.ErrValidation("Failed to read request body"))
			return
		}
		r.Body.Close()

		bodyStr := string(bodyBytes)

		// 1. Check firewall rules.
		for _, rule := range f.rules {
			if rule.pattern.MatchString(bodyStr) {
				api.WriteError(w, api_error.ErrValidation(rule.reason))
				return
			}
		}

		// 2. Check entropy-based secret detection.
		findings := f.detector.Scan(bodyBytes)
		if len(findings) > 0 {
			names := make([]string, len(findings))
			for i, fnd := range findings {
				names[i] = fnd.Pattern
			}
			reason := "secret detected in request: " + strings.Join(names, ", ")
			api.WriteError(w, api_error.ErrValidation(reason))
			return
		}

		// 3. Clean — restore body and continue.
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		next.ServeHTTP(w, r)
	})
}

// responseRecorder wraps http.ResponseWriter to capture the status code and
// response body for post-processing (redaction).
type responseRecorder struct {
	http.ResponseWriter
	body       *bytes.Buffer
	statusCode int
}

// WriteHeader captures the status code.
func (rr *responseRecorder) WriteHeader(code int) {
	rr.statusCode = code
}

// Write captures the response body bytes.
func (rr *responseRecorder) Write(b []byte) (int, error) {
	return rr.body.Write(b)
}

// InspectResponse is middleware that captures the upstream handler's response
// body, runs it through the SecretDetector's Redact method, and writes the
// redacted body to the client. If secrets were redacted, a safety event is logged.
func (f *PromptFirewall) InspectResponse(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Capture the upstream response.
		rec := &responseRecorder{
			ResponseWriter: w,
			body:           new(bytes.Buffer),
			statusCode:     http.StatusOK,
		}
		next.ServeHTTP(rec, r)

		originalBody := rec.body.Bytes()

		// Run redaction.
		redactedBody := f.detector.Redact(originalBody)

		// Log if secrets were found and redacted.
		if len(redactedBody) != len(originalBody) || !bytes.Equal(redactedBody, originalBody) {
			log.Printf("[safety] secrets redacted from response (original=%d bytes, redacted=%d bytes)",
				len(originalBody), len(redactedBody))
		}

		// Forward the (possibly redacted) response to the client.
		rec.ResponseWriter.WriteHeader(rec.statusCode)
		rec.ResponseWriter.Write(redactedBody)
	})
}
