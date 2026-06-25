// Package egress provides SSRF (Server-Side Request Forgery) protection
// for outbound HTTP requests. The transport component wraps http.Transport
// to validate all outbound connections.
package egress

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// EgressTransport is an http.RoundTripper that validates all outbound requests
// against the egress policy before allowing them to proceed.
type EgressTransport struct {
	// Base transport to use for valid requests
	Base http.RoundTripper

	// Resolver for DNS lookups
	Resolver *Resolver

	// CheckRedirects controls whether redirect targets are validated.
	// Default is true.
	CheckRedirects bool

	mu     sync.Mutex
	closed bool
}

// NewEgressTransport creates a new EgressTransport wrapping the given base transport.
// If base is nil, http.DefaultTransport is used.
func NewEgressTransport(base http.RoundTripper) *EgressTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &EgressTransport{
		Base:           base,
		Resolver:       NewResolver(5 * time.Second),
		CheckRedirects: true,
	}
}

// RoundTrip validates the request destination and forwards it to the base transport.
func (t *EgressTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, fmt.Errorf("egress transport is closed")
	}
	t.mu.Unlock()

	// Validate the request URL
	if err := t.validateRequest(req); err != nil {
		return nil, err
	}

	// Track visited URLs to detect redirect loops
	visited := make(map[string]bool)
	visited[normalizeURL(req.URL)] = true

	// Use a custom client that tracks redirects
	client := &http.Client{
		Transport: t.Base,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Check redirect limit
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects (max 10)")
			}

			// Check for redirect loop
			normalized := normalizeURL(req.URL)
			if visited[normalized] {
				return fmt.Errorf("redirect loop detected: %s", normalized)
			}
			visited[normalized] = true

			// Validate redirect target if enabled
			if t.CheckRedirects {
				if err := t.validateRequest(req); err != nil {
					return err
				}
			}

			return nil
		},
	}

	return client.Do(req)
}

// validateRequest validates a single HTTP request against the egress policy.
func (t *EgressTransport) validateRequest(req *http.Request) error {
	if req.URL == nil {
		return &ValidationError{
			URL:    "<nil>",
			Reason: "request URL is nil",
		}
	}

	rawURL := req.URL.String()
	hostname := req.URL.Hostname()

	// Check hostname against blocklist
	if err := checkHostnameAgainstBlocklist(hostname, rawURL); err != nil {
		return err
	}

	// Validate the URL using the policy
	if err := ValidateURL(rawURL); err != nil {
		return err
	}

	// Also validate using the resolver for DNS rebinding protection
	if t.Resolver != nil {
		port := req.URL.Port()
		if port != "" {
			var portNum int
			fmt.Sscanf(port, "%d", &portNum)
			if err := t.Resolver.ValidateDestination(hostname, portNum); err != nil {
				return err
			}
		}
	}

	return nil
}

// normalizeURL normalizes a URL for comparison in redirect tracking.
func normalizeURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.String())
}

// EgressPolicy wraps http.Transport and adds egress validation.
// This is a convenience type for common configurations.
type EgressPolicy struct {
	Transport *EgressTransport
	Client    *http.Client
}

// NewEgressPolicy creates a new EgressPolicy with default settings.
func NewEgressPolicy() *EgressPolicy {
	transport := NewEgressTransport(nil)
	return &EgressPolicy{
		Transport: transport,
		Client: &http.Client{
			Transport: transport,
		},
	}
}

// ValidateRequest validates a single request without executing it.
func (p *EgressPolicy) ValidateRequest(req *http.Request) error {
	return p.Transport.validateRequest(req)
}

// ValidateURL validates a URL without requiring a full request.
func (p *EgressPolicy) ValidateURL(rawURL string) error {
	return ValidateURL(rawURL)
}

// ValidateURLWithRedirects validates a URL and its redirect targets.
func (p *EgressPolicy) ValidateURLWithRedirects(rawURL string, redirects []string) error {
	return ValidateWithRedirects(rawURL, redirects)
}

// Close implements io.Closer. It doesn't actually close anything but
// implements the interface for consistency.
func (t *EgressTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	return nil
}

// EgressRoundTripper is an alias for EgressTransport for API compatibility.
type EgressRoundTripper = EgressTransport

// ErrEgressBlocked is returned when a request is blocked by egress policy.
type ErrEgressBlocked struct {
	URL    string
	Reason string
}

func (e *ErrEgressBlocked) Error() string {
	return fmt.Sprintf("egress policy blocked request to %q: %s", e.URL, e.Reason)
}

// WrapTransport creates an EgressTransport that wraps the given http.Transport.
func WrapTransport(base *http.Transport) *EgressTransport {
	return NewEgressTransport(base)
}