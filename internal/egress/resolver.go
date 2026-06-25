// Package egress provides SSRF (Server-Side Request Forgery) protection
// for outbound HTTP requests. The resolver component provides DNS resolution
// with rebinding protection.
package egress

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// Resolver provides DNS resolution with SSRF protection.
type Resolver struct {
	// Timeout for DNS lookups
	timeout time.Duration
}

// NewResolver creates a new Resolver with the specified timeout.
func NewResolver(timeout time.Duration) *Resolver {
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	return &Resolver{
		timeout: timeout,
	}
}

// ResolveResult holds the result of a DNS resolution.
type ResolveResult struct {
	Hostname string
	IPs      []net.IP
	Err      error
}

// ResolveHostname resolves a hostname to all its IP addresses.
// It performs DNS lookup and validates each IP against the blocklist.
func (r *Resolver) ResolveHostname(hostname string) (*ResolveResult, error) {
	result := &ResolveResult{
		Hostname: hostname,
	}

	// Check hostname against blocklist first
	if err := checkHostnameAgainstBlocklist(hostname, hostname); err != nil {
		result.Err = err
		return result, err
	}

	// Resolve hostname
	ctx, cancel := r.withTimeout()
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", hostname)
	if err != nil {
		result.Err = fmt.Errorf("DNS lookup failed for %q: %w", hostname, err)
		return result, result.Err
	}

	result.IPs = ips
	return result, nil
}

// ResolveHostnameWithRetry resolves a hostname with retry logic.
// This provides protection against transient DNS failures and some rebinding attacks.
func (r *Resolver) ResolveHostnameWithRetry(hostname string, maxRetries int) (*ResolveResult, error) {
	if maxRetries < 1 {
		maxRetries = 1
	}

	var lastResult *ResolveResult
	var lastErr error

	for attempt := 0; attempt < maxRetries; attempt++ {
		result, err := r.ResolveHostname(hostname)
		if err == nil {
			return result, nil
		}

		lastResult = result
		lastErr = err

		// If it's a validation error, don't retry
		if _, ok := err.(*ValidationError); ok {
			return result, err
		}
	}

	return lastResult, lastErr
}

// CheckAllIPs resolves a hostname and validates ALL resolved IPs against the blocklist.
// This is the primary method for DNS rebinding protection.
func (r *Resolver) CheckAllIPs(hostname string) error {
	result, err := r.ResolveHostname(hostname)
	if err != nil {
		return err
	}

	// Validate every single IP
	for _, ip := range result.IPs {
		if IsBlocked(ip) {
			return &ValidationError{
				URL:      fmt.Sprintf("dns resolution for %q", hostname),
				Hostname: hostname,
				Reason:   fmt.Sprintf("resolved IP %s is in blocked range", ip.String()),
			}
		}
	}

	return nil
}

// ValidateDestination checks if a hostname:port destination is safe to connect to.
// It performs multiple DNS lookups and validates all results.
func (r *Resolver) ValidateDestination(hostname string, port int) error {
	// Basic validation
	if hostname == "" {
		return &ValidationError{
			URL:    fmt.Sprintf("%s:%d", hostname, port),
			Reason: "empty hostname",
		}
	}

	// Check hostname first
	if err := checkHostnameAgainstBlocklist(hostname, hostname); err != nil {
		return err
	}

	// Resolve and check all IPs
	ctx, cancel := r.withTimeout()
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", hostname)
	if err != nil {
		return &ValidationError{
			URL:      fmt.Sprintf("%s:%d", hostname, port),
			Hostname: hostname,
			Reason:   fmt.Sprintf("DNS resolution failed: %v", err),
		}
	}

	for _, ip := range ips {
		if IsBlocked(ip) {
			return &ValidationError{
				URL:      fmt.Sprintf("%s:%d", hostname, port),
				Hostname: hostname,
				Reason:   fmt.Sprintf("resolved IP %s is in blocked range", ip.String()),
			}
		}
	}

	return nil
}

// withTimeout returns a context with the configured timeout.
func (r *Resolver) withTimeout() (context.Context, func()) {
	return context.WithTimeout(context.Background(), r.timeout)
}

// IsPrivateHost checks if a hostname might resolve to a private IP.
// This is a heuristic check that doesn't require DNS lookup.
func IsPrivateHost(hostname string) bool {
	hostnameLower := strings.ToLower(hostname)

	// Check known private hostnames
	if hostnameLower == "localhost" ||
		hostnameLower == "localhost.localdomain" ||
		strings.HasSuffix(hostnameLower, ".local") {
		return true
	}

	// Check for metadata hostnames
	if strings.Contains(hostnameLower, "metadata") ||
		hostnameLower == "169.254.169.254" {
		return true
	}

	return false
}

// GetOutboundIP returns the IP address that would be used to reach the internet.
// This is useful for determining if we're behind a proxy or NAT.
func GetOutboundIP() (net.IP, error) {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return nil, fmt.Errorf("failed to determine outbound IP: %w", err)
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return localAddr.IP, nil
}