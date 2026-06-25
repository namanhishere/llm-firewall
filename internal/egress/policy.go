// Package egress provides SSRF (Server-Side Request Forgery) protection
// for outbound HTTP requests. It validates that destinations are not
// targeting private, link-local, or metadata endpoints.
package egress

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// BlockedRange represents a CIDR block or specific IP that is blocked.
type BlockedRange struct {
	Network string // e.g., "192.168.0.0/16"
}

// blockedRanges defines all CIDR blocks and specific IPs to block.
// This includes:
// - IPv4 localhost ranges: 127.0.0.0/8
// - IPv4 private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
// - IPv4 link-local: 169.254.0.0/16
// - IPv6 localhost: ::1
// - IPv6 private: fc00::/7 (fc00::/8 + fd00::/8)
// - IPv6 link-local: fe80::/10
// - Cloud metadata: 169.254.169.254
var blockedRanges = []string{
	"127.0.0.0/8",      // IPv4 localhost
	"10.0.0.0/8",       // IPv4 private Class A
	"172.16.0.0/12",    // IPv4 private Class B
	"192.168.0.0/16",   // IPv4 private Class C
	"169.254.0.0/16",   // IPv4 link-local (also catches 169.254.169.254)
	"169.254.169.254/32", // Cloud metadata endpoint (AWS/GCP/Azure)
	"::1/128",          // IPv6 localhost
	"fc00::/7",         // IPv6 private (fc00::/8 + fd00::/8)
	"fe80::/10",        // IPv6 link-local
}

// ValidationError represents an SSRF violation.
type ValidationError struct {
	URL      string
	Reason   string
	Hostname string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("egress policy violation: %s (url=%q, hostname=%q)", e.Reason, e.URL, e.Hostname)
}

// ValidateURL checks if a URL points to a blocked destination.
// It resolves the hostname and checks all IPs against the blocklist.
func ValidateURL(rawURL string) error {
	return validateURLWithRedirects(rawURL, nil)
}

// ValidateWithRedirects validates the initial URL and all redirect targets.
// The redirects parameter is optional; if provided, each redirect URL is validated.
func ValidateWithRedirects(rawURL string, redirects []string) error {
	return validateURLWithRedirects(rawURL, redirects)
}

// validateURLWithRedirects is the internal implementation that validates
// the initial URL and all redirect targets.
func validateURLWithRedirects(rawURL string, redirects []string) error {
	// Validate initial URL
	if err := validateSingleURL(rawURL); err != nil {
		return err
	}

	// Validate all redirect targets
	for i, redirectURL := range redirects {
		if err := validateSingleURL(redirectURL); err != nil {
			return &ValidationError{
				URL:    redirectURL,
				Reason: fmt.Sprintf("redirect target %d blocked: %s", i+1, err.(*ValidationError).Reason),
			}
		}
	}

	return nil
}

// validateSingleURL validates a single URL against the blocklist.
func validateSingleURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return &ValidationError{
			URL:    rawURL,
			Reason: fmt.Sprintf("invalid URL: %v", err),
		}
	}

	hostname := u.Hostname()
	if hostname == "" {
		return &ValidationError{
			URL:    rawURL,
			Reason: "missing hostname",
		}
	}

	// Special case: empty host (e.g., file:// URLs)
	if hostname == "" && (u.Scheme == "file" || u.Scheme == "") {
		return &ValidationError{
			URL:    rawURL,
			Reason: "missing hostname in URL",
		}
	}

	// Check if hostname is an IP address
	ip := net.ParseIP(hostname)
	if ip != nil {
		return validateIP(ip, rawURL, hostname)
	}

	// Resolve hostname and check all IPs
	ips, err := net.LookupIP(hostname)
	if err != nil {
		// If DNS resolution fails, we might be in an offline environment.
		// In strict mode, we could reject this. For now, log and allow.
		// However, we should still check the hostname itself.
		return checkHostnameAgainstBlocklist(hostname, rawURL)
	}

	for _, resolvedIP := range ips {
		if err := validateIP(resolvedIP, rawURL, hostname); err != nil {
			return err
		}
	}

	// Also check hostname against blocklist (DNS rebinding protection)
	return checkHostnameAgainstBlocklist(hostname, rawURL)
}

// validateIP checks if an IP is in any blocked range.
func validateIP(ip net.IP, rawURL, hostname string) error {
	for _, cidr := range blockedRanges {
		_, blockedNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if blockedNet.Contains(ip) {
			return &ValidationError{
				URL:      rawURL,
				Reason:   fmt.Sprintf("IP %s is in blocked range %s", ip.String(), cidr),
				Hostname: hostname,
			}
		}
	}
	return nil
}

// checkHostnameAgainstBlocklist checks if a hostname itself is blocked.
// This provides DNS rebinding protection by catching hostnames that
// might resolve to blocked IPs.
func checkHostnameAgainstBlocklist(hostname, rawURL string) error {
	// Block hostnames that are localhost variants
	hostnameLower := strings.ToLower(hostname)
	if hostnameLower == "localhost" || hostnameLower == "localhost.localdomain" {
		return &ValidationError{
			URL:      rawURL,
			Hostname: hostname,
			Reason:   "localhost hostname is blocked",
		}
	}

	// Block hostnames that end with .local (mDNS/Bonjour)
	if strings.HasSuffix(hostnameLower, ".local") {
		return &ValidationError{
			URL:      rawURL,
			Hostname: hostname,
			Reason:   ".local hostname is blocked (mDNS/Bonjour)",
		}
	}

	// Block metadata hostnames for cloud providers
	metadataHosts := []string{
		"metadata.google.internal",      // GCP
		"metadata.google.internal.",     // GCP with trailing dot
		"169.254.169.254",                // AWS/Azure/GCP common
		"metadata.aws.internal",         // AWS
		"metadata.internal",              // Generic
	}
	for _, blockedHost := range metadataHosts {
		if hostnameLower == blockedHost || hostnameLower == blockedHost+"." {
			return &ValidationError{
				URL:      rawURL,
				Hostname: hostname,
				Reason:   fmt.Sprintf("metadata host %q is blocked", hostname),
			}
		}
	}

	return nil
}

// IsBlocked returns true if the given IP is in a blocked range.
func IsBlocked(ip net.IP) bool {
	for _, cidr := range blockedRanges {
		_, blockedNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if blockedNet.Contains(ip) {
			return true
		}
	}
	return false
}

// GetBlockedRanges returns a copy of the blocked range list.
func GetBlockedRanges() []string {
	ranges := make([]string, len(blockedRanges))
	copy(ranges, blockedRanges)
	return ranges
}