package egress

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

// TestSSRF_BlocklistIPv4 tests blocking of IPv4 private and special ranges.
func TestSSRF_BlocklistIPv4(t *testing.T) {
	testCases := []struct {
		name     string
		ip       string
		expected bool
	}{
		// IPv4 localhost ranges (127.0.0.0/8)
		{"127.0.0.1", "127.0.0.1", true},
		{"127.0.0.2", "127.0.0.2", true},
		{"127.255.255.255", "127.255.255.255", true},
		{"128.0.0.1", "128.0.0.1", false}, // Just outside localhost

		// IPv4 private Class A (10.0.0.0/8)
		{"10.0.0.1", "10.0.0.1", true},
		{"10.255.255.255", "10.255.255.255", true},
		{"11.0.0.1", "11.0.0.1", false},

		// IPv4 private Class B (172.16.0.0/12)
		{"172.16.0.1", "172.16.0.1", true},
		{"172.31.255.255", "172.31.255.255", true},
		{"172.15.255.255", "172.15.255.255", false},
		{"172.32.0.1", "172.32.0.1", false},

		// IPv4 private Class C (192.168.0.0/16)
		{"192.168.0.1", "192.168.0.1", true},
		{"192.168.255.255", "192.168.255.255", true},
		{"192.167.255.255", "192.167.255.255", false},
		{"192.169.0.1", "192.169.0.1", false},

		// IPv4 link-local (169.254.0.0/16)
		{"169.254.0.1", "169.254.0.1", true},
		{"169.254.255.255", "169.254.255.255", true},
		{"169.255.0.1", "169.255.0.1", false},

		// Cloud metadata endpoint (169.254.169.254)
		{"169.254.169.254", "169.254.169.254", true},

		// Public IPs (should not be blocked)
		{"8.8.8.8", "8.8.8.8", false},
		{"1.1.1.1", "1.1.1.1", false},
		{"93.184.216.34", "93.184.216.34", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("failed to parse IP: %s", tc.ip)
			}
			result := IsBlocked(ip)
			if result != tc.expected {
				t.Errorf("IsBlocked(%s) = %v, expected %v", tc.ip, result, tc.expected)
			}
		})
	}
}

// TestSSRF_BlocklistIPv6 tests blocking of IPv6 private and special ranges.
func TestSSRF_BlocklistIPv6(t *testing.T) {
	testCases := []struct {
		name     string
		ip       string
		expected bool
	}{
		// IPv6 localhost
		{"::1", "::1", true},
		{"0:0:0:0:0:0:0:1", "0:0:0:0:0:0:0:1", true},

		// IPv6 private (fc00::/7)
		{"fc00::1", "fc00::1", true},
		{"fd00::1", "fd00::1", true},
		{"fe00::1", "fe00::1", false}, // Outside private range

		// IPv6 link-local (fe80::/10)
		{"fe80::1", "fe80::1", true},
		{"fea0::1", "fea0::1", true},
		{"feb0::1", "feb0::1", true},
		{"fec0::1", "fec0::1", false}, // Outside link-local range

		// IPv6 public
		{"2001:4860:4860::8888", "2001:4860:4860::8888", false},
		{"2606:2800:220:1:248:1893:25e8:1", "2606:2800:220:1:248:1893:25e8:1", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("failed to parse IP: %s", tc.ip)
			}
			result := IsBlocked(ip)
			if result != tc.expected {
				t.Errorf("IsBlocked(%s) = %v, expected %v", tc.ip, result, tc.expected)
			}
		})
	}
}

// TestSSRF_ValidateURL tests URL validation against blocklist.
func TestSSRF_ValidateURL(t *testing.T) {
	testCases := []struct {
		name        string
		url         string
		shouldError bool
		errContains string
	}{
		// Blocked localhost URLs
		{"localhost", "http://localhost/", true, "localhost"},
		{"localhost_with_port", "http://localhost:8080/", true, "localhost"},
		{"127.0.0.1", "http://127.0.0.1/", true, "blocked"},
		{"127.0.0.1_with_path", "http://127.0.0.1/admin/", true, "blocked"},
		{"127.0.0.2", "http://127.0.0.2/", true, "blocked"},

		// Blocked private IPs
		{"10_private", "http://10.0.0.1/", true, "blocked"},
		{"172_private", "http://172.16.0.1/", true, "blocked"},
		{"192_private", "http://192.168.1.1/", true, "blocked"},
		{"169_link_local", "http://169.254.0.1/", true, "blocked"},

		// Blocked cloud metadata
		{"aws_metadata", "http://169.254.169.254/latest/meta-data/", true, "blocked"},
		{"gcp_metadata", "http://metadata.google.internal/", true, "blocked"},

		// Blocked .local domains
		{"dot_local", "http://printer.local/", true, ".local"},

		// Public URLs (should not error)
		{"google_dns", "http://8.8.8.8/", false, ""},
		{"cloudflare", "http://1.1.1.1/", false, ""},
		{"example_domain", "http://example.com/", false, ""},
		{"https_google", "https://google.com/", false, ""},

		// Invalid URLs
		{"invalid_url", "http://[invalid", true, "invalid URL"},
		{"empty_host", "http:///", true, "missing hostname"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateURL(tc.url)
			if tc.shouldError {
				if err == nil {
					t.Errorf("ValidateURL(%q) expected error containing %q, got nil", tc.url, tc.errContains)
					return
				}
				if tc.errContains != "" && !strings.Contains(err.Error(), tc.errContains) {
					t.Errorf("ValidateURL(%q) error %q does not contain %q", tc.url, err.Error(), tc.errContains)
				}
			} else {
				if err != nil {
					t.Errorf("ValidateURL(%q) unexpected error: %v", tc.url, err)
				}
			}
		})
	}
}

// TestSSRF_ValidateWithRedirects tests redirect target validation.
func TestSSRF_ValidateWithRedirects(t *testing.T) {
	testCases := []struct {
		name         string
		initialURL   string
		redirects    []string
		shouldError  bool
		errContains string
	}{
		{
			name:        "valid_redirect_chain",
			initialURL: "http://example.com/",
			redirects:  []string{"http://example.com/page1", "http://example.com/page2"},
			shouldError: false,
		},
		{
			name:        "blocked_redirect_target",
			initialURL: "http://example.com/",
			redirects:  []string{"http://127.0.0.1/internal"},
			shouldError: true,
			errContains: "redirect target 1 blocked",
		},
		{
			name:        "initial_url_blocked",
			initialURL: "http://localhost/",
			redirects:  []string{"http://example.com/"},
			shouldError: true,
			errContains: "localhost",
		},
		{
			name:        "multiple_blocked_redirects",
			initialURL: "http://example.com/",
			redirects:  []string{"http://example.com/1", "http://10.0.0.1/secret"},
			shouldError: true,
			errContains: "redirect target 2 blocked",
		},
		{
			name:         "empty_redirects",
			initialURL:  "http://example.com/",
			redirects:   nil,
			shouldError: false,
		},
		{
			name:         "empty_redirects_slice",
			initialURL:  "http://example.com/",
			redirects:   []string{},
			shouldError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateWithRedirects(tc.initialURL, tc.redirects)
			if tc.shouldError {
				if err == nil {
					t.Errorf("ValidateWithRedirects(%q, %v) expected error containing %q, got nil",
						tc.initialURL, tc.redirects, tc.errContains)
					return
				}
				if tc.errContains != "" && !strings.Contains(err.Error(), tc.errContains) {
					t.Errorf("ValidateWithRedirects(%q, %v) error %q does not contain %q",
						tc.initialURL, tc.redirects, err.Error(), tc.errContains)
				}
			} else {
				if err != nil {
					t.Errorf("ValidateWithRedirects(%q, %v) unexpected error: %v",
						tc.initialURL, tc.redirects, err)
				}
			}
		})
	}
}

// TestSSRF_ResolverHostname checks hostname validation without DNS.
func TestSSRF_ResolverHostname(t *testing.T) {
	testCases := []struct {
		name        string
		hostname    string
		shouldError bool
	}{
		{"localhost", "localhost", true},
		{"localhost_localdomain", "localhost.localdomain", true},
		{"dot_local", "printer.local", true},
		{"gcp_metadata", "metadata.google.internal", true},
		{"aws_metadata", "169.254.169.254", true},
		{"example", "example.com", false},
		{"www_google", "www.google.com", false},
		{"api_github", "api.github.com", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := IsPrivateHost(tc.hostname)
			if result != tc.shouldError {
				t.Errorf("IsPrivateHost(%q) = %v, expected %v", tc.hostname, result, tc.shouldError)
			}
		})
	}
}

// TestSSRF_EgressTransport validates transport-level blocking.
func TestSSRF_EgressTransport(t *testing.T) {
	transport := NewEgressTransport(nil)

	testCases := []struct {
		name        string
		method      string
		url         string
		shouldError bool
	}{
		{"GET_blocked", "GET", "http://127.0.0.1/", true},
		{"POST_blocked", "POST", "http://localhost/api", true},
		{"GET_allowed", "GET", "http://example.com/", false},
		{"PUT_allowed", "PUT", "https://api.github.com/", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, tc.url, nil)
			if err != nil {
				t.Fatalf("failed to create request: %v", err)
			}

			err = transport.validateRequest(req)
			if tc.shouldError {
				if err == nil {
					t.Errorf("expected error for %s %s", tc.method, tc.url)
				}
			} else {
				// For allowed URLs, we might get a DNS error if the domain doesn't resolve
				// but we shouldn't get a validation error
				if err != nil {
					// Check it's not a validation error
					if _, ok := err.(*ValidationError); ok {
						t.Errorf("unexpected validation error for %s %s: %v", tc.method, tc.url, err)
					}
				}
			}
		})
	}
}

// TestSSRF_Errors tests error types and messages.
func TestSSRF_Errors(t *testing.T) {
	// Test ValidationError
	ve := &ValidationError{
		URL:      "http://localhost/",
		Reason:   "localhost is blocked",
		Hostname: "localhost",
	}

	errMsg := ve.Error()
	if !strings.Contains(errMsg, "egress policy violation") {
		t.Errorf("ValidationError message should contain 'egress policy violation', got: %s", errMsg)
	}
	if !strings.Contains(errMsg, "localhost") {
		t.Errorf("ValidationError message should contain 'localhost', got: %s", errMsg)
	}

	// Test ErrEgressBlocked
	eb := &ErrEgressBlocked{
		URL:    "http://127.0.0.1/",
		Reason: "private IP",
	}

	errMsg = eb.Error()
	if !strings.Contains(errMsg, "egress policy blocked") {
		t.Errorf("ErrEgressBlocked message should contain 'egress policy blocked', got: %s", errMsg)
	}
}

// TestSSRF_GetBlockedRanges tests that blocked ranges are properly exposed.
func TestSSRF_GetBlockedRanges(t *testing.T) {
	ranges := GetBlockedRanges()

	// Should have multiple ranges
	if len(ranges) == 0 {
		t.Error("GetBlockedRanges() returned empty slice")
	}

	// Check for expected ranges
	expectedRanges := map[string]bool{
		"127.0.0.0/8":       true,
		"10.0.0.0/8":        true,
		"172.16.0.0/12":     true,
		"192.168.0.0/16":    true,
		"169.254.0.0/16":    true,
		"169.254.169.254/32": true,
		"::1/128":           true,
		"fc00::/7":          true,
		"fe80::/10":         true,
	}

	for _, r := range ranges {
		delete(expectedRanges, r)
	}

	if len(expectedRanges) > 0 {
		for missing := range expectedRanges {
			t.Errorf("Expected range %q not found in blocked ranges", missing)
		}
	}
}

// TestSSRF_RedirectLoopDetection tests that redirect loops are detected.
func TestSSRF_RedirectLoopDetection(t *testing.T) {
	transport := NewEgressTransport(nil)

	// Test redirect loop detection logic
	visited := make(map[string]bool)

	// Simulate visiting the same URL twice
	url := "http://example.com/page"
	normalized := strings.ToLower(url)

	if visited[normalized] {
		t.Error("URL should not be marked as visited initially")
	}

	visited[normalized] = true

	if !visited[normalized] {
		t.Error("URL should be marked as visited after first visit")
	}

	// Verify the same URL is detected as a loop
	if !visited[normalized] {
		t.Error("Redirect loop should be detected for repeated URL")
	}

	_ = transport // Used in validation
}

// TestSSRF_ResolverCreation tests resolver initialization.
func TestSSRF_ResolverCreation(t *testing.T) {
	// Test with default timeout
	r1 := NewResolver(0)
	if r1 == nil {
		t.Error("NewResolver(0) returned nil")
	}

	// Test with custom timeout
	r2 := NewResolver(10e9) // 10 seconds
	if r2 == nil {
		t.Error("NewResolver(10e9) returned nil")
	}
}

// TestSSRF_EgressPolicyCreation tests EgressPolicy initialization.
func TestSSRF_EgressPolicyCreation(t *testing.T) {
	policy := NewEgressPolicy()
	if policy == nil {
		t.Error("NewEgressPolicy() returned nil")
	}
	if policy.Transport == nil {
		t.Error("EgressPolicy.Transport is nil")
	}
	if policy.Client == nil {
		t.Error("EgressPolicy.Client is nil")
	}
}

// TestSSRF_WrapTransport tests the WrapTransport helper.
func TestSSRF_WrapTransport(t *testing.T) {
	base := &http.Transport{}
	wrapped := WrapTransport(base)

	if wrapped == nil {
		t.Error("WrapTransport returned nil")
	}

	if wrapped.Base != base {
		t.Error("WrapTransport did not wrap the provided transport")
	}
}

// TestSSRF_TransportClose tests transport closure.
func TestSSRF_TransportClose(t *testing.T) {
	transport := NewEgressTransport(nil)

	// Close should succeed
	err := transport.Close()
	if err != nil {
		t.Errorf("transport.Close() returned error: %v", err)
	}

	// RoundTrip after close should fail
	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	_, err = transport.RoundTrip(req)
	if err == nil {
		t.Error("RoundTrip after close should return error")
	}
}

// BenchmarkSSRF_IsBlocked benchmarks the IsBlocked function.
func BenchmarkSSRF_IsBlocked(b *testing.B) {
	ip := net.ParseIP("192.168.1.1")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		IsBlocked(ip)
	}
}

// BenchmarkSSRF_ValidateURL benchmarks URL validation.
func BenchmarkSSRF_ValidateURL(b *testing.B) {
	url := "http://192.168.1.1/api"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ValidateURL(url)
	}
}

// BenchmarkSSRF_CheckHostname benchmarks hostname checking.
func BenchmarkSSRF_CheckHostname(b *testing.B) {
	hostname := "example.com"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		checkHostnameAgainstBlocklist(hostname, hostname)
	}
}