package dlp

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// ─── Pattern Registration ────────────────────────────────────────────────────

func TestRegistry_HasExpectedPatterns(t *testing.T) {
	expected := []string{
		"anthropic_api_key",
		"openai_api_key",
		"google_api_key",
		"github_pat",
		"github_oauth",
		"github_fine_grained_pat",
		"aws_access_key",
		"aws_secret_key",
		"slack_token",
		"slack_webhook",
		"age_private_key",
		"age_public_key",
		"ssh_private_key",
		"generic_private_key",
		"pem_certificate",
		"bearer_token",
		"auth_header",
		"db_connection_string",
		"jwt_token",
		"env_file_key",
		"kubeconfig",
		"npmrc_auth_token",
		"pypirc_credentials",
		"netrc_credentials",
		"password_in_json",
		"token_in_json",
		"secret_in_json",
		"discord_webhook",
		"heroku_api_key",
		"stripe_key",
		"generic_hex_secret",
	}

	seen := make(map[string]bool)
	for _, p := range Registry {
		seen[p.ID] = true
	}

	for _, id := range expected {
		if !seen[id] {
			t.Errorf("expected pattern %q not found in registry", id)
		}
	}

	if len(Registry) < 30 {
		t.Errorf("expected at least 30 patterns, got %d", len(Registry))
	}
}

func TestPatternByID_Exists(t *testing.T) {
	tests := []string{
		"anthropic_api_key",
		"github_pat",
		"jwt_token",
		"generic_hex_secret",
	}

	for _, id := range tests {
		p := PatternByID(id, nil)
		if p == nil {
			t.Errorf("PatternByID(%q) returned nil", id)
			continue
		}
		if p.ID != id {
			t.Errorf("PatternByID(%q).ID = %q", id, p.ID)
		}
	}
}

func TestPatternByID_NotFound(t *testing.T) {
	p := PatternByID("nonexistent_pattern_xyz", nil)
	if p != nil {
		t.Errorf("PatternByID(nonexistent) = %v, want nil", p)
	}
}

func TestPattern_Entropy_ContentBased(t *testing.T) {
	p := Pattern{EntropyThreshold: 3.5}
	if !p.Entropy(4.0) {
		t.Error("content-based pattern with entropy 4.0 should pass")
	}
	if p.Entropy(3.0) {
		t.Error("content-based pattern with entropy 3.0 should fail")
	}
}

func TestPattern_Entropy_Structural(t *testing.T) {
	p := Pattern{EntropyThreshold: 0}
	if !p.Entropy(0.0) {
		t.Error("structural pattern should always pass")
	}
	if !p.Entropy(0.5) {
		t.Error("structural pattern should always pass")
	}
}

// ─── Real-world Secret Examples ──────────────────────────────────────────────

func TestScan_RealWorldAnthropicKey(t *testing.T) {
	d := NewScanner()
	payload := []byte(`sk-ant-api03-abcdef1234567890abcdef1234567890abcdef1234567890`)

	findings := d.Scan(payload)

	if len(findings) == 0 {
		t.Fatal("expected to find anthropic key")
	}
	f := findings[0]
	if f.PatternID != "anthropic_api_key" {
		t.Errorf("pattern = %q, want anthropic_api_key", f.PatternID)
	}
}

func TestScan_RealWorldGitHubPAT(t *testing.T) {
	d := NewScanner()
	// Real GitHub PAT format: ghp_ followed by 36 chars
	payload := []byte(`ghp_abcdefghijklmnopqrstuvwxyz1234567890`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "github_pat" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("github PAT not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldAWSKey(t *testing.T) {
	d := NewScanner()
	// Real AWS access key format: AKIA followed by 16 chars
	payload := []byte(`AKIAIOSFODNN7EXAMPLE`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "aws_access_key" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("AWS access key not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldStripeKey(t *testing.T) {
	d := NewScanner()
	// Real Stripe key format: sk_live_ or sk_test_ followed by 24+ chars
	payload := []byte(`sk_live_abcdefghijklmnopqrstuvwxyz1234567890`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "stripe_key" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Stripe key not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldJWT(t *testing.T) {
	d := NewScanner()
	// Real JWT format: eyJ... . eyJ... . base64url
	payload := []byte(`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "jwt_token" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("JWT not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldSlackToken(t *testing.T) {
	d := NewScanner()
	// Real Slack token format: xox[baprs]- followed by 10+ chars
	payload := []byte(`xoxb-123456789012-1234567890123-abcdefghijklmnopqrstuvwx`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "slack_token" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Slack token not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldDiscordWebhook(t *testing.T) {
	d := NewScanner()
	// Real Discord webhook URL format
	payload := []byte(`https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwx`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "discord_webhook" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Discord webhook not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldDatabaseConnectionString(t *testing.T) {
	d := NewScanner()
	// PostgreSQL connection string with embedded credentials
	payload := []byte(`postgres://admin:P@ssw0rd!@localhost:5432/production_db`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "db_connection_string" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("DB connection string not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldAgePrivateKey(t *testing.T) {
	d := NewScanner()
	// Real age key format: AGE-SECRET-KEY-1 followed by base58 chars
	payload := []byte(`AGE-SECRET-KEY-1ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqr`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "age_private_key" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("age private key not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldSSHPrivateKey(t *testing.T) {
	d := NewScanner()
	payload := []byte(`-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBpR4j8LgQ5p3kT9xP6N2nM7x4pQ8rV2jK3mN6pX0s8QAAAJQn8qK9J/KivQAAAAtzc2gtZWQyNTUxOQAAAEDK5c8F+8rK9pT6L2nL9xP7N3nK0pX8rV2jK3mN6pX0s8QAAAADMzIyMzIyMjIwMTExMTE=
-----END OPENSSH PRIVATE KEY-----`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "ssh_private_key" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("SSH private key not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldGenericHexSecret(t *testing.T) {
	d := NewScanner()
	// High entropy 40-char hex string
	payload := []byte(`aAbBcCdDeEfF0123456789aAbBcCdDeEfF0123456789`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "generic_hex_secret" {
			found = true
			if !f.IsHighEntropy {
				t.Error("generic_hex_secret should be marked as high entropy")
			}
			break
		}
	}
	if !found {
		t.Errorf("generic hex secret not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldEnvFileKey(t *testing.T) {
	d := NewScanner()
	// ENV_FILE_KEY pattern - structural, no entropy check
	payload := []byte(`DATABASE_PASSWORD=super_secret_value`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "env_file_key" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("env file key not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldJSONPassword(t *testing.T) {
	d := NewScanner()
	payload := []byte(`{"password": "s3cr3tP@ssw0rd!"}`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "password_in_json" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("password in JSON not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldJSONToken(t *testing.T) {
	d := NewScanner()
	payload := []byte(`{"access_token": "ya29.a0AfH6SMBx1234567890abcdefghijklmnopqrstuvwxyz"}`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "token_in_json" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("token in JSON not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldAuthHeader(t *testing.T) {
	d := NewScanner()
	payload := []byte(`authorization: secretvalue01234567890`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "auth_header" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("auth header not detected; findings: %+v", findings)
	}
}

func TestScan_RealWorldBearerToken(t *testing.T) {
	d := NewScanner()
	payload := []byte(`Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "bearer_token" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("bearer token not detected; findings: %+v", findings)
	}
}

// ─── SSRF Bypass Test Cases ──────────────────────────────────────────────────

func TestSSRF_BypassViaDecimalIP(t *testing.T) {
	d := NewScanner()
	// 3232235873 = 192.168.1.1 in decimal
	payload := []byte(`http://3232235873/internal/api`)

	findings := d.Scan(payload)
	// This payload should not match any secret pattern
	// The SSRF protection is handled by the egress package, not DLP
	_ = findings
}

func TestSSRF_BypassViaOctalIP(t *testing.T) {
	d := NewScanner()
	// 0300.0250.0001.0001 = 192.168.1.1 in octal
	payload := []byte(`http://0300.0250.0001.0001/internal/api`)

	findings := d.Scan(payload)
	// DLP does not handle SSRF; egress package handles this
	_ = findings
}

func TestSSRF_BypassViaHexIP(t *testing.T) {
	d := NewScanner()
	// 0xC0A80101 = 192.168.1.1 in hex
	payload := []byte(`http://0xC0A80101/internal/api`)

	findings := d.Scan(payload)
	// DLP does not handle SSRF; egress package handles this
	_ = findings
}

func TestScan_LongSecretExceedsMaxLength(t *testing.T) {
	d := NewScanner()
	// Very long fake key (simulating a bypass attempt with oversized input)
	payload := []byte(`sk-ant-` + strings.Repeat("a", 1000))

	findings := d.Scan(payload)
	// Pattern should still match; max length check is per-pattern if set
	_ = findings
}

// ─── Policy Application ───────────────────────────────────────────────────────

func TestApplyPolicy_BlockMode(t *testing.T) {
	payload := []byte(`api_key=sk-ant-api03-abcdef1234567890abcdef1234567890`)

	result := ApplyPolicy(payload, Block)

	if !result.Action.Blocked {
		t.Error("expected Blocked=true for payload with secret")
	}
	if len(result.Findings) == 0 {
		t.Error("expected at least one finding")
	}
}

func TestApplyPolicy_RedactMode(t *testing.T) {
	payload := []byte(`api_key=sk-ant-api03-abcdef1234567890abcdef1234567890`)

	result := ApplyPolicy(payload, Redact)

	if result.Action.Blocked {
		t.Error("expected Blocked=false in redact mode")
	}
	if strings.Contains(string(result.Payload), "sk-ant-api03") {
		t.Error("redacted payload should not contain original key")
	}
	if !strings.Contains(string(result.Payload), "[REDACTED:anthropic_api_key]") {
		t.Error("redacted payload should contain redaction placeholder")
	}
}

func TestApplyPolicy_LogOnlyMode(t *testing.T) {
	payload := []byte(`api_key=sk-ant-api03-abcdef1234567890abcdef1234567890`)

	result := ApplyPolicy(payload, LogOnly)

	if result.Action.Blocked {
		t.Error("expected Blocked=false in log_only mode")
	}
	if len(result.Findings) == 0 {
		t.Error("expected findings in log_only mode")
	}
}

func TestApplyPolicy_NoFindings(t *testing.T) {
	payload := []byte(`{"message": "hello world", "count": 42}`)

	result := ApplyPolicy(payload, Block)

	if result.Action.Blocked {
		t.Error("expected Blocked=false for clean payload")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected no findings for clean payload, got %d", len(result.Findings))
	}
}

// ─── Custom Scanner Configuration ───────────────────────────────────────────

func TestScanner_WithoutPatterns(t *testing.T) {
	d := NewScanner().WithoutPatterns("anthropic_api_key", "github_pat")

	payload := []byte(`sk-ant-api03-abcdef1234567890abcdef1234567890 ghp_abcdefghijklmnopqrstuvwxyz1234567890`)

	findings := d.Scan(payload)

	for _, f := range findings {
		if f.PatternID == "anthropic_api_key" {
			t.Error("anthropic_api_key should be excluded")
		}
		if f.PatternID == "github_pat" {
			t.Error("github_pat should be excluded")
		}
	}
}

func TestScanner_WithPatterns(t *testing.T) {
	d := NewScanner().WithPatterns([]Pattern{
		{
			ID:                "custom_pattern",
			Description:       "Custom test pattern",
			Regex:             mustCompile(`CUSTOM_[A-Z0-9]{10}`),
			EntropyThreshold:  0,
		},
	})

	payload := []byte(`CUSTOM_ABCDE12345`)

	findings := d.Scan(payload)

	found := false
	for _, f := range findings {
		if f.PatternID == "custom_pattern" {
			found = true
			break
		}
	}
	if !found {
		t.Error("custom pattern should detect CUSTOM_ABCDE12345")
	}
}

func TestScanner_EmptyPayload(t *testing.T) {
	d := NewScanner()
	findings := d.Scan([]byte{})
	if len(findings) != 0 {
		t.Errorf("expected no findings for empty payload, got %d", len(findings))
	}
}

// ─── Audit Record ────────────────────────────────────────────────────────────

func TestNewAuditRecord_NoFindings(t *testing.T) {
	record := NewAuditRecord(nil)
	if record.FindingCount != 0 {
		t.Errorf("expected 0 finding count, got %d", record.FindingCount)
	}
	if len(record.Patterns) != 0 {
		t.Errorf("expected 0 patterns, got %d", len(record.Patterns))
	}
}

func TestNewAuditRecord_WithFindings(t *testing.T) {
	findings := []Finding{
		{PatternID: "github_pat", IsHighEntropy: false},
		{PatternID: "anthropic_api_key", IsHighEntropy: false},
		{PatternID: "github_pat", IsHighEntropy: false}, // duplicate
	}

	record := NewAuditRecord(findings)

	if record.FindingCount != 3 {
		t.Errorf("expected 3 finding count, got %d", record.FindingCount)
	}
	if len(record.Patterns) != 2 {
		t.Errorf("expected 2 unique patterns, got %d", len(record.Patterns))
	}
	if record.HighEntropyCount != 0 {
		t.Errorf("expected 0 high entropy count, got %d", record.HighEntropyCount)
	}
}

func TestNewAuditRecord_HighEntropyTracking(t *testing.T) {
	findings := []Finding{
		{PatternID: "generic_hex_secret", IsHighEntropy: true},
		{PatternID: "generic_hex_secret", IsHighEntropy: true},
		{PatternID: "github_pat", IsHighEntropy: false},
	}

	record := NewAuditRecord(findings)

	if record.HighEntropyCount != 2 {
		t.Errorf("expected 2 high entropy count, got %d", record.HighEntropyCount)
	}
}

func TestAuditRecord_JSON(t *testing.T) {
	findings := []Finding{
		{PatternID: "github_pat", StartPos: 0, EndPos: 40, ByteCount: 40},
	}
	record := NewAuditRecord(findings)

	data, err := record.JSON()
	if err != nil {
		t.Fatalf("JSON() failed: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("JSON output is not valid JSON: %v", err)
	}

	if int(parsed["finding_count"].(float64)) != 1 {
		t.Errorf("unexpected finding_count: %v", parsed["finding_count"])
	}
}

func TestAuditRecord_String(t *testing.T) {
	record := NewAuditRecord(nil)
	if s := record.String(); s != "dlp: no findings" {
		t.Errorf("expected 'dlp: no findings', got %q", s)
	}

	findings := []Finding{
		{PatternID: "github_pat"},
		{PatternID: "anthropic_api_key"},
	}
	record = NewAuditRecord(findings)
	s := record.String()
	if !strings.Contains(s, "dlp:") {
		t.Errorf("expected 'dlp:' prefix, got %q", s)
	}
}

// ─── Finding Serialization Safety ───────────────────────────────────────────

func TestFinding_NoRawData(t *testing.T) {
	payload := []byte(`api_key=sk-ant-api03-abcdef1234567890abcdef1234567890`)
	findings := NewScanner().Scan(payload)

	for _, f := range findings {
		// Convert to JSON and verify no raw secret data is present
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatalf("Failed to marshal finding: %v", err)
		}

		if strings.Contains(string(data), "sk-ant-api03") {
			t.Error("Finding JSON should not contain raw secret data")
		}
	}
}

func TestFinding_RedactedPreviewFormat(t *testing.T) {
	payload := []byte(`{"key":"sk-ant-api03-abcdef1234567890abcdef1234567890"}`)
	findings := NewScanner().Scan(payload)

	if len(findings) == 0 {
		t.Fatal("expected at least one finding")
	}

	f := findings[0]
	if !strings.HasPrefix(f.RedactedPreview, "[REDACTED:") {
		t.Errorf("expected RedactedPreview to start with [REDACTED:, got %q", f.RedactedPreview)
	}
	if !strings.Contains(f.RedactedPreview, "anthropic_api_key") {
		t.Errorf("expected RedactedPreview to contain pattern ID, got %q", f.RedactedPreview)
	}
}

// ─── Helpers ────────────────────────────────────────────────────────────────

func mustCompile(pattern string) *regexp.Regexp {
	return regexp.MustCompile(pattern)
}