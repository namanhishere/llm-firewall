package middleware

import (
	"encoding/json"
	"strings"
	"testing"
)

// ---- NewSecretDetector ----

func TestNewSecretDetector_AllPatternsCompile(t *testing.T) {
	// Must not panic — proves all 26 regex patterns compile.
	d := NewSecretDetector()
	if d == nil {
		t.Fatal("NewSecretDetector returned nil")
	}
	if len(d.patterns) < 25 {
		t.Errorf("expected >= 25 patterns, got %d", len(d.patterns))
	}
}

// ---- shannonEntropy ----

func TestShannonEntropy_EmptyString(t *testing.T) {
	if e := shannonEntropy(""); e != 0.0 {
		t.Errorf("empty string entropy = %f, want 0.0", e)
	}
}

func TestShannonEntropy_SingleChar(t *testing.T) {
	if e := shannonEntropy("a"); e != 0.0 {
		t.Errorf("single char entropy = %f, want 0.0", e)
	}
}

func TestShannonEntropy_UniformDistribution(t *testing.T) {
	// 2 unique chars, each appears 4 times → entropy = 1.0
	e := shannonEntropy("abababab")
	if e < 0.99 || e > 1.01 {
		t.Errorf("uniform entropy = %f, want ~1.0", e)
	}
}

func TestShannonEntropy_HelloWorldLowEntropy(t *testing.T) {
	e := shannonEntropy("hello world")
	if e > 3.5 {
		t.Errorf("hello world entropy = %f, expected <= 3.5", e)
	}
}

func TestShannonEntropy_HighEntropyString(t *testing.T) {
	// Random-looking hex string → high entropy
	e := shannonEntropy("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8")
	if e < 3.5 {
		t.Errorf("high-entropy hex entropy = %f, expected > 3.5", e)
	}
}

// ---- Scan: Positive detections ----

func TestScan_AnthropicAPIKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`{"api_key": "sk-ant-api03-abcdef1234567890abcdef1234567890"}`)
	findings := d.Scan(body)

	if len(findings) == 0 {
		t.Fatal("expected at least 1 finding for anthropic key")
	}
	f := findings[0]
	if f.Pattern != "anthropic_api_key" {
		t.Errorf("pattern = %q, want anthropic_api_key", f.Pattern)
	}
	if !strings.Contains(f.Match, "sk-ant-") {
		t.Errorf("match does not contain sk-ant-: %q", f.Match)
	}
	if f.Entropy <= 3.5 {
		t.Errorf("entropy = %f, want > 3.5", f.Entropy)
	}
}

func TestScan_JWT(t *testing.T) {
	d := NewSecretDetector()
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	body := []byte(`{"token":"` + jwt + `"}`)
	findings := d.Scan(body)

	found := false
	for _, f := range findings {
		if f.Pattern == "jwt_token" && strings.Contains(f.Match, jwt) {
			found = true
			if f.Entropy <= 3.5 {
				t.Errorf("JWT entropy = %f, want > 3.5", f.Entropy)
			}
			break
		}
	}
	if !found {
		t.Errorf("JWT not detected; findings: %+v", findings)
	}
}

func TestScan_OpenAIKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`{"key":"sk-projAbCdEfGhIjKlMnOpQrStUvWxYz1234567890"}`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "openai_key")
}

func TestScan_GitHubPAT(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz1234567890`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "github_pat")
}

func TestScan_GitHubOAuth(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`oauth: gho_abcdefghijklmnopqrstuvwxyz1234567890`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "github_oauth")
}

func TestScan_AWSAccessKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "aws_access_key")
}

func TestScan_SlackToken(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`SLACK_BOT_TOKEN=xoxb-123456789012-1234567890123-abcdefghijklmnopqrstuvwx`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "slack_token")
}

func TestScan_SlackWebhook(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`{"url":"https://hooks.slack.com/services/T00000000/B00000000/abcdefghijklmnopqrstuvwx"}`)
	findings := d.Scan(body)
	found := false
	for _, f := range findings {
		if f.Pattern == "slack_webhook" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("slack webhook not detected; findings: %+v", findings)
	}
}

func TestScan_GoogleAPIKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`key=AIzaSyD-abcdefghijklmnopqrstuvwxyz123456`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "google_api_key")
}

func TestScan_AgePrivateKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`AGE-SECRET-KEY-1ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmn`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "age_private_key")
}

func TestScan_SSHPrivateKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAYEA0fakekeydatahereandmorebase64chars
-----END OPENSSH PRIVATE KEY-----`)
	findings := d.Scan(body)
	found := false
	for _, f := range findings {
		if f.Pattern == "ssh_private_key" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("SSH private key not detected; findings: %+v", findings)
	}
}

func TestScan_GenericPrivateKeyMarker(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`-----BEGIN RSA PRIVATE KEY-----
MIICXAIBAAKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0FPqri0cb2JZfXJ/D
-----END RSA PRIVATE KEY-----`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "private_key_marker")
}

func TestScan_BearerToken(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc123def456`)
	findings := d.Scan(body)
	found := false
	for _, f := range findings {
		if f.Pattern == "bearer_token" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("bearer token not detected; findings: %+v", findings)
	}
}

func TestScan_AuthHeader(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`authorization: sk-ant-api03-abcdef1234567890abcdef1234567890`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "auth_header")
}

func TestScan_ConnectionString(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`DATABASE_URL=postgres://user:password123@localhost:5432/mydb`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "connection_string")
}

func TestScan_PEMCertificate(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAKlGqNqK7d/6MA0GCSqGSIb3DQEBCwUAMEUxCzAJBgNV
-----END CERTIFICATE-----`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "pem_certificate")
}

func TestScan_PasswordInJSON(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`{"password": "s3cr3tP@ssw0rd!"}`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "password_in_json")
}

func TestScan_TokenInJSON(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`{"access_token": "ya29.a0AfH6SMBx1234567890abcdefghij"}`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "token_in_json")
}

func TestScan_SecretInJSON(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`{"client_secret": "GOCSPX-abcdefghijklmnopqrstuvwxyz123"}`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "secret_in_json")
}

func TestScan_DiscordWebhook(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`webhook: https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz1234567890`)
	findings := d.Scan(body)
	found := false
	for _, f := range findings {
		if f.Pattern == "discord_webhook" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("discord webhook not detected; findings: %+v", findings)
	}
}

func TestScan_HerokuAPIKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`HEROKU_API_KEY=01234567-89ab-cdef-0123-456789abcdef`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "heroku_api_key")
}

func TestScan_StripeKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`STRIPE_SECRET_KEY=sk_live_abcdefghijklmnopqrstuvwxyz12`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "stripe_key")
}

func TestScan_GenericHexSecretHighEntropy(t *testing.T) {
	d := NewSecretDetector()
	// 40-char mixed-case hex with 22 unique symbols → entropy ≈ 4.46 > 4.0 threshold
	body := []byte(`aAbBcCdDeEfF0123456789aAbBcCdDeEfF0123456789`)
	findings := d.Scan(body)
	found := false
	for _, f := range findings {
		if f.Pattern == "generic_hex_secret" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("generic hex secret not detected; findings: %+v", findings)
	}
}

// ---- Scan: Negative (should NOT detect) ----

func TestScan_HelloWorldNotDetected(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`hello world`)
	findings := d.Scan(body)
	if len(findings) > 0 {
		t.Errorf("'hello world' should not be detected as a secret, got %d findings: %+v", len(findings), findings)
	}
}

func TestScan_NormalJSON(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`{"message": "Hello, how are you?", "count": 42}`)
	findings := d.Scan(body)
	if len(findings) > 0 {
		t.Errorf("normal JSON should not trigger findings, got: %+v", findings)
	}
}

func TestScan_EmptyBody(t *testing.T) {
	d := NewSecretDetector()
	findings := d.Scan([]byte{})
	if len(findings) > 0 {
		t.Errorf("empty body should have no findings, got: %+v", findings)
	}
}

func TestScan_NoSecrets(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`The quick brown fox jumps over the lazy dog. 12345.`)
	findings := d.Scan(body)
	if len(findings) > 0 {
		t.Errorf("clean text should not trigger findings, got: %+v", findings)
	}
}

func TestScan_ShortFakeKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`sk-ant-short`)
	findings := d.Scan(body)
	for _, f := range findings {
		if f.Pattern == "anthropic_api_key" {
			t.Errorf("short fake key should not match anthropic pattern: %+v", f)
		}
	}
}

func TestScan_FakeJWT(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`not.a.jwt.token`)
	findings := d.Scan(body)
	for _, f := range findings {
		if f.Pattern == "jwt_token" {
			t.Errorf("fake JWT should not match: %+v", f)
		}
	}
}

func TestScan_LowEntropyHexNotDetected(t *testing.T) {
	d := NewSecretDetector()
	// 40+ hex chars but all same char → entropy 0
	body := []byte(`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`)
	findings := d.Scan(body)
	for _, f := range findings {
		if f.Pattern == "generic_hex_secret" {
			t.Errorf("low-entropy hex should not be detected: %+v", f)
		}
	}
}

// ---- Redact ----

func TestRedact_AnthropicKeyInJSON(t *testing.T) {
	d := NewSecretDetector()
	original := `{"model":"claude-sonnet-4-5","api_key":"sk-ant-api03-abcdef1234567890abcdef1234567890","temp":0.7}`
	redacted := d.Redact([]byte(original))
	result := string(redacted)

	// Original key must not appear
	if strings.Contains(result, "sk-ant-api03") {
		t.Errorf("redacted body still contains original key: %s", result)
	}
	// Redact placeholder must appear
	if !strings.Contains(result, "[REDACTED:") {
		t.Errorf("redacted body missing [REDACTED:] marker: %s", result)
	}
	// Result must be valid JSON
	var decoded map[string]interface{}
	if err := json.Unmarshal(redacted, &decoded); err != nil {
		t.Fatalf("redacted body is not valid JSON: %v\nBody: %s", err, result)
	}
}

func TestRedact_MultipleSecrets(t *testing.T) {
	d := NewSecretDetector()
	original := `{"key1":"sk-ant-api03-abcdef1234567890abcdef1234567890","key2":"sk-projAbCdEfGhIjKlMnOpQrStUvWxYz1234567890"}`
	redacted := d.Redact([]byte(original))
	result := string(redacted)

	if strings.Contains(result, "sk-ant") {
		t.Error("redacted body still contains anthropic key")
	}
	if strings.Contains(result, "sk-proj") {
		t.Error("redacted body still contains openai key")
	}

	var decoded map[string]interface{}
	if err := json.Unmarshal(redacted, &decoded); err != nil {
		t.Fatalf("redacted body is not valid JSON: %v\nBody: %s", err, result)
	}
}

func TestRedact_SecretAtBeginning(t *testing.T) {
	d := NewSecretDetector()
	original := `sk-ant-api03-abcdef1234567890abcdef1234567890 and some text`
	redacted := d.Redact([]byte(original))
	result := string(redacted)

	if strings.Contains(result, "sk-ant") {
		t.Error("redacted body still contains key")
	}
	if !strings.HasPrefix(result, "[REDACTED:") {
		t.Errorf("redacted should start with placeholder, got: %s", result)
	}
}

func TestRedact_SecretAtEnd(t *testing.T) {
	d := NewSecretDetector()
	original := `some text then sk-ant-api03-abcdef1234567890abcdef1234567890`
	redacted := d.Redact([]byte(original))
	result := string(redacted)

	if strings.Contains(result, "sk-ant") {
		t.Error("redacted body still contains key")
	}
	if !strings.HasSuffix(result, "]") {
		t.Errorf("redacted should end with ], got: %s", result)
	}
}

func TestRedact_EmptyBody(t *testing.T) {
	d := NewSecretDetector()
	redacted := d.Redact([]byte{})
	if len(redacted) != 0 {
		t.Errorf("redacted empty body should be empty, got: %s", redacted)
	}
}

func TestRedact_NoSecretsBody(t *testing.T) {
	d := NewSecretDetector()
	original := `{"status": "ok"}`
	redacted := d.Redact([]byte(original))
	if string(redacted) != original {
		t.Errorf("clean body should be unchanged: got %q, want %q", redacted, original)
	}
}

func TestRedact_PreservesSurroundingJSON(t *testing.T) {
	d := NewSecretDetector()
	original := `{"key": "sk-ant-api03-abcdef1234567890abcdef1234567890"}`
	redacted := d.Redact([]byte(original))
	result := string(redacted)

	// The JSON key and surrounding structure must be preserved
	if !strings.Contains(result, `"key"`) {
		t.Errorf("JSON key name should be preserved: %s", result)
	}
}

// ---- Generic API key pattern ----

func TestScan_GenericAPIKey(t *testing.T) {
	d := NewSecretDetector()
	body := []byte(`api_key: abcdefghijklmnopqrstuvwxyz`)
	findings := d.Scan(body)
	assertPatternFound(t, findings, "generic_api_key")
}

// ---- Helpers ----

func assertPatternFound(t *testing.T, findings []Finding, patternName string) {
	t.Helper()
	for _, f := range findings {
		if f.Pattern == patternName {
			return
		}
	}
	t.Errorf("pattern %q not found in findings: %+v", patternName, findings)
}
