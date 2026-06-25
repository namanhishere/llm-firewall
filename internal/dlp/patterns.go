// Package dlp provides a reusable outbound DLP (Data Loss Prevention) policy engine.
// It owns pattern registration, high-entropy detection, structured scan results, and
// policy application (block / redact / log_only).  The engine is HTTP-independent and
// can be used by request sanitizers, response redactors, audit loggers, and admin
// visibility components.
package dlp

import (
	"math"
	"regexp"
)

// DefaultEntropyThreshold is the Shannon entropy floor for content-based (non-structural)
// patterns.  Matches below this value are discarded unless the pattern explicitly
// disables the entropy check by setting EntropyThreshold to 0.
const DefaultEntropyThreshold = 3.5

// Pattern describes a single DLP pattern.  Compiled patterns are held in a package-level
// registry so that scanners, sanitizers and policy handlers can share the same rule set
// without duplicating regex objects.
type Pattern struct {
	ID                 string         // stable identifier used in findings and audit records
	Description        string         // human-readable explanation of what the pattern detects
	Regex              *regexp.Regexp // compiled; panics on construction failure
	EntropyThreshold  float64         // minimum Shannon entropy (0 = structural, always reported)
	MaxLength          int            // maximum match length to avoid runaway patterns (0 = unlimited)
}

// Entropy returns true when the pattern is content-based (has a non-zero threshold) and
// the supplied entropy value clears it, OR when the pattern is structural (threshold = 0).
func (p Pattern) Entropy(entropy float64) bool {
	return p.EntropyThreshold == 0 || entropy > p.EntropyThreshold
}

// match represents a raw (pre-filter) regex hit with its byte offsets inside the scanned
// payload.  It is an unexported internal struct; only the sanitized Finding type crosses
// package boundaries.
type match struct {
	patternID string
	start     int
	end       int
}

// shannonEntropy computes the Shannon entropy of text using byte-level frequencies.
// Mirrors the Gitleaks algorithm:
//
//	H = -sum(p_i * log2(p_i))  for each unique byte b_i with frequency p_i
func shannonEntropy(text string) float64 {
	if len(text) == 0 {
		return 0.0
	}
	freq := make(map[byte]int)
	for i := 0; i < len(text); i++ {
		freq[text[i]]++
	}
	total := float64(len(text))
	var entropy float64
	for _, count := range freq {
		p := float64(count) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// Registry holds the complete set of DLP patterns.  It is a package-level singleton so
// that all components that need patterns share the same compiled instances.
var Registry = compileRegistry()

func compileRegistry() []Pattern {
	return []Pattern{
		// ── Provider keys ────────────────────────────────────────────────────────
		{
			ID:                "anthropic_api_key",
			Description:       "Anthropic API key (sk-ant-...)",
			Regex:             regexp.MustCompile(`sk-ant-[a-zA-Z0-9_-]{32,}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "openai_api_key",
			Description:       "OpenAI / Azure API key (sk-..., sk-proj-...)",
			Regex:             regexp.MustCompile(`sk-[a-zA-Z0-9]{32,}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "google_api_key",
			Description:       "Google API key (AIza...)",
			Regex:             regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── GitHub tokens ────────────────────────────────────────────────────────
		{
			ID:                "github_pat",
			Description:       "GitHub personal access token (ghp_...)",
			Regex:             regexp.MustCompile(`gh[pusr]_[a-zA-Z0-9]{36}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "github_oauth",
			Description:       "GitHub OAuth access token (gho_...)",
			Regex:             regexp.MustCompile(`gho_[a-zA-Z0-9]{36}`),
			EntropyThreshold:  0,
		},
		{
			ID:                "github_fine_grained_pat",
			Description:       "GitHub fine-grained PAT (github_pat_...)",
			Regex:             regexp.MustCompile(`github_pat_[a-zA-Z0-9_]{22,}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── Infrastructure / cloud ───────────────────────────────────────────────
		{
			ID:                "aws_access_key",
			Description:       "AWS access key ID (AKIA...)",
			Regex:             regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "aws_secret_key",
			Description:       "AWS secret access key",
			Regex:             regexp.MustCompile(`(?i)aws.{0,20}secret.{0,10}[a-zA-Z0-9\/+]{40}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── Slack ────────────────────────────────────────────────────────────────
		{
			ID:                "slack_token",
			Description:       "Slack token (xox[baprs]...)",
			Regex:             regexp.MustCompile(`xox[abps]-[a-zA-Z0-9-]{10,}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "slack_webhook",
			Description:       "Slack webhook URL",
			Regex:             regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[a-zA-Z0-9]+`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── Age keys ────────────────────────────────────────────────────────────
		{
			ID:                "age_private_key",
			Description:       "Age encryption private key (AGE-SECRET-KEY-...)",
			Regex:             regexp.MustCompile(`AGE-SECRET-KEY-1[A-Za-z0-9+/]{40,}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "age_public_key",
			Description:       "Age public key (age1...)",
			Regex:             regexp.MustCompile(`age1[a-zA-Z0-9]{40}`),
			EntropyThreshold:  0,
		},

		// ── SSH / private key structures ─────────────────────────────────────────
		// Structural markers — threshold = 0 so they are always reported.
		{
			ID:                "ssh_private_key",
			Description:       "SSH private key PEM block",
			Regex:             regexp.MustCompile(`-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----`),
			EntropyThreshold:  0,
		},
		{
			ID:                "generic_private_key",
			Description:       "Any PRIVATE KEY PEM block",
			Regex:             regexp.MustCompile(`-----BEGIN.*PRIVATE KEY-----`),
			EntropyThreshold:  0,
		},
		{
			ID:                "pem_certificate",
			Description:       "PEM certificate block",
			Regex:             regexp.MustCompile(`-----BEGIN CERTIFICATE-----`),
			EntropyThreshold:  0,
		},

		// ── Auth headers ─────────────────────────────────────────────────────────
		{
			ID:                "bearer_token",
			Description:       "Bearer token in Authorization header",
			Regex:             regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-._~+/]{10,}=*`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "auth_header",
			Description:       "Authorization header with secret value",
			Regex:             regexp.MustCompile(`(?i)authorization:?\s*['"]?[A-Za-z0-9\-._~+/]{10,}=*['"]?`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── Database connection strings ─────────────────────────────────────────
		{
			ID:                "db_connection_string",
			Description:       "Database connection string with embedded credentials",
			Regex:             regexp.MustCompile(`(?i)(?:mongodb|postgres|postgresql|mysql|redis|mssql)://[^@\s]+:[^@\s]+@`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── JWT ─────────────────────────────────────────────────────────────────
		{
			ID:                "jwt_token",
			Description:       "JSON Web Token",
			Regex:             regexp.MustCompile(`eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── .env / config file patterns ─────────────────────────────────────────
		{
			ID:                "env_file_key",
			Description:       "Key=value pair from .env or environment file",
			Regex:             regexp.MustCompile(`(?i)^[A-Z_][A-Z0-9_]*(?:_URL|_KEY|_SECRET|_TOKEN|_PASSWORD|_CREDENTIALS)?=`),
			EntropyThreshold:  0, // structural — key names are not secret; combined with context
		},

		// ── kubeconfig ───────────────────────────────────────────────────────────
		{
			ID:                "kubeconfig",
			Description:       "Kubernetes configuration file context",
			Regex:             regexp.MustCompile(`(?i)(?:kubeconfig|\.kube/config)`),
			EntropyThreshold:  0,
		},

		// ── npmrc ───────────────────────────────────────────────────────────────
		{
			ID:                "npmrc_auth_token",
			Description:       "npm authentication token in .npmrc",
			Regex:             regexp.MustCompile(`(?i)//registry\.npmjs\.org/:_authToken=`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── pypirc ──────────────────────────────────────────────────────────────
		{
			ID:                "pypirc_credentials",
			Description:       "Python package index credentials in .pypirc",
			Regex:             regexp.MustCompile(`(?i)(?:password|pwd)\s*[=:]\s*\S{8,}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── netrc ───────────────────────────────────────────────────────────────
		{
			ID:                "netrc_credentials",
			Description:       "Credentials in .netrc file",
			Regex:             regexp.MustCompile(`(?i)machine\s+\S+\s+login\s+\S+\s+password\s+\S{8,}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── JSON key/value pairs ────────────────────────────────────────────────
		{
			ID:                "password_in_json",
			Description:       `"password" field in JSON payload`,
			Regex:             regexp.MustCompile(`"(?:password|passwd|pwd)"\s*:\s*"[^"]{4,}"`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "token_in_json",
			Description:       `"token/access_token/refresh_token" in JSON`,
			Regex:             regexp.MustCompile(`"(?:token|access_token|refresh_token|api_token)"\s*:\s*"[^"]{10,}"`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "secret_in_json",
			Description:       `"secret/client_secret/private_key" in JSON`,
			Regex:             regexp.MustCompile(`"(?:secret|client_secret|private_key)"\s*:\s*"[^"]{10,}"`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── Webhook URLs ────────────────────────────────────────────────────────
		{
			ID:                "discord_webhook",
			Description:       "Discord webhook URL",
			Regex:             regexp.MustCompile(`https://(?:discord|discordapp)\.com/api/webhooks/\d+/[a-zA-Z0-9_-]+`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── Other service keys ──────────────────────────────────────────────────
		{
			ID:                "heroku_api_key",
			Description:       "Heroku API key",
			Regex:             regexp.MustCompile(`[Hh][Ee][Rr][Oo][Kk][Uu].{0,20}[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},
		{
			ID:                "stripe_key",
			Description:       "Stripe API key (sk_live..., sk_test..., rk_live..., rk_test...)",
			Regex:             regexp.MustCompile(`[rs]k_(?:live|test)_[a-zA-Z0-9]{24,}`),
			EntropyThreshold:  DefaultEntropyThreshold,
		},

		// ── High-entropy generic fallback ───────────────────────────────────────
		// Requires higher entropy (4.0) to avoid false positives on long hex strings.
		{
			ID:                "generic_hex_secret",
			Description:       "High-entropy hex string (generic fallback)",
			Regex:             regexp.MustCompile(`[a-fA-F0-9]{40,}`),
			EntropyThreshold:  4.0,
		},
	}
}

// PatternByID returns the pattern with the given ID from the default registry,
// or nil if not found.  For use with custom scanner patterns, pass the custom
// slice as the second argument.
func PatternByID(id string, from []Pattern) *Pattern {
	patterns := Registry
	if len(from) > 0 {
		patterns = from
	}
	for i := range patterns {
		if patterns[i].ID == id {
			return &patterns[i]
		}
	}
	return nil
}