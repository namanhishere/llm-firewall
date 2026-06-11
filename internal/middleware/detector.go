// Package middleware provides HTTP middleware components for the local AI gateway,
// including secret detection for request/response body scanning.
package middleware

import (
	"math"
	"regexp"
	"sort"
)

// Finding represents a single detected secret within a body.
type Finding struct {
	Pattern  string  // descriptive pattern name (e.g. "anthropic_api_key")
	Match    string  // the matched text
	Entropy  float64 // Shannon entropy of the match
	StartPos int     // byte offset where the match starts
	EndPos   int     // byte offset where the match ends (exclusive)
}

// secretPattern pairs a compiled regex with its descriptive name and entropy threshold.
type secretPattern struct {
	name      string
	re        *regexp.Regexp
	threshold float64 // minimum entropy required to report this match
}

// SecretDetector holds compiled regex patterns and scans byte slices for leaked secrets.
type SecretDetector struct {
	patterns []secretPattern
}

// NewSecretDetector compiles all 26 secret-detection patterns and returns a ready-to-use detector.
// It panics if any regex fails to compile — patterns are validated at construction time.
func NewSecretDetector() *SecretDetector {
	return &SecretDetector{
		patterns: []secretPattern{
			// 1. Anthropic API key
			{name: "anthropic_api_key", threshold: 3.5, re: regexp.MustCompile(`sk-ant-[a-zA-Z0-9_-]{32,}`)},
			// 2. Generic API key
			{name: "generic_api_key", threshold: 3.5, re: regexp.MustCompile(`(?:api[_-]?key|apikey|secret)[\s:=]+['"]?([a-zA-Z0-9_\-]{20,})['"]?`)},
			// 3. OpenAI key
			{name: "openai_key", threshold: 3.5, re: regexp.MustCompile(`sk-[a-zA-Z0-9]{32,}`)},
			// 4. JWT token
			{name: "jwt_token", threshold: 3.5, re: regexp.MustCompile(`eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+`)},
			// 5. GitHub PAT
			{name: "github_pat", threshold: 3.5, re: regexp.MustCompile(`gh[pousr]_[a-zA-Z0-9]{36}`)},
			// 6. GitHub OAuth
			{name: "github_oauth", threshold: 3.5, re: regexp.MustCompile(`gho_[a-zA-Z0-9]{36}`)},
			// 7. AWS access key
			{name: "aws_access_key", threshold: 3.5, re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
			// 8. AWS secret key pattern
			{name: "aws_secret_key", threshold: 3.5, re: regexp.MustCompile(`(?i)aws.{0,20}secret.{0,10}[a-zA-Z0-9\/+]{40}`)},
			// 9. Slack token
			{name: "slack_token", threshold: 3.5, re: regexp.MustCompile(`xox[abps]-[a-zA-Z0-9-]{10,}`)},
			// 10. Slack webhook
			{name: "slack_webhook", threshold: 3.5, re: regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[a-zA-Z0-9]+`)},
			// 11. Google API key
			{name: "google_api_key", threshold: 3.5, re: regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
			// 12. Age private key
			{name: "age_private_key", threshold: 3.5, re: regexp.MustCompile(`AGE-SECRET-KEY-1[A-Za-z0-9+/]{40,}`)},
			// 13. Age public key
			{name: "age_public_key", threshold: 3.5, re: regexp.MustCompile(`age1[a-z0-9]{40,}`)},
		// 14. SSH private key — structural marker, entropy irrelevant
		{name: "ssh_private_key", threshold: 0.0, re: regexp.MustCompile(`-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----`)},
		// 15. Generic private key marker — catch-all for any PRIVATE KEY header
		{name: "private_key_marker", threshold: 0.0, re: regexp.MustCompile(`-----BEGIN.*PRIVATE KEY-----`)},
			// 16. Bearer token
			{name: "bearer_token", threshold: 3.5, re: regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-._~+/]{10,}=*`)},
			// 17. Authorization header
			{name: "auth_header", threshold: 3.5, re: regexp.MustCompile(`(?i)authorization:?\s*['"]?[A-Za-z0-9\-._~+/]{10,}=*['"]?`)},
			// 18. Connection string
			{name: "connection_string", threshold: 3.5, re: regexp.MustCompile(`(?i)(?:mongodb|postgres|mysql|postgresql|redis)://[^@\s]+:[^@\s]+@`)},
		// 19. PEM certificate — structural marker, entropy irrelevant
		{name: "pem_certificate", threshold: 0.0, re: regexp.MustCompile(`-----BEGIN CERTIFICATE-----`)},
			// 20. Password in JSON
			{name: "password_in_json", threshold: 3.5, re: regexp.MustCompile(`"(?:password|passwd|pwd)"\s*:\s*"[^"]{4,}"`)},
			// 21. Token in JSON
			{name: "token_in_json", threshold: 3.5, re: regexp.MustCompile(`"(?:token|access_token|refresh_token|api_token)"\s*:\s*"[^"]{10,}"`)},
			// 22. Secret in JSON
			{name: "secret_in_json", threshold: 3.5, re: regexp.MustCompile(`"(?:secret|client_secret|private_key)"\s*:\s*"[^"]{10,}"`)},
			// 23. Discord webhook
			{name: "discord_webhook", threshold: 3.5, re: regexp.MustCompile(`https://(?:discord|discordapp)\.com/api/webhooks/\d+/[a-zA-Z0-9_-]+`)},
		// 24. Heroku API key
		{name: "heroku_api_key", threshold: 3.5, re: regexp.MustCompile(`[Hh][Ee][Rr][Oo][Kk][Uu].{0,20}[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`)},
			// 25. Stripe key
			{name: "stripe_key", threshold: 3.5, re: regexp.MustCompile(`[rs]k_(?:live|test)_[a-zA-Z0-9]{24,}`)},
			// 26. Generic hex secret (noisy — requires higher entropy threshold)
			{name: "generic_hex_secret", threshold: 4.0, re: regexp.MustCompile(`[a-fA-F0-9]{40,}`)},
		},
	}
}

// Scan applies all compiled patterns to body and returns findings for matches
// whose Shannon entropy exceeds the pattern's threshold (default 3.5; 4.0 for generic hex).
func (d *SecretDetector) Scan(body []byte) []Finding {
	var findings []Finding
	for _, p := range d.patterns {
		matches := p.re.FindAllIndex(body, -1)
		for _, m := range matches {
			match := string(body[m[0]:m[1]])
			ent := shannonEntropy(match)
			if ent > p.threshold {
				findings = append(findings, Finding{
					Pattern:  p.name,
					Match:    match,
					Entropy:  ent,
					StartPos: m[0],
					EndPos:   m[1],
				})
			}
		}
	}
	return findings
}

// Redact scans body for secrets and replaces every detected match with
// [REDACTED:<pattern_name>]. Overlapping matches are handled by skipping
// any finding whose start position falls inside an already-replaced region.
func (d *SecretDetector) Redact(body []byte) []byte {
	findings := d.Scan(body)
	if len(findings) == 0 {
		return body
	}

	// Sort by start position ascending so we can build the result left-to-right.
	sort.Slice(findings, func(i, j int) bool {
		return findings[i].StartPos < findings[j].StartPos
	})

	var result []byte
	pos := 0
	for _, f := range findings {
		// Skip findings that overlap with an already-replaced region.
		if f.StartPos < pos {
			continue
		}
		result = append(result, body[pos:f.StartPos]...)
		result = append(result, []byte("[REDACTED:"+f.Pattern+"]")...)
		pos = f.EndPos
	}
	result = append(result, body[pos:]...)
	return result
}

// shannonEntropy computes the Shannon entropy of text using byte-level frequencies.
// Returns 0.0 for empty input. The algorithm mirrors Gitleaks:
//
//	H = -sum(p_i * log2(p_i))  for each unique byte b_i with frequency p_i.
func shannonEntropy(text string) float64 {
	if len(text) == 0 {
		return 0.0
	}

	// Count byte frequencies.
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
