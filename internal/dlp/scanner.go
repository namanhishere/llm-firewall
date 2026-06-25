package dlp

import (
	"sort"
)

// Finding represents a single detected secret within a scanned payload.
// The Raw field is intentionally omitted from the exported struct to prevent
// raw secrets from leaking into findings structures intended for logging or
// audit records.  Callers who need the redacted form should use RedactedPreview,
// and callers who need to transform the payload should use Sanitize.
//
// For internal use (within the scanner + sanitizer), raw access is available
// via the unexported match + findingInternal type.
type Finding struct {
	// PatternID identifies which DLP pattern matched.
	PatternID string `json:"pattern_id"`

	// Description is a human-readable explanation of the pattern.
	Description string `json:"description"`

	// RedactedPreview is a safe, non-reversible representation of the match.
	// It is suitable for logging and audit records and never contains the actual
	// secret value.
	//
	// Format: [REDACTED:<pattern_id>:<byte-count>]  e.g.  [REDACTED:github_pat:36]
	//
	// Callers that need a shorter format for display may truncate the byte-count
	// suffix, but the full form is always used in structured audit output.
	RedactedPreview string `json:"redacted_preview"`

	// IsHighEntropy is true when this finding was triggered by the high-entropy
	// generic fallback pattern (generic_hex_secret) rather than a specific token
	// type.  High-entropy findings carry more uncertainty and may warrant
	// additional review in audit workflows.
	IsHighEntropy bool `json:"is_high_entropy"`

	// StartPos is the byte offset in the original payload where the match begins.
	StartPos int `json:"start_pos"`

	// EndPos is the exclusive byte offset in the original payload where the
	// match ends.  Consecutive findings must have non-overlapping intervals for
	// safe replacement during sanitization.
	EndPos int `json:"end_pos"`

	// ByteCount is the length of the match in bytes (EndPos - StartPos).
	ByteCount int `json:"byte_count"`

	// Entropy is the measured Shannon entropy of the matched content.
	// This field is primarily for debugging and testing; it is not used in
	// policy decisions (those are pre-computed at scan time via EntropyThreshold).
	Entropy float64 `json:"entropy,omitempty"`
}

// Scan applies every registered pattern to the supplied payload and returns
// all findings that pass their respective entropy thresholds.  Overlapping
// matches are deduplicated by preferring the earlier (lower startPos) hit;
// if two hits share the same startPos, the longer one wins.
//
// Scan is safe to call concurrently — the pattern registry is read-only after
// package initialization.
func Scan(payload []byte) []Finding {
	return NewScanner().Scan(payload)
}

// Scanner holds scanning state.  A Scanner can be configured with custom
// pattern sets (via WithPatterns) or disabled pattern IDs (via WithoutPatterns).
// The zero value is ready to use with the default registry.
type Scanner struct {
	patterns  []Pattern   // nil = use default registry
	exclude   map[string]bool
}

// NewScanner returns a Scanner backed by the default pattern registry.
func NewScanner() *Scanner {
	return &Scanner{}
}

// WithPatterns replaces the scanner's pattern set.  Nil clears to default.
func (s *Scanner) WithPatterns(patterns []Pattern) *Scanner {
	s.patterns = patterns
	return s
}

// WithoutPatterns removes the given pattern IDs from the scanner's effective
// pattern set.  Removing unknown IDs is a no-op.
func (s *Scanner) WithoutPatterns(ids ...string) *Scanner {
	if s.exclude == nil {
		s.exclude = make(map[string]bool)
	}
	for _, id := range ids {
		s.exclude[id] = true
	}
	return s
}

// activePatterns returns the pattern slice to scan, falling back to the
// default registry when s.patterns is nil.
func (s *Scanner) activePatterns() []Pattern {
	if s.patterns != nil {
		return s.patterns
	}
	return Registry
}

// Scan applies all active patterns to payload and returns filtered findings.
// This method implements the same algorithm as the package-level Scan but
// respects per-scanner configuration.
func (s *Scanner) Scan(payload []byte) []Finding {
	if len(payload) == 0 {
		return nil
	}

	patterns := s.activePatterns()
	var raw []match

	for _, p := range patterns {
		if s.exclude[p.ID] {
			continue
		}
		for _, m := range p.Regex.FindAllIndex(payload, -1) {
			raw = append(raw, match{
				patternID: p.ID,
				start:     m[0],
				end:       m[1],
			})
		}
	}

	if len(raw) == 0 {
		return nil
	}

	// Sort by start ascending; ties broken by length descending (prefer longer).
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].start != raw[j].start {
			return raw[i].start < raw[j].start
		}
		return raw[i].end > raw[j].end
	})

	// Deduplicate overlapping hits: keep the first, skip any that start before
	// the current cursor (i.e. overlap with an already-accepted match).
	var findings []Finding
	pos := 0
	for _, m := range raw {
		if m.start < pos {
			continue
		}
		matchStr := string(payload[m.start:m.end])
		ent := shannonEntropy(matchStr)
		p := PatternByID(m.patternID, patterns)

		if p == nil || !p.Entropy(ent) {
			continue
		}

		bc := m.end - m.start
		findings = append(findings, Finding{
			PatternID:       p.ID,
			Description:     p.Description,
			RedactedPreview: redactPreview(p.ID, bc),
			IsHighEntropy:   p.ID == "generic_hex_secret",
			StartPos:        m.start,
			EndPos:          m.end,
			ByteCount:       bc,
			Entropy:         ent,
		})
		pos = m.end
	}

	return findings
}

// redactPreview builds a safe display string for a finding.  It intentionally
// does NOT include the raw matched value.
func redactPreview(patternID string, byteCount int) string {
	return "[REDACTED:" + patternID + ":" + itoa(byteCount) + "]"
}

// itoa converts a non-negative int to a string without importing strconv.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := make([]byte, 0, 10)
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}