package dlp

import (
	"bytes"
	"encoding/json"
	"sort"
)

// Sanitize replaces every finding in payload with a safe placeholder.
// It assumes findings are sorted by StartPos and non-overlapping (as returned
// by Scan).  If that invariant cannot be guaranteed, call SortFindings first.
//
// Sanitize is safe to call concurrently with distinct payloads; the findings
// slice must not be shared between concurrent calls modifying the same memory.
func Sanitize(payload []byte, findings []Finding) []byte {
	if len(payload) == 0 || len(findings) == 0 {
		return payload
	}

	// Sort just to be defensive; Scan already returns sorted results.
	sorted := make([]Finding, len(findings))
	copy(sorted, findings)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].StartPos < sorted[j].StartPos
	})

	var out []byte
	pos := 0
	for _, f := range sorted {
		// Skip any findings that start before the current cursor
		// (shouldn't happen with sorted input, but guards against bad callers).
		if f.StartPos < pos {
			continue
		}
		out = append(out, payload[pos:f.StartPos]...)
		out = append(out, placeholderFor(f)...)
		pos = f.EndPos
	}
	out = append(out, payload[pos:]...)
	return out
}

// SortFindings sorts findings by StartPos ascending, with endPos descending
// as a tiebreaker.  This is the canonical order expected by Sanitize.
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].StartPos != findings[j].StartPos {
			return findings[i].StartPos < findings[j].StartPos
		}
		return findings[i].EndPos > findings[j].EndPos
	})
}

// AuditRecord represents a sanitized, log-safe record of a scan event.
// It intentionally contains no raw secret values; only pattern IDs, counts,
// and non-sensitive metadata.
type AuditRecord struct {
	// FindingCount is the total number of secrets detected.
	FindingCount int `json:"finding_count"`
	// Patterns is a deduplicated, sorted list of pattern IDs that were detected.
	Patterns []string `json:"patterns"`
	// Findings contains the full (safe) finding list.  Each finding carries only
	// the redacted preview, not the raw matched text.
	Findings []Finding `json:"findings"`
	// HighEntropyCount is the number of findings triggered by the generic
	// high-entropy fallback pattern.  These warrant closer review.
	HighEntropyCount int `json:"high_entropy_count"`
}

// NewAuditRecord builds a log-safe audit record from a set of findings.
// The returned record contains no raw secret data.
func NewAuditRecord(findings []Finding) AuditRecord {
	if len(findings) == 0 {
		return AuditRecord{}
	}
	seen := make(map[string]bool)
	var patterns []string
	var hiCount int
	for _, f := range findings {
		if !seen[f.PatternID] {
			seen[f.PatternID] = true
			patterns = append(patterns, f.PatternID)
		}
		if f.IsHighEntropy {
			hiCount++
		}
	}
	sort.Strings(patterns)
	return AuditRecord{
		FindingCount:     len(findings),
		Patterns:         patterns,
		Findings:         findings,
		HighEntropyCount: hiCount,
	}
}

// JSON serialises the audit record without the raw Match field (which is
// absent from Finding anyway).  Returns an error only on marshal failure.
func (r AuditRecord) JSON() ([]byte, error) {
	return json.Marshal(r)
}

// String returns a human-readable one-line summary suitable for structured log
// fields that expect a string (e.g. slog.Stringer values).
func (r AuditRecord) String() string {
	if r.FindingCount == 0 {
		return "dlp: no findings"
	}
	return "dlp: " + itoa(r.FindingCount) + " finding(s) [" + joinStrings(r.Patterns) + "]"
}

func joinStrings(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	n := len(parts) - 1
	for _, p := range parts {
		n += len(p)
	}
	buf := make([]byte, 0, n)
	buf = append(buf, parts[0]...)
	for _, p := range parts[1:] {
		buf = append(buf, ',')
		buf = append(buf, p...)
	}
	return string(buf)
}

// placeholderFor returns the redaction string for a single finding.
func placeholderFor(f Finding) []byte {
	return []byte("[REDACTED:" + f.PatternID + "]")
}

// ── SSE / streaming redaction ─────────────────────────────────────────────────

// SSESanitizer incrementally redacts SSE (Server-Sent Events) streams.
// It buffers partial lines and applies Sanitize to each complete event line.
type SSESanitizer struct {
	scanner   *Scanner
	buf       []byte
	onFinding func(Finding) // optional hook for per-event audit logging
}

// NewSSESanitizer returns an SSESanitizer backed by the default scanner.
// Use WithSSEScanner to supply a custom scanner (e.g. with disabled patterns).
func NewSSESanitizer() *SSESanitizer {
	return &SSESanitizer{scanner: NewScanner()}
}

// WithSSEScanner configures a custom scanner for the SSE sanitizer.
func (s *SSESanitizer) WithSSEScanner(sc *Scanner) *SSESanitizer {
	s.scanner = sc
	return s
}

// OnFinding registers a callback invoked for every finding detected during
// streaming.  This allows callers to accumulate audit records without
// materialising the full redacted stream.
func (s *SSESanitizer) OnFinding(fn func(Finding)) *SSESanitizer {
	s.onFinding = fn
	return s
}

// Feed appends raw SSE chunk bytes to the internal buffer.  It returns any
// complete, redacted SSE event lines that have been flushed.  Partial lines
// are held in the buffer until the next Feed call that supplies a newline.
//
// An empty chunk is treated as flush: any remaining buffered content is
// processed and returned immediately.  Callers should send an empty chunk
// (or a chunk that ends with '\n') when the stream is complete to drain the
// final partial line.
//
// Usage example:
//
//	redactedLines, err := s.Feed(chunk)
//	for _, line := range redactedLines {
//	    fmt.Fprintln(w, line)
//	}
func (s *SSESanitizer) Feed(chunk []byte) ([][]byte, error) {
	s.buf = append(s.buf, chunk...)

	var flushed [][]byte
	for {
		// Find the next complete line.
		i := bytes.IndexByte(s.buf, '\n')
		if i < 0 {
			break // no complete line yet
		}
		line := s.buf[:i]
		s.buf = s.buf[i+1:]

		// Strip trailing \r (CRLF).
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}

		// Redact the complete line.
		findings := s.scanner.Scan(line)
		if len(findings) > 0 {
			for _, f := range findings {
				if s.onFinding != nil {
					s.onFinding(f)
				}
			}
		}
		redacted := Sanitize(line, findings)
		flushed = append(flushed, redacted)
	}

	return flushed, nil
}

// Flush drains any remaining buffered content (e.g. a final incomplete SSE
// event at stream end).  It returns the redacted line or nil if the buffer
// is empty.  Call this after the SSE stream is complete.
func (s *SSESanitizer) Flush() []byte {
	if len(s.buf) == 0 {
		return nil
	}
	line := s.buf
	s.buf = nil
	findings := s.scanner.Scan(line)
	for _, f := range findings {
		if s.onFinding != nil {
			s.onFinding(f)
		}
	}
	return Sanitize(line, findings)
}