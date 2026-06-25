package dlp

// Mode describes how the DLP engine should respond to a finding.
type Mode int

const (
	// LogOnly records findings without modifying the payload.  The caller
	// receives the full Finding slice and is responsible for persistence,
	// alerting, or any other side-effects.
	LogOnly Mode = iota

	// Redact replaces every detected secret with a redacted placeholder.
	// The sanitized payload is returned alongside the findings so that
	// callers can use either or both.
	Redact

	// Block indicates that any finding should halt processing and return
	// an error.  The payload is not modified; callers should use the
	// findings to construct an appropriate error response.
	Block
)

// String satisfies fmt.Stringer.
func (m Mode) String() string {
	switch m {
	case LogOnly:
		return "log_only"
	case Redact:
		return "redact"
	case Block:
		return "block"
	default:
		return "unknown"
	}
}

// Action describes the outcome of applying a policy to a scan result.
type Action struct {
	Mode      Mode     // which mode was applied
	Blocked   bool     // true when Mode == Block
	Findings  []Finding // all findings (never nil; empty slice when clean)
	Sanitized []byte   `json:"-"` // sanitized payload; populated only for Redact mode
}

// Result wraps Scan + ApplyPolicy into a single call for the common case.
type Result struct {
	Findings  []Finding
	Action    Action
	Payload   []byte // original payload (for Block) or sanitized (for Redact)
}

// ApplyPolicy scans the payload with the default scanner and applies mode.
// It is shorthand for:
//
//	findings := Scan(payload)
//	return ApplyPolicy(payload, findings, mode)
//
// Use NewPolicy() to customise the scanner (e.g. to exclude specific patterns).
func ApplyPolicy(payload []byte, mode Mode) Result {
	return NewPolicy().Apply(payload, mode)
}

// Policy holds a configured scanner and applies scan + policy in one call.
// The zero value is ready to use with default settings.
type Policy struct {
	Scanner *Scanner
}

// NewPolicy returns a Policy backed by a default scanner.
func NewPolicy() *Policy {
	return &Policy{Scanner: NewScanner()}
}

// Apply scans the payload and returns an Action describing the outcome.
// The original payload is returned unchanged when mode is LogOnly or Block;
// the sanitized payload is returned when mode is Redact.
//
// If no findings are produced, all three modes behave identically (Action with
// Blocked=false, empty Findings, Payload=original).
func (p *Policy) Apply(payload []byte, mode Mode) Result {
	findings := p.Scanner.Scan(payload)
	blocked := len(findings) > 0 && mode == Block

	sanitized := payload
	if mode == Redact && len(findings) > 0 {
		sanitized = Sanitize(payload, findings)
	}

	return Result{
		Findings: findings,
		Action: Action{
			Mode:      mode,
			Blocked:   blocked,
			Findings:  findings,
			Sanitized: sanitized,
		},
		Payload: sanitized,
	}
}

// ApplyScan applies mode to an already-computed finding set.  This is useful
// when the caller wants to reuse a scan result across multiple policy modes
// without rescanning.
func ApplyScan(payload []byte, findings []Finding, mode Mode) Action {
	blocked := len(findings) > 0 && mode == Block
	sanitized := payload
	if mode == Redact && len(findings) > 0 {
		sanitized = Sanitize(payload, findings)
	}
	return Action{
		Mode:      mode,
		Blocked:   blocked,
		Findings:  findings,
		Sanitized: sanitized,
	}
}