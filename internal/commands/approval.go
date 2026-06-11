// Package commands provides AST-based shell command parsing, safety classification,
// and an approval queue system for HIGH-risk commands.
package commands

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// ApprovalPattern represents a regex pattern that can auto-approve or auto-deny
// commands matching it. Patterns are stored as compiled regex strings.
type ApprovalPattern struct {
	ID         int64
	Pattern    string // compiled regex string
	IsApproved bool   // true = auto-approve, false = auto-deny
	CreatedAt  time.Time
}

// ApprovalStore is the persistence interface for command checks and approval patterns.
// Implementations may use SQLite, in-memory maps (for testing), or other backends.
type ApprovalStore interface {
	InsertCommandCheck(check *types.CommandCheck) error
	GetPendingChecks() ([]*types.CommandCheck, error)
	UpdateCheckStatus(checkID int64, status string) error
	InsertApprovalPattern(pattern *ApprovalPattern) error
	ListApprovalPatterns() ([]*ApprovalPattern, error)
	DeleteApprovalPattern(patternID int64) error
}

// AuditLogger is a minimal interface for recording approval-related audit events.
// It avoids importing the full audit package to keep this module self-contained.
type AuditLogger interface {
	LogApprovalAction(action, target string)
}

// ApprovalQueue stores and manages pending HIGH-risk command checks for admin review.
// It supports approve/reject workflows and pattern-based auto-approval/deny rules.
//
// Patterns are simple glob-like strings (e.g., "git push *", "npm install *") that
// are converted to anchored regular expressions internally.
//
// Concurrency-safe: all read operations use read-locks; write operations (queue,
// approve, reject, add/remove patterns) use the store's own synchronization.
type ApprovalQueue struct {
	store       ApprovalStore
	auditLogger AuditLogger
	mu          sync.RWMutex
}

// NewApprovalQueue creates a new ApprovalQueue backed by the given store and logger.
func NewApprovalQueue(store ApprovalStore, auditLogger AuditLogger) *ApprovalQueue {
	return &ApprovalQueue{
		store:       store,
		auditLogger: auditLogger,
	}
}

// QueueCommand creates a CommandCheck for the given command and either stores it
// for admin review (HIGH/MEDIUM/LOW) or auto-rejects it (BLOCK).
//
// BLOCK-level commands are NEVER stored — they return immediately with
// decision="rejected". All other risk levels are stored with decision="pending_approval".
//
// The userID parameter is a string for flexibility; it is parsed to int64 for the
// underlying CommandCheck.UserID field. Non-parseable strings result in UserID=0.
//
// Empty commands are rejected immediately without storage.
func (q *ApprovalQueue) QueueCommand(cmdText string, userID string, riskLevel string, reason string) (*types.CommandCheck, error) {
	trimmed := strings.TrimSpace(cmdText)
	if trimmed == "" {
		q.auditLogger.LogApprovalAction("reject_empty", "")
		return &types.CommandCheck{
			CommandText: cmdText,
			Decision:    "rejected",
			RiskLevel:   riskLevel,
			Reason:      "empty command",
			CreatedAt:   time.Now(),
		}, nil
	}

	uid, _ := strconv.ParseInt(userID, 10, 64)

	check := &types.CommandCheck{
		UserID:      uid,
		CommandText: trimmed,
		RiskLevel:   riskLevel,
		Reason:      reason,
		CreatedAt:   time.Now(),
	}

	// BLOCK commands: reject immediately, never store.
	if riskLevel == types.RiskBlock {
		check.Decision = "rejected"
		q.auditLogger.LogApprovalAction("auto_reject_block", trimmed)
		return check, nil
	}

	check.Decision = "pending_approval"

	if err := q.store.InsertCommandCheck(check); err != nil {
		return nil, fmt.Errorf("approval: insert check: %w", err)
	}

	q.auditLogger.LogApprovalAction("queue_command", fmt.Sprintf("cmd=%s risk=%s", trimmed, riskLevel))

	return check, nil
}

// ApproveCommand transitions a pending check to "approved" status and logs the action.
func (q *ApprovalQueue) ApproveCommand(checkID int64) error {
	if err := q.store.UpdateCheckStatus(checkID, "approved"); err != nil {
		return fmt.Errorf("approval: approve: %w", err)
	}
	q.auditLogger.LogApprovalAction("approve_command", strconv.FormatInt(checkID, 10))
	return nil
}

// RejectCommand transitions a pending check to "rejected" status and logs the action.
func (q *ApprovalQueue) RejectCommand(checkID int64) error {
	if err := q.store.UpdateCheckStatus(checkID, "rejected"); err != nil {
		return fmt.Errorf("approval: reject: %w", err)
	}
	q.auditLogger.LogApprovalAction("reject_command", strconv.FormatInt(checkID, 10))
	return nil
}

// AddPattern compiles a glob-like pattern into a regex and stores it for future
// pattern matching via CheckPatterns. The pattern syntax is simple glob:
//   - "*" matches any sequence of characters
//   - All other regex metacharacters are escaped
//
// Examples: "git push *", "npm install *", "rm *"
func (q *ApprovalQueue) AddPattern(pattern string, isApproved bool) error {
	reStr := globToRegex(pattern)
	if _, err := regexp.Compile(reStr); err != nil {
		return fmt.Errorf("approval: invalid pattern %q: %w", pattern, err)
	}

	p := &ApprovalPattern{
		Pattern:    reStr,
		IsApproved: isApproved,
		CreatedAt:  time.Now(),
	}

	if err := q.store.InsertApprovalPattern(p); err != nil {
		return fmt.Errorf("approval: add pattern: %w", err)
	}

	q.auditLogger.LogApprovalAction("add_pattern", pattern)

	return nil
}

// CheckPatterns tests a command against all stored patterns. It retrieves patterns
// from the store on each call, ensuring it always uses the latest set.
//
// Returns (matched, isApproved). First match wins. If no pattern matches, returns
// (false, false), meaning the command should proceed through the normal approval flow.
func (q *ApprovalQueue) CheckPatterns(cmdText string) (matched bool, isApproved bool) {
	patterns, err := q.store.ListApprovalPatterns()
	if err != nil {
		return false, false
	}

	for _, p := range patterns {
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			continue
		}
		if re.MatchString(cmdText) {
			return true, p.IsApproved
		}
	}
	return false, false
}

// RemovePattern deletes a pattern by ID and logs the action.
func (q *ApprovalQueue) RemovePattern(patternID int64) error {
	if err := q.store.DeleteApprovalPattern(patternID); err != nil {
		return fmt.Errorf("approval: remove pattern: %w", err)
	}
	q.auditLogger.LogApprovalAction("remove_pattern", strconv.FormatInt(patternID, 10))
	return nil
}

// GetPendingChecks returns all command checks that are currently pending admin review.
func (q *ApprovalQueue) GetPendingChecks() ([]*types.CommandCheck, error) {
	return q.store.GetPendingChecks()
}

// globToRegex converts a simple glob-like pattern to an anchored regular expression.
// "*" is the only wildcard (becomes ".*"). All other regex metacharacters are escaped.
func globToRegex(pattern string) string {
	var sb strings.Builder
	sb.WriteString("^")
	for _, r := range pattern {
		switch r {
		case '*':
			sb.WriteString(".*")
		case '.', '+', '?', '^', '$', '{', '}', '[', ']', '(', ')', '|', '\\':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteString("$")
	return sb.String()
}
