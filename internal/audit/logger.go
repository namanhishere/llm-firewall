// Package audit provides non-blocking fire-and-forget audit event logging
// with automatic secret redaction and actor extraction from JWT context.
package audit

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/types"
)

// Redactor defines the interface for redacting sensitive values from byte slices.
// This avoids a circular import of internal/middleware while allowing injection
// of a SecretDetector (which satisfies this interface via its Redact method).
type Redactor interface {
	Redact(body []byte) []byte
}

// AuditStore defines the interface for persisting audit log entries.
// Implementations may write to SQLite, a file, or a remote collector.
type AuditStore interface {
	InsertAuditLog(entry *types.AuditLog) error
	InsertSafetyEvent(event *types.SafetyEvent) error
}

// AuditLogger provides fire-and-forget audit event logging.
// Log calls return immediately; the actual write happens in a background goroutine.
// Secret values in the details map are automatically redacted before persistence.
type AuditLogger struct {
	store    AuditStore
	redactor Redactor
}

// NewAuditLogger creates an AuditLogger backed by the given store and redactor.
// Both parameters are required — the constructor does not validate nil.
func NewAuditLogger(store AuditStore, redactor Redactor) *AuditLogger {
	return &AuditLogger{
		store:    store,
		redactor: redactor,
	}
}

// Log records an audit event asynchronously. The call returns immediately;
// the JSON serialization, redaction, and store write happen in a background
// goroutine. Errors from the store are logged to stderr via log.Printf but
// never propagated to the caller — audit failures must not block or fail
// request processing.
func (l *AuditLogger) Log(ctx context.Context, action string, target string, details map[string]interface{}) {
	actor := extractActor(ctx)

	detailsJSON, _ := json.Marshal(details)

	if l.redactor != nil && len(detailsJSON) > 0 {
		detailsJSON = l.redactor.Redact(detailsJSON)
	}

	entry := &types.AuditLog{
		Actor:     actor,
		Action:    action,
		Target:    target,
		Details:   json.RawMessage(detailsJSON),
		CreatedAt: time.Now().UTC(),
	}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[audit] panic writing audit log: %v", r)
			}
		}()
		if err := l.store.InsertAuditLog(entry); err != nil {
			log.Printf("[audit] failed to write audit log: %v", err)
		}
	}()
}

// LogSafetyEvent records a safety event asynchronously with only redacted content.
func (l *AuditLogger) LogSafetyEvent(ctx context.Context, eventType, description string, userID int64, stage, action string, matchedPatterns []string, redactedPreview string) {
	event := &types.SafetyEvent{
		EventType:       eventType,
		Description:     description,
		UserID:          userID,
		Stage:           stage,
		Action:          action,
		MatchedPatterns: matchedPatterns,
		RedactedPreview: redactedPreview,
		CreatedAt:       time.Now().UTC(),
	}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[audit] panic writing safety event: %v", r)
			}
		}()
		if l.store != nil {
			if err := l.store.InsertSafetyEvent(event); err != nil {
				log.Printf("[audit] failed to write safety event: %v", err)
			}
		}
	}()
}

// extractActor retrieves the authenticated user from the context and returns
// their username. Falls back to "system" when no user is found.
func extractActor(ctx context.Context) string {
	user, ok := contextkeys.GetUser(ctx)
	if !ok || user == nil {
		return "system"
	}

	// Try *types.User (API user) first.
	if u, ok := user.(*types.User); ok {
		return u.Username
	}

	// Try *types.AdminUser (admin user).
	if u, ok := user.(*types.AdminUser); ok {
		return u.Username
	}

	return "system"
}
