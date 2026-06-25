// Package killswitch provides a global and per-entity emergency kill switch
// that can instantly block upstream API calls via REST API control.
//
// States descend in severity:
//
//	normal            - all requests allowed
//	readonly          - only read operations allowed
//	blocked           - all requests blocked
//	commands_disabled - command/tool use blocked, other requests allowed
package killswitch

import (
	"context"
	"strconv"
	"sync"

	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/types"
)

// State represents the global kill switch severity level.
type State int

const (
	StateNormal           State = iota // all requests allowed
	StateReadonly                      // only reads allowed
	StateBlocked                       // all requests blocked
	StateCommandsDisabled              // commands/tools blocked
)

// String returns the human-readable name of the state.
func (s State) String() string {
	switch s {
	case StateNormal:
		return "normal"
	case StateReadonly:
		return "readonly"
	case StateBlocked:
		return "blocked"
	case StateCommandsDisabled:
		return "commands_disabled"
	default:
		return "unknown"
	}
}

// KillSwitch controls global and per-entity emergency states.
// All exported methods are safe for concurrent use.
type KillSwitch struct {
	mu                sync.RWMutex
	globalState       State
	disabledUsers     map[int64]bool
	disabledProviders map[int64]bool
}

// New creates a KillSwitch with global state normal and no disabled entities.
func New() *KillSwitch {
	return &KillSwitch{
		globalState:       StateNormal,
		disabledUsers:     make(map[int64]bool),
		disabledProviders: make(map[int64]bool),
	}
}

// SetGlobalState sets the global kill switch state.
func (ks *KillSwitch) SetGlobalState(state State) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.globalState = state
}

// GlobalState returns the current global kill switch state.
func (ks *KillSwitch) GlobalState() State {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.globalState
}

// DisableUser adds a user ID to the disabled list.
// Disabled users are blocked regardless of global state.
func (ks *KillSwitch) DisableUser(userID int64) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.disabledUsers[userID] = true
}

// EnableUser removes a user ID from the disabled list.
func (ks *KillSwitch) EnableUser(userID int64) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	delete(ks.disabledUsers, userID)
}

// IsUserDisabled reports whether the given user ID is explicitly disabled.
func (ks *KillSwitch) IsUserDisabled(userID int64) bool {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.disabledUsers[userID]
}

// DisableProvider adds a provider ID to the disabled list.
// Disabled providers are unavailable for routing.
func (ks *KillSwitch) DisableProvider(providerID int64) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.disabledProviders[providerID] = true
}

// EnableProvider removes a provider ID from the disabled list.
func (ks *KillSwitch) EnableProvider(providerID int64) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	delete(ks.disabledProviders, providerID)
}

// IsProviderDisabled reports whether the given provider ID is explicitly disabled.
func (ks *KillSwitch) IsProviderDisabled(providerID int64) bool {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.disabledProviders[providerID]
}

// IsBlocked checks whether the request represented by ctx should be blocked.
// It evaluates global state first, then per-entity overrides extracted from the context.
//
// Global states (highest priority):
//   - StateBlocked: returns true, "global kill switch active"
//   - StateReadonly: returns true, "system is in read-only mode"
//   - StateCommandsDisabled: returns true, "commands are disabled"
//
// Per-user override:
//   - If ctx contains a *types.AdminUser or *types.User whose ID matches a
//     disabled-user entry, returns true, "user is disabled".
//
// Per-provider override:
//   - If ctx contains a provider ID matching a disabled-provider entry,
//     returns true, "provider is disabled".
//
// Returns (false, "") when no blocking condition applies.
func (ks *KillSwitch) IsBlocked(ctx context.Context) (bool, string) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()

	switch ks.globalState {
	case StateBlocked:
		return true, "global kill switch active"
	case StateReadonly:
		return true, "system is in read-only mode"
	case StateCommandsDisabled:
		return true, "commands are disabled"
	}

	if providerID, ok := ctx.Value(contextkeys.ProviderIDKey).(int64); ok {
		if ks.disabledProviders[providerID] {
			return true, "provider is disabled"
		}
	}

	userVal, ok := contextkeys.GetUser(ctx)
	if !ok {
		return false, ""
	}

	switch u := userVal.(type) {
	case *types.AdminUser:
		if ks.disabledUsers[u.ID] {
			return true, "user is disabled"
		}
	case *types.User:
		if id, err := strconv.ParseInt(u.InternalUserID, 10, 64); err == nil {
			if ks.disabledUsers[id] {
				return true, "user is disabled"
			}
		}
	}

	return false, ""
}

// Reset clears all state back to normal and removes every disabled entity.
func (ks *KillSwitch) Reset() {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.globalState = StateNormal
	ks.disabledUsers = make(map[int64]bool)
	ks.disabledProviders = make(map[int64]bool)
}
