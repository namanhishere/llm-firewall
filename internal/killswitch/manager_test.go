package killswitch

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/types"
)

func ctxWithAdminUser(userID int64) context.Context {
	return context.WithValue(context.Background(), contextkeys.UserKey,
		&types.AdminUser{ID: userID})
}

func ctxWithUser(internalUserID string) context.Context {
	return context.WithValue(context.Background(), contextkeys.UserKey,
		&types.User{InternalUserID: internalUserID})
}

func ctxWithProviderID(providerID int64) context.Context {
	return context.WithValue(context.Background(), contextkeys.ProviderIDKey, providerID)
}

// --- State string representations ---

func TestStateStrings(t *testing.T) {
	tests := []struct {
		state State
		want  string
	}{
		{StateNormal, "normal"},
		{StateReadonly, "readonly"},
		{StateBlocked, "blocked"},
		{StateCommandsDisabled, "commands_disabled"},
		{State(99), "unknown"},
	}
	for _, tt := range tests {
		got := tt.state.String()
		if got != tt.want {
			t.Errorf("State(%d).String() = %q, want %q", tt.state, got, tt.want)
		}
	}
}

// --- Initial state ---

func TestInitialStateIsNormal(t *testing.T) {
	ks := New()
	if ks.GlobalState() != StateNormal {
		t.Errorf("initial GlobalState = %v, want StateNormal", ks.GlobalState())
	}
	blocked, _ := ks.IsBlocked(context.Background())
	if blocked {
		t.Error("initial IsBlocked should be false")
	}
}

// --- Global states ---

func TestGlobalBlocked(t *testing.T) {
	ks := New()
	ks.SetGlobalState(StateBlocked)

	blocked, reason := ks.IsBlocked(context.Background())
	if !blocked {
		t.Error("expected blocked=true after setting global blocked")
	}
	if reason != "global kill switch active" {
		t.Errorf("reason = %q, want 'global kill switch active'", reason)
	}
}

func TestGlobalReadonly(t *testing.T) {
	ks := New()
	ks.SetGlobalState(StateReadonly)

	blocked, reason := ks.IsBlocked(context.Background())
	if !blocked {
		t.Error("expected blocked=true after setting global readonly")
	}
	if reason != "system is in read-only mode" {
		t.Errorf("reason = %q, want 'system is in read-only mode'", reason)
	}
}

func TestGlobalCommandsDisabled(t *testing.T) {
	ks := New()
	ks.SetGlobalState(StateCommandsDisabled)

	blocked, reason := ks.IsBlocked(context.Background())
	if !blocked {
		t.Error("expected blocked=true after setting global commands_disabled")
	}
	if reason != "commands are disabled" {
		t.Errorf("reason = %q, want 'commands are disabled'", reason)
	}
}

func TestGlobalStateTransitions(t *testing.T) {
	ks := New()

	states := []State{StateReadonly, StateBlocked, StateCommandsDisabled, StateNormal}
	for _, s := range states {
		ks.SetGlobalState(s)
		if got := ks.GlobalState(); got != s {
			t.Errorf("GlobalState() = %v, want %v after SetGlobalState(%v)", got, s, s)
		}
	}
}

// --- Per-user disable / enable ---

func TestDisableUserBlocksContext(t *testing.T) {
	ks := New()
	const userID int64 = 42
	ks.DisableUser(userID)

	ctx := ctxWithAdminUser(userID)
	blocked, reason := ks.IsBlocked(ctx)
	if !blocked {
		t.Error("expected blocked=true for disabled user")
	}
	if reason != "user is disabled" {
		t.Errorf("reason = %q, want 'user is disabled'", reason)
	}
}

func TestDisableUser_UserType(t *testing.T) {
	ks := New()
	const userID int64 = 99
	ks.DisableUser(userID)

	ctx := ctxWithUser(fmt.Sprintf("%d", userID))
	blocked, reason := ks.IsBlocked(ctx)
	if !blocked {
		t.Error("expected blocked=true for disabled user (*types.User)")
	}
	if reason != "user is disabled" {
		t.Errorf("reason = %q, want 'user is disabled'", reason)
	}
}

func TestEnableUserRestoresAccess(t *testing.T) {
	ks := New()
	const userID int64 = 7
	ks.DisableUser(userID)

	ctx := ctxWithAdminUser(userID)
	if blocked, _ := ks.IsBlocked(ctx); !blocked {
		t.Fatal("expected blocked after DisableUser")
	}

	ks.EnableUser(userID)
	if blocked, _ := ks.IsBlocked(ctx); blocked {
		t.Error("expected not blocked after EnableUser")
	}
}

func TestIsUserDisabled(t *testing.T) {
	ks := New()
	const userID int64 = 55
	if ks.IsUserDisabled(userID) {
		t.Error("user should not be disabled initially")
	}
	ks.DisableUser(userID)
	if !ks.IsUserDisabled(userID) {
		t.Error("user should be disabled after DisableUser")
	}
	ks.EnableUser(userID)
	if ks.IsUserDisabled(userID) {
		t.Error("user should not be disabled after EnableUser")
	}
}

func TestUserNotExplicitlyDisabled(t *testing.T) {
	ks := New()
	ctx := ctxWithAdminUser(10)
	blocked, _ := ks.IsBlocked(ctx)
	if blocked {
		t.Error("user 10 should not be blocked when never disabled")
	}
}

func TestNonExistentUserNotBlocked(t *testing.T) {
	ks := New()
	ks.DisableUser(1)   // disable user 1
	ctx := ctxWithAdminUser(999) // user 999 is not disabled
	blocked, _ := ks.IsBlocked(ctx)
	if blocked {
		t.Error("user 999 should not be blocked when only user 1 is disabled")
	}
}

func TestUserDisabled_NonParseableInternalID(t *testing.T) {
	ks := New()
	ks.DisableUser(123)
	// InternalUserID is not a number — parsing fails, so check is skipped.
	ctx := ctxWithUser("abc-def")
	blocked, _ := ks.IsBlocked(ctx)
	if blocked {
		t.Error("user with non-parseable InternalUserID should not be blocked even if ID matches")
	}
}

// --- Per-provider disable / enable ---

func TestDisableEnableProvider(t *testing.T) {
	ks := New()
	const provID int64 = 10

	if ks.IsProviderDisabled(provID) {
		t.Error("provider should not be disabled initially")
	}
	ks.DisableProvider(provID)
	if !ks.IsProviderDisabled(provID) {
		t.Error("provider should be disabled after DisableProvider")
	}
	ks.EnableProvider(provID)
	if ks.IsProviderDisabled(provID) {
		t.Error("provider should not be disabled after EnableProvider")
	}
}

func TestIsBlocked_ProviderDisabled(t *testing.T) {
	ks := New()
	const provID int64 = 5
	ks.DisableProvider(provID)

	ctx := ctxWithProviderID(provID)
	blocked, reason := ks.IsBlocked(ctx)
	if !blocked {
		t.Error("expected blocked=true for disabled provider")
	}
	if reason != "provider is disabled" {
		t.Errorf("reason = %q, want 'provider is disabled'", reason)
	}
}

func TestIsBlocked_ProviderNotDisabled(t *testing.T) {
	ks := New()
	ctx := ctxWithProviderID(99)
	blocked, _ := ks.IsBlocked(ctx)
	if blocked {
		t.Error("provider 99 should not be blocked when never disabled")
	}
}

func TestIsBlocked_ProviderEnabledRestoresAccess(t *testing.T) {
	ks := New()
	const provID int64 = 7
	ks.DisableProvider(provID)

	ctx := ctxWithProviderID(provID)
	if blocked, _ := ks.IsBlocked(ctx); !blocked {
		t.Fatal("expected blocked after DisableProvider")
	}

	ks.EnableProvider(provID)
	if blocked, _ := ks.IsBlocked(ctx); blocked {
		t.Error("expected not blocked after EnableProvider")
	}
}

// --- Reset ---

func TestResetClearsEverything(t *testing.T) {
	ks := New()
	ks.SetGlobalState(StateBlocked)
	ks.DisableUser(1)
	ks.DisableProvider(2)

	ks.Reset()

	if ks.GlobalState() != StateNormal {
		t.Error("Reset should restore StateNormal")
	}
	if ks.IsUserDisabled(1) {
		t.Error("Reset should clear disabled users")
	}
	if ks.IsProviderDisabled(2) {
		t.Error("Reset should clear disabled providers")
	}

	blocked, _ := ks.IsBlocked(context.Background())
	if blocked {
		t.Error("IsBlocked should be false after Reset")
	}
}

// -- Context without user ---

func TestIsBlocked_NoUserInContext(t *testing.T) {
	ks := New()
	// No user in context and global is normal → not blocked
	blocked, reason := ks.IsBlocked(context.Background())
	if blocked {
		t.Error("expected not blocked with no user")
	}
	if reason != "" {
		t.Errorf("expected empty reason, got %q", reason)
	}
}

// --- Concurrent safety ---

func TestConcurrentAccess(t *testing.T) {
	ks := New()
	const goroutines = 50
	var wg sync.WaitGroup

	// Toggle global states from multiple goroutines
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			states := []State{StateNormal, StateReadonly, StateBlocked, StateCommandsDisabled}
			ks.SetGlobalState(states[n%len(states)])
			_ = ks.GlobalState()
		}(i)
	}

	// Toggle users from multiple goroutines
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			uid := int64(n)
			ks.DisableUser(uid)
			_ = ks.IsUserDisabled(uid)
			ks.EnableUser(uid)
			_ = ks.IsUserDisabled(uid)
		}(i)
	}

	// Toggle providers from multiple goroutines
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			pid := int64(n)
			ks.DisableProvider(pid)
			_ = ks.IsProviderDisabled(pid)
			ks.EnableProvider(pid)
			_ = ks.IsProviderDisabled(pid)
		}(i)
	}

	// Concurrent IsBlocked calls
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ctx := ctxWithAdminUser(int64(n))
			_, _ = ks.IsBlocked(ctx)
		}(i)
	}

	wg.Wait()

	// After all goroutines, reset and verify clean
	ks.Reset()
	if ks.GlobalState() != StateNormal {
		t.Error("expected StateNormal after Reset in concurrent test")
	}
}

// --- Global state takes priority over per-user ---

func TestGlobalBlockedOverridesPerUser(t *testing.T) {
	ks := New()
	ks.SetGlobalState(StateBlocked)
	// Global blocked should block even if user is not individually disabled
	ctx := ctxWithAdminUser(999)
	blocked, reason := ks.IsBlocked(ctx)
	if !blocked {
		t.Error("global blocked should block regardless of per-user state")
	}
	if reason != "global kill switch active" {
		t.Errorf("reason = %q, want 'global kill switch active'", reason)
	}
}
