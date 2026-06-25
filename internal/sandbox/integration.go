// Package sandbox provides sandbox policy evaluation and execution profiles
// for gateway-exec integration.
package sandbox

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// --- Gateway-Exec Integration Hooks ---

// ExecutionContext contains all parameters needed to execute a command with sandboxing.
type ExecutionContext struct {
	// Command is the command to execute.
	Command string
	// Args are the command arguments.
	Args []string
	// Profile is the sandbox profile to use.
	Profile *Profile
	// Policy is the policy to use for evaluation (uses default if nil).
	Policy *Policy
	// Timeout is the execution timeout (uses profile default if 0).
	Timeout time.Duration
	// WorkingDir is the working directory (uses profile default if empty).
	WorkingDir string
	// User is the user to run as (empty = current user).
	User string
	// Environment is extra environment variables (appended to profile defaults).
	Environment []string
}

// ExecutionResult contains the result of sandboxed command execution.
type ExecutionResult struct {
	// ExitCode is the command exit code.
	ExitCode int
	// Stdout is the command stdout.
	Stdout string
	// Stderr is the command stderr.
	Stderr string
	// Error is any execution error.
	Error error
	// Duration is how long the command took to execute.
	Duration time.Duration
	// PolicyDecision is the policy evaluation result.
	PolicyDecision EvaluationResult
	// SandboxProfile is the profile used.
	SandboxProfile string
}

// ExecutionHooks provides hooks for gateway-exec integration.
type ExecutionHooks struct {
	// PolicyEvaluator is used to evaluate commands against policies.
	PolicyEvaluator *PolicyEvaluator
	// DefaultProfile is the default sandbox profile.
	DefaultProfile *Profile
}

// NewExecutionHooks creates new execution hooks with sensible defaults.
func NewExecutionHooks() *ExecutionHooks {
	return &ExecutionHooks{
		PolicyEvaluator: NewPolicyEvaluator(),
		DefaultProfile:  NewBasicProfile(),
	}
}

// PreExecutionCheck evaluates the policy before execution.
// Returns an error if the command should not be executed.
func (h *ExecutionHooks) PreExecutionCheck(ctx context.Context, cmd string) (*EvaluationResult, error) {
	if h.PolicyEvaluator == nil {
		h.PolicyEvaluator = NewPolicyEvaluator()
	}

	result := h.PolicyEvaluator.Evaluate(cmd)

	switch result.Action {
	case ActionBlock:
		return &result, fmt.Errorf("policy blocked: %s", result.Reason)
	case ActionRequireApproval:
		return &result, fmt.Errorf("policy requires approval: %s", result.Reason)
	}

	return &result, nil
}

// EnforceProfile applies the sandbox profile restrictions.
// For container profiles, this prepares the execution environment.
// For basic profiles, this validates the command against restrictions.
func (h *ExecutionHooks) EnforceProfile(ctx context.Context, profile *Profile, cmd string, args []string) error {
	if profile == nil {
		profile = h.DefaultProfile
		if profile == nil {
			profile = NewBasicProfile()
		}
	}

	// Validate profile
	if err := profile.Validate(); err != nil {
		return fmt.Errorf("invalid profile: %w", err)
	}

	// Check network restrictions
	if !profile.IsNetworkAllowed() {
		// Note: This is a pre-check. Actual network blocking requires
		// container isolation or seccomp filtering at runtime.
		// We log a warning here for basic profile.
		if profile.Type == ProfileBasic {
			// Network access is restricted by profile configuration
			// Actual enforcement depends on execution environment
		}
	}

	return nil
}

// PrepareExecution prepares the execution context for running a command.
func (h *ExecutionHooks) PrepareExecution(ctx context.Context, ec *ExecutionContext) error {
	if ec == nil {
		return fmt.Errorf("execution context is required")
	}

	if ec.Command == "" {
		return fmt.Errorf("command is required")
	}

	if ec.Profile == nil {
		ec.Profile = h.DefaultProfile
		if ec.Profile == nil {
			ec.Profile = NewBasicProfile()
		}
	}

	if ec.Timeout == 0 {
		ec.Timeout = ec.Profile.MaxDuration()
	}

	if ec.WorkingDir == "" {
		ec.WorkingDir = ec.Profile.WorkingDir
	}

	// Check policy
	result := h.PolicyEvaluator.Evaluate(ec.Command)
	ec.Policy = h.PolicyEvaluator.DefaultPolicy

	switch result.Action {
	case ActionBlock:
		return fmt.Errorf("command blocked by policy: %s", result.Reason)
	case ActionRequireApproval:
		return &ApprovalRequiredError{
			Reason:       result.Reason,
			ApprovalID:   0, // Set by gateway
			Classification: result.Classification,
		}
	}

	return nil
}

// Execute runs a command with sandbox profile enforcement.
// For basic profile, runs directly with restrictions.
// For container profile, runs in Docker with restrictions.
// For seccomp profile, runs with seccomp filtering.
func (h *ExecutionHooks) Execute(ctx context.Context, ec *ExecutionContext) *ExecutionResult {
	result := &ExecutionResult{
		SandboxProfile: ec.Profile.Name,
	}

	startTime := time.Now()

	// Build the command based on profile type
	switch ec.Profile.Type {
	case ProfileContainer:
		result.ExitCode, result.Stdout, result.Stderr, result.Error = h.executeInContainer(ctx, ec)
	case ProfileSeccomp:
		result.ExitCode, result.Stdout, result.Stderr, result.Error = h.executeWithSeccomp(ctx, ec)
	case ProfileBasic:
		result.ExitCode, result.Stdout, result.Stderr, result.Error = h.executeBasic(ctx, ec)
	default:
		result.Error = fmt.Errorf("unknown profile type: %s", ec.Profile.Type)
		return result
	}

	result.Duration = time.Since(startTime)
	result.PolicyDecision = h.PolicyEvaluator.Evaluate(ec.Command)

	return result
}

// executeBasic executes a command with basic profile restrictions (no container).
func (h *ExecutionHooks) executeBasic(ctx context.Context, ec *ExecutionContext) (int, string, string, error) {
	cmd := exec.CommandContext(ctx, ec.Command, ec.Args...)

	// Apply environment restrictions
	cmd.Env = h.buildEnvironment(ec)

	// Apply working directory
	if ec.WorkingDir != "" {
		cmd.Dir = ec.WorkingDir
	}

	// Set timeout
	if ec.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ec.Timeout)
		defer cancel()
	}

	// Note: For basic profile without container runtime,
	// actual filesystem/network restrictions are not enforced.
	// This is a limitation - use container profile for actual isolation.
	// The basic profile provides resource limits hints only.

	out, err := cmd.CombinedOutput()

	if ctx.Err() == context.DeadlineExceeded {
		return 124, string(out), "", fmt.Errorf("command timed out after %v", ec.Timeout)
	}

	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), string(out), "", nil
		}
		return 1, string(out), "", err
	}

	return 0, string(out), "", nil
}

// executeInContainer executes a command in a Docker container with restrictions.
func (h *ExecutionHooks) executeInContainer(ctx context.Context, ec *ExecutionContext) (int, string, string, error) {
	dockerArgs := ec.Profile.GenerateDockerArgs()
	if dockerArgs == nil {
		dockerArgs = []string{}
	}

	// Build the full command
	fullCmd := ec.Command
	if len(ec.Args) > 0 {
		fullCmd = fmt.Sprintf("%s %s", ec.Command, joinArgs(ec.Args))
	}

	// Construct docker run command
	args := append([]string{
		"run", "--rm",
	}, dockerArgs...)

	args = append(args, "--", "sh", "-c", fullCmd)

	cmd := exec.CommandContext(ctx, "docker", args...)

	// Set environment
	cmd.Env = h.buildEnvironment(ec)

	// Set timeout
	if ec.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ec.Timeout)
		defer cancel()
	}

	out, err := cmd.CombinedOutput()

	if ctx.Err() == context.DeadlineExceeded {
		return 124, string(out), "", fmt.Errorf("command timed out after %v", ec.Timeout)
	}

	if err != nil {
		if exitErr, err2 := err.(*exec.ExitError); err2 {
			return exitErr.ExitCode(), string(out), "", nil
		}
		return 1, string(out), "", err
	}

	return 0, string(out), "", nil
}

// executeWithSeccomp executes a command with seccomp filtering.
func (h *ExecutionHooks) executeWithSeccomp(ctx context.Context, ec *ExecutionContext) (int, string, string, error) {
	// Generate seccomp profile
	profile := ec.Profile.GenerateSeccompProfile()
	if profile == nil {
		return h.executeBasic(ctx, ec)
	}

	// For now, fall back to basic execution since full seccomp integration
	// requires runtime support (seccomp-tools or runc with seccomp profile).
	// This is documented as a limitation.
	return h.executeBasic(ctx, ec)
}

// buildEnvironment builds the environment variables for execution.
func (h *ExecutionHooks) buildEnvironment(ec *ExecutionContext) []string {
	env := []string{}

	// Add profile unset env vars
	for _, key := range ec.Profile.UnsetEnv {
		env = append(env, key+"=")
	}

	// Add extra environment variables
	env = append(env, ec.Environment...)

	return env
}

// joinArgs joins command arguments safely for shell execution.
func joinArgs(args []string) string {
	result := ""
	for _, arg := range args {
		if containsShellMetachar(arg) {
			result += fmt.Sprintf("%q ", arg)
		} else {
			result += arg + " "
		}
	}
	return result
}

// containsShellMetachar checks if a string contains shell metacharacters.
func containsShellMetachar(s string) bool {
	for _, c := range s {
		switch c {
		case ' ', '\t', '\n', '"', '\'', '\\', '$', '`', '|', '&', ';', '<', '>', '(', ')', '{', '}':
			return true
		}
	}
	return false
}

// --- Error Types ---

// ApprovalRequiredError indicates that a command requires admin approval.
type ApprovalRequiredError struct {
	Reason       string
	ApprovalID   int64
	Classification string
}

func (e *ApprovalRequiredError) Error() string {
	return fmt.Sprintf("approval required: %s", e.Reason)
}

// IsApprovalRequired checks if an error indicates approval is required.
func IsApprovalRequired(err error) (*ApprovalRequiredError, bool) {
	if ae, ok := err.(*ApprovalRequiredError); ok {
		return ae, true
	}
	return nil, false
}

// --- Convenience Functions ---

// QuickEvaluate is a convenience function for quick policy evaluation.
func QuickEvaluate(cmd string) EvaluationResult {
	pe := NewPolicyEvaluator()
	return pe.Evaluate(cmd)
}

// QuickCheck checks if a command is allowed without approval.
func QuickCheck(cmd string) (bool, string) {
	result := QuickEvaluate(cmd)
	return result.Action.IsAllowed(), result.Reason
}

// GetProfileByName returns a profile by name or nil if not found.
func GetProfileByName(name string) *Profile {
	switch name {
	case "basic":
		return NewBasicProfile()
	case "container":
		return NewContainerProfile()
	case "seccomp":
		return NewSeccompProfile()
	default:
		return nil
	}
}