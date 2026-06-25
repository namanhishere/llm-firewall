// Package sandbox provides sandbox policy evaluation and execution profiles
// for gateway-exec integration. It enables configurable security policies
// with allow/block/require_approval rules and sandbox profiles (basic, container, seccomp).
package sandbox

import (
	"regexp"
	"strings"

	"github.com/example/local-ai-gateway/internal/commands"
	"github.com/example/local-ai-gateway/internal/types"
)

// PolicyAction defines the action to take when a policy rule matches.
type PolicyAction string

const (
	// ActionAllow permits command execution without additional checks.
	ActionAllow PolicyAction = "allow"
	// ActionBlock denies command execution immediately.
	ActionBlock PolicyAction = "block"
	// ActionRequireApproval requires admin approval before execution.
	ActionRequireApproval PolicyAction = "require_approval"
)

// PolicyRule defines a single rule for command policy evaluation.
// Rules are evaluated in order; the first matching rule determines the action.
type PolicyRule struct {
	// Pattern is a regex pattern to match against the command string.
	// If empty, matches all commands (use with caution).
	Pattern *regexp.Regexp
	// RawPattern is the raw string pattern for display/debugging.
	RawPattern string
	// Action is the policy action when this rule matches.
	Action PolicyAction
	// Reason is a human-readable explanation for why this rule exists.
	Reason string
	// RiskLevel optionally maps to a classifier risk level.
	// When set, the rule applies to all commands at or above this level.
	RiskLevel string
}

// Policy evaluates commands against a set of rules and returns the appropriate action.
// It provides configurable policy evaluation for gateway-exec integration.
type Policy struct {
	// Name is a human-readable name for this policy.
	Name string
	// Rules is the ordered list of policy rules to evaluate.
	Rules []PolicyRule
	// DefaultAction is the action when no rules match.
	DefaultAction PolicyAction
	// DefaultReason is the reason for the default action.
	DefaultReason string
}

// EvaluationResult represents the outcome of policy evaluation.
type EvaluationResult struct {
	// Action is the policy action to take.
	Action PolicyAction
	// Reason is the human-readable explanation for this decision.
	Reason string
	// MatchedRule is the rule that matched (nil if default was used).
	MatchedRule *PolicyRule
	// Classification is the classifier risk level if available.
	Classification string
}

// PolicyEvaluator provides methods for evaluating commands against policies.
type PolicyEvaluator struct {
	// DefaultPolicy is the policy used when no specific policy is provided.
	DefaultPolicy *Policy
	// Policies maps policy names to policy definitions.
	Policies map[string]*Policy
	// Classifier is the command classifier for risk level checks.
	Classifier *Classifier
}

// Classifier wraps the commands.Classify function for policy evaluation.
type Classifier struct{}

// Classify evaluates a command string against the classifier's rules.
// Returns a Classification with RiskLevel and Reason.
// Uses PermLow to get the intrinsic risk level without user-level enforcement.
func (c *Classifier) Classify(cmd string) commands.Classification {
	return commands.Classify(cmd, types.PermLow)
}

// NewPolicyEvaluator creates a new policy evaluator with default policies.
func NewPolicyEvaluator() *PolicyEvaluator {
	return &PolicyEvaluator{
		DefaultPolicy: DefaultPolicy(),
		Policies:      DefaultPolicies(),
		Classifier:    &Classifier{},
	}
}

// Evaluate checks a command against the policy and returns the evaluation result.
// It first classifies the command for risk level, then evaluates against policy rules.
func (pe *PolicyEvaluator) Evaluate(cmd string) EvaluationResult {
	classification := pe.Classifier.Classify(cmd)
	return pe.EvaluateWithClassification(cmd, classification)
}

// EvaluateWithClassification evaluates a command using an existing classification.
// This allows the caller to reuse a classification from the gateway.
func (pe *PolicyEvaluator) EvaluateWithClassification(cmd string, classification commands.Classification) EvaluationResult {
	return pe.DefaultPolicy.Evaluate(cmd, classification.RiskLevel)
}

// EvaluateWithPolicy evaluates a command using a specific named policy.
func (pe *PolicyEvaluator) EvaluateWithPolicy(policyName string, cmd string) EvaluationResult {
	policy, ok := pe.Policies[policyName]
	if !ok {
		policy = pe.DefaultPolicy
	}
	classification := pe.Classifier.Classify(cmd)
	return policy.Evaluate(cmd, classification.RiskLevel)
}

// Evaluate evaluates a command against the policy and returns the evaluation result.
// The riskLevel parameter allows passing an externally-computed classification.
func (p *Policy) Evaluate(cmd string, riskLevel string) EvaluationResult {
	for i := range p.Rules {
		rule := &p.Rules[i]
		if rule.matches(cmd, riskLevel) {
			return EvaluationResult{
				Action:         rule.Action,
				Reason:         rule.Reason,
				MatchedRule:    rule,
				Classification: riskLevel,
			}
		}
	}

	return EvaluationResult{
		Action:         p.DefaultAction,
		Reason:         p.DefaultReason,
		MatchedRule:    nil,
		Classification: riskLevel,
	}
}

// matches checks if a rule matches the given command and risk level.
func (r *PolicyRule) matches(cmd string, riskLevel string) bool {
	// Check risk level match if specified
	if r.RiskLevel != "" {
		if !riskLevelAtLeast(riskLevel, r.RiskLevel) {
			return false
		}
	}

	// Check pattern match if specified
	if r.Pattern != nil {
		return r.Pattern.MatchString(cmd)
	}

	// If no pattern but risk level matched, this is a catch-all rule
	if r.RiskLevel != "" {
		return true
	}

	return false
}

// riskLevelAtLeast checks if level meets or exceeds the required level.
func riskLevelAtLeast(level, required string) bool {
	return riskOrder(level) >= riskOrder(required)
}

// riskOrder returns the numeric order of a risk level for comparison.
func riskOrder(level string) int {
	switch level {
	case types.RiskLow:
		return 0
	case types.RiskMedium:
		return 1
	case types.RiskHigh:
		return 2
	case types.RiskBlock:
		return 3
	default:
		return 0
	}
}

// DefaultPolicy returns the default policy that mirrors the classifier behavior.
func DefaultPolicy() *Policy {
	return &Policy{
		Name:          "default",
		DefaultAction: ActionAllow,
		DefaultReason: "command permitted by policy",
		Rules: []PolicyRule{
			// BLOCK level: always block (destructive, secrets, system compromise)
			{
				RiskLevel: types.RiskBlock,
				Action:    ActionBlock,
				Reason:    "command blocked: destructive or dangerous operation",
			},
			// HIGH level: require approval (system modifications, network access)
			{
				RiskLevel: types.RiskHigh,
				Action:    ActionRequireApproval,
				Reason:    "command requires admin approval: elevated risk operation",
			},
			// MEDIUM level: allow with logging (package installation, builds)
			{
				RiskLevel: types.RiskMedium,
				Action:    ActionAllow,
				Reason:    "command allowed: moderate risk operation",
			},
			// LOW level: allow (read-only, safe operations)
			{
				RiskLevel: types.RiskLow,
				Action:    ActionAllow,
				Reason:    "command allowed: safe read-only operation",
			},
		},
	}
}

// DefaultPolicies returns a map of named policies for common use cases.
func DefaultPolicies() map[string]*Policy {
	return map[string]*Policy{
		"default": DefaultPolicy(),
		"strict":  StrictPolicy(),
		"permissive": {
			Name:          "permissive",
			DefaultAction: ActionAllow,
			DefaultReason: "command permitted by permissive policy",
			Rules: []PolicyRule{
				{
					RiskLevel: types.RiskBlock,
					Action:    ActionBlock,
					Reason:    "command blocked: destructive or dangerous operation",
				},
				{
					RiskLevel: types.RiskLow,
					Action:    ActionAllow,
					Reason:    "command allowed: safe operation",
				},
			},
		},
	}
}

// StrictPolicy returns a policy that requires approval for HIGH and above.
func StrictPolicy() *Policy {
	return &Policy{
		Name:          "strict",
		DefaultAction: ActionBlock,
		DefaultReason: "command blocked: not permitted by strict policy",
		Rules: []PolicyRule{
			// BLOCK level: always block
			{
				RiskLevel: types.RiskBlock,
				Action:    ActionBlock,
				Reason:    "command blocked: destructive or dangerous operation",
			},
			// HIGH level: require approval
			{
				RiskLevel: types.RiskHigh,
				Action:    ActionRequireApproval,
				Reason:    "command requires admin approval: elevated risk operation",
			},
			// MEDIUM level: allow but log
			{
				RiskLevel: types.RiskMedium,
				Action:    ActionAllow,
				Reason:    "command allowed: moderate risk operation",
			},
			// LOW level: allow
			{
				RiskLevel: types.RiskLow,
				Action:    ActionAllow,
				Reason:    "command allowed: safe read-only operation",
			},
		},
	}
}

// NewCustomPolicy creates a new policy with the given configuration.
func NewCustomPolicy(name string, rules []PolicyRule, defaultAction PolicyAction, defaultReason string) *Policy {
	// Compile regex patterns
	for i := range rules {
		if rules[i].RawPattern != "" && rules[i].Pattern == nil {
			re, err := regexp.Compile(rules[i].RawPattern)
			if err != nil {
				continue // Skip invalid patterns
			}
			rules[i].Pattern = re
		}
	}
	return &Policy{
		Name:          name,
		Rules:         rules,
		DefaultAction: defaultAction,
		DefaultReason: defaultReason,
	}
}

// AddRule adds a rule to a policy. Rules are added at the beginning
// so they take precedence over existing rules.
func (p *Policy) AddRule(rule PolicyRule) {
	// Compile pattern if raw pattern provided
	if rule.RawPattern != "" && rule.Pattern == nil {
		re, err := regexp.Compile(rule.RawPattern)
		if err != nil {
			return // Skip invalid patterns
		}
		rule.Pattern = re
	}
	p.Rules = append([]PolicyRule{rule}, p.Rules...)
}

// ParsePolicyAction converts a string to a PolicyAction.
func ParsePolicyAction(s string) PolicyAction {
	switch strings.ToLower(s) {
	case "allow", "permit":
		return ActionAllow
	case "block", "deny", "reject":
		return ActionBlock
	case "require_approval", "approval", "approve":
		return ActionRequireApproval
	default:
		return ActionAllow
	}
}

// String returns the string representation of a PolicyAction.
func (a PolicyAction) String() string {
	return string(a)
}

// IsBlocking returns true if the action blocks execution.
func (a PolicyAction) IsBlocking() bool {
	return a == ActionBlock
}

// RequiresApproval returns true if the action requires admin approval.
func (a PolicyAction) RequiresApproval() bool {
	return a == ActionRequireApproval
}

// IsAllowed returns true if the action allows execution.
func (a PolicyAction) IsAllowed() bool {
	return a == ActionAllow
}