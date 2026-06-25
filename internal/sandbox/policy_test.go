package sandbox

import (
	"regexp"
	"testing"
)

func TestPolicyRule_Matches(t *testing.T) {
	tests := []struct {
		name       string
		rule       PolicyRule
		cmd        string
		riskLevel  string
		wantMatch  bool
	}{
		{
			name: "risk level match only - HIGH",
			rule: PolicyRule{
				RiskLevel: "HIGH",
				Action:    ActionBlock,
				Reason:    "high risk",
			},
			cmd:       "docker run hello",
			riskLevel: "HIGH",
			wantMatch: true,
		},
		{
			name: "risk level match only - BLOCK",
			rule: PolicyRule{
				RiskLevel: "BLOCK",
				Action:    ActionBlock,
				Reason:    "block risk",
			},
			cmd:       "rm -rf /",
			riskLevel: "BLOCK",
			wantMatch: true,
		},
		{
			name: "risk level not met - MEDIUM vs HIGH rule",
			rule: PolicyRule{
				RiskLevel: "HIGH",
				Action:    ActionBlock,
				Reason:    "high risk",
			},
			cmd:       "npm install",
			riskLevel: "MEDIUM",
			wantMatch: false,
		},
		{
			name: "pattern match only",
			rule: PolicyRule{
				RawPattern: "rm -rf /.*",
				Action:     ActionBlock,
				Reason:     "recursive delete",
			},
			cmd:       "rm -rf /tmp",
			riskLevel: "HIGH",
			wantMatch: true,
		},
		{
			name: "pattern no match",
			rule: PolicyRule{
				RawPattern: "docker.*",
				Action:     ActionBlock,
				Reason:     "docker blocked",
			},
			cmd:       "cat /etc/passwd",
			riskLevel: "HIGH",
			wantMatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Compile pattern if needed
			if tt.rule.RawPattern != "" && tt.rule.Pattern == nil {
				tt.rule.Pattern = mustCompile(tt.rule.RawPattern)
			}

			got := tt.rule.matches(tt.cmd, tt.riskLevel)
			if got != tt.wantMatch {
				t.Errorf("PolicyRule.matches() = %v, want %v", got, tt.wantMatch)
			}
		})
	}
}

func TestPolicy_Evaluate(t *testing.T) {
	policy := DefaultPolicy()

	tests := []struct {
		name       string
		cmd        string
		riskLevel  string
		wantAction PolicyAction
	}{
		{
			name:       "BLOCK risk level",
			cmd:        "rm -rf /etc",
			riskLevel:  "BLOCK",
			wantAction: ActionBlock,
		},
		{
			name:       "HIGH risk level",
			cmd:        "docker run hello",
			riskLevel:  "HIGH",
			wantAction: ActionRequireApproval,
		},
		{
			name:       "MEDIUM risk level",
			cmd:        "npm install",
			riskLevel:  "MEDIUM",
			wantAction: ActionAllow,
		},
		{
			name:       "LOW risk level",
			cmd:        "ls -la",
			riskLevel:  "LOW",
			wantAction: ActionAllow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := policy.Evaluate(tt.cmd, tt.riskLevel)
			if result.Action != tt.wantAction {
				t.Errorf("Policy.Evaluate() action = %v, want %v", result.Action, tt.wantAction)
			}
		})
	}
}

func TestPolicyEvaluator_Evaluate(t *testing.T) {
	pe := NewPolicyEvaluator()

	tests := []struct {
		name       string
		cmd        string
		wantAction PolicyAction
	}{
		{
			name:       "blocked destructive command",
			cmd:        "rm -rf /etc/passwd",
			wantAction: ActionBlock,
		},
		{
			name:       "high risk docker",
			cmd:        "docker run nginx",
			wantAction: ActionRequireApproval,
		},
		{
			name:       "medium risk npm install",
			cmd:        "npm install express",
			wantAction: ActionAllow,
		},
		{
			name:       "low risk ls",
			cmd:        "ls -la",
			wantAction: ActionAllow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := pe.Evaluate(tt.cmd)
			if result.Action != tt.wantAction {
				t.Errorf("PolicyEvaluator.Evaluate() action = %v, want %v", result.Action, tt.wantAction)
			}
		})
	}
}

func TestPolicyEvaluator_EvaluateWithPolicy(t *testing.T) {
	pe := NewPolicyEvaluator()

	t.Run("strict policy allows MEDIUM (with logging)", func(t *testing.T) {
		result := pe.EvaluateWithPolicy("strict", "npm install express")
		// Strict policy allows MEDIUM but would log it
		if result.Action != ActionAllow {
			t.Errorf("strict policy MEDIUM action = %v, want %v", result.Action, ActionAllow)
		}
	})

	t.Run("strict policy blocks BLOCK", func(t *testing.T) {
		result := pe.EvaluateWithPolicy("strict", "rm -rf /")
		if result.Action != ActionBlock {
			t.Errorf("strict policy BLOCK action = %v, want %v", result.Action, ActionBlock)
		}
	})

	t.Run("strict policy requires approval for HIGH", func(t *testing.T) {
		result := pe.EvaluateWithPolicy("strict", "docker run nginx")
		if result.Action != ActionRequireApproval {
			t.Errorf("strict policy HIGH action = %v, want %v", result.Action, ActionRequireApproval)
		}
	})

	t.Run("permissive policy allows MEDIUM", func(t *testing.T) {
		result := pe.EvaluateWithPolicy("permissive", "npm install express")
		if result.Action != ActionAllow {
			t.Errorf("permissive policy MEDIUM action = %v, want %v", result.Action, ActionAllow)
		}
	})

	t.Run("unknown policy uses default", func(t *testing.T) {
		result := pe.EvaluateWithPolicy("nonexistent", "ls -la")
		if result.Action != ActionAllow {
			t.Errorf("unknown policy action = %v, want %v", result.Action, ActionAllow)
		}
	})
}

func TestDefaultPolicy(t *testing.T) {
	policy := DefaultPolicy()

	if policy.Name != "default" {
		t.Errorf("DefaultPolicy().Name = %v, want default", policy.Name)
	}

	if len(policy.Rules) == 0 {
		t.Error("DefaultPolicy().Rules is empty")
	}

	// Verify rule ordering (BLOCK should come before HIGH, etc.)
	if len(policy.Rules) >= 4 {
		if policy.Rules[0].RiskLevel != "BLOCK" {
			t.Errorf("First rule should be BLOCK, got %s", policy.Rules[0].RiskLevel)
		}
	}
}

func TestStrictPolicy(t *testing.T) {
	policy := StrictPolicy()

	if policy.Name != "strict" {
		t.Errorf("StrictPolicy().Name = %v, want strict", policy.Name)
	}

	if policy.DefaultAction != ActionBlock {
		t.Errorf("StrictPolicy().DefaultAction = %v, want %v", policy.DefaultAction, ActionBlock)
	}
}

func TestNewCustomPolicy(t *testing.T) {
	policy := NewCustomPolicy(
		"test-policy",
		[]PolicyRule{
			{
				RawPattern: "curl.*",
				Action:     ActionBlock,
				Reason:     "no curl allowed",
			},
			{
				RiskLevel: "LOW",
				Action:    ActionAllow,
				Reason:    "low is ok",
			},
		},
		ActionBlock,
		"blocked by default",
	)

	if policy.Name != "test-policy" {
		t.Errorf("NewCustomPolicy().Name = %v, want test-policy", policy.Name)
	}

	// Test pattern matching
	result := policy.Evaluate("curl https://example.com", "MEDIUM")
	if result.Action != ActionBlock {
		t.Errorf("curl should be blocked, got %v", result.Action)
	}
}

func TestPolicy_AddRule(t *testing.T) {
	policy := &Policy{
		Name:          "test",
		DefaultAction: ActionAllow,
		Rules:         []PolicyRule{},
	}

	policy.AddRule(PolicyRule{
		RawPattern: "^ls",
		Action:     ActionBlock,
		Reason:     "no ls",
	})

	if len(policy.Rules) != 1 {
		t.Errorf("Expected 1 rule, got %d", len(policy.Rules))
	}

	// Rule should be at the beginning (takes precedence)
	result := policy.Evaluate("ls -la", "LOW")
	if result.Action != ActionBlock {
		t.Errorf("Added rule should take precedence, got %v", result.Action)
	}
}

func TestParsePolicyAction(t *testing.T) {
	tests := []struct {
		input    string
		expected PolicyAction
	}{
		{"allow", ActionAllow},
		{"Allow", ActionAllow},
		{"ALLOW", ActionAllow},
		{"permit", ActionAllow},
		{"block", ActionBlock},
		{"Block", ActionBlock},
		{"deny", ActionBlock},
		{"require_approval", ActionRequireApproval},
		{"approval", ActionRequireApproval},
		{"unknown", ActionAllow}, // default
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ParsePolicyAction(tt.input)
			if got != tt.expected {
				t.Errorf("ParsePolicyAction(%q) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestPolicyAction_Helpers(t *testing.T) {
	tests := []struct {
		action   PolicyAction
		blocking bool
		approval bool
		allowed  bool
	}{
		{ActionAllow, false, false, true},
		{ActionBlock, true, false, false},
		{ActionRequireApproval, false, true, false},
	}

	for _, tt := range tests {
		if tt.action.IsBlocking() != tt.blocking {
			t.Errorf("IsBlocking() for %v = %v, want %v", tt.action, tt.action.IsBlocking(), tt.blocking)
		}
		if tt.action.RequiresApproval() != tt.approval {
			t.Errorf("RequiresApproval() for %v = %v, want %v", tt.action, tt.action.RequiresApproval(), tt.approval)
		}
		if tt.action.IsAllowed() != tt.allowed {
			t.Errorf("IsAllowed() for %v = %v, want %v", tt.action, tt.action.IsAllowed(), tt.allowed)
		}
	}
}

func TestRiskLevelAtLeast(t *testing.T) {
	tests := []struct {
		level    string
		required string
		expected bool
	}{
		{"LOW", "LOW", true},
		{"MEDIUM", "LOW", true},
		{"HIGH", "LOW", true},
		{"BLOCK", "LOW", true},
		{"MEDIUM", "MEDIUM", true},
		{"HIGH", "MEDIUM", true},
		{"HIGH", "HIGH", true},
		{"LOW", "MEDIUM", false},
		{"LOW", "HIGH", false},
		{"MEDIUM", "HIGH", false},
	}

	for _, tt := range tests {
		t.Run(tt.level+"_vs_"+tt.required, func(t *testing.T) {
			got := riskLevelAtLeast(tt.level, tt.required)
			if got != tt.expected {
				t.Errorf("riskLevelAtLeast(%q, %q) = %v, want %v", tt.level, tt.required, got, tt.expected)
			}
		})
	}
}

func TestRiskOrder(t *testing.T) {
	tests := []struct {
		level    string
		expected int
	}{
		{"LOW", 0},
		{"MEDIUM", 1},
		{"HIGH", 2},
		{"BLOCK", 3},
		{"UNKNOWN", 0}, // default
	}

	for _, tt := range tests {
		t.Run(tt.level, func(t *testing.T) {
			got := riskOrder(tt.level)
			if got != tt.expected {
				t.Errorf("riskOrder(%q) = %v, want %v", tt.level, got, tt.expected)
			}
		})
	}
}

func TestQuickEvaluate(t *testing.T) {
	result := QuickEvaluate("ls -la")
	if result.Action != ActionAllow {
		t.Errorf("QuickEvaluate(ls -la) = %v, want allow", result.Action)
	}
}

func TestQuickCheck(t *testing.T) {
	allowed, _ := QuickCheck("ls -la")
	if !allowed {
		t.Errorf("QuickCheck(ls -la) allowed = false, want true")
	}

	allowed, _ = QuickCheck("rm -rf /")
	if allowed {
		t.Errorf("QuickCheck(rm -rf /) allowed = true, want false")
	}
}

func mustCompile(pattern string) *regexp.Regexp {
	re, err := regexp.Compile(pattern)
	if err != nil {
		panic(err)
	}
	return re
}