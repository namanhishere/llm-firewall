package types

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// --- Sensitive Field Exclusion ---

func TestUserJSONExcludesAPITokenHash(t *testing.T) {
	u := User{
		ID:                     1,
		Username:               "alice",
		InternalUserID:         "usr_abc123",
		APITokenHash:           "super_secret_hash_value",
		AllowedProviders:       []string{"anthropic"},
		AllowedModels:          []string{"claude-3-opus"},
		DailyTokenQuota:        100000,
		MonthlyTokenQuota:      3000000,
		CommandPermissionLevel: PermHigh,
		Enabled:                true,
	}

	data, err := json.Marshal(u)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	jsonStr := string(data)
	if strings.Contains(jsonStr, "password_hash") || strings.Contains(jsonStr, "api_token_hash") {
		t.Errorf("JSON output contains sensitive hash field: %s", jsonStr)
	}
}

func TestAdminUserJSONExcludesPasswordHash(t *testing.T) {
	au := AdminUser{
		ID:           1,
		Username:     "admin",
		PasswordHash: "super_secret_bcrypt_hash",
	}

	data, err := json.Marshal(au)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	jsonStr := string(data)
	if strings.Contains(jsonStr, "password_hash") {
		t.Errorf("JSON output contains password_hash: %s", jsonStr)
	}
}

// --- Constants ---

func TestRiskLevelConstants(t *testing.T) {
	tests := []struct {
		name     string
		actual   string
		expected string
	}{
		{"RiskLow", RiskLow, "LOW"},
		{"RiskMedium", RiskMedium, "MEDIUM"},
		{"RiskHigh", RiskHigh, "HIGH"},
		{"RiskBlock", RiskBlock, "BLOCK"},
	}
	for _, tt := range tests {
		if tt.actual != tt.expected {
			t.Errorf("%s: got %q, want %q", tt.name, tt.actual, tt.expected)
		}
	}
}

func TestCommandPermissionLevelConstants(t *testing.T) {
	tests := []struct {
		name     string
		actual   int
		expected int
	}{
		{"PermLow", PermLow, 0},
		{"PermMedium", PermMedium, 1},
		{"PermHigh", PermHigh, 2},
		{"PermFull", PermFull, 3},
	}
	for _, tt := range tests {
		if tt.actual != tt.expected {
			t.Errorf("%s: got %d, want %d", tt.name, tt.actual, tt.expected)
		}
	}
}

// --- JSON Round-Trips ---

func TestUserJSONRoundTrip(t *testing.T) {
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	u := User{
		Username:              "alice",
		InternalUserID:        "usr_abc123",
		APITokenHash:          "hash_xxx",
		AllowedProviders:      []string{"anthropic", "openai"},
		AllowedModels:         []string{"claude-3-opus"},
		DailyTokenQuota:       100000,
		MonthlyTokenQuota:     3000000,
		CommandPermissionLevel: PermHigh,
		Enabled:               true,
		CreatedAt:             now,
		UpdatedAt:             now,
	}

	data, err := json.Marshal(u)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var u2 User
	if err := json.Unmarshal(data, &u2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if u2.Username != u.Username {
		t.Errorf("Username: got %q, want %q", u2.Username, u.Username)
	}
	if u2.InternalUserID != u.InternalUserID {
		t.Errorf("InternalUserID: got %q, want %q", u2.InternalUserID, u.InternalUserID)
	}
	if u2.CommandPermissionLevel != u.CommandPermissionLevel {
		t.Errorf("CommandPermissionLevel: got %d, want %d", u2.CommandPermissionLevel, u.CommandPermissionLevel)
	}
	if u2.Enabled != u.Enabled {
		t.Errorf("Enabled: got %v, want %v", u2.Enabled, u.Enabled)
	}
	if !u2.CreatedAt.Equal(now) {
		t.Errorf("CreatedAt: got %v, want %v", u2.CreatedAt, now)
	}
	if len(u2.AllowedProviders) != 2 {
		t.Errorf("AllowedProviders length: got %d, want 2", len(u2.AllowedProviders))
	}
}

func TestProviderJSONRoundTrip(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p := Provider{
		ID:             1,
		Name:           "anthropic-us",
		BaseURL:        "https://api.anthropic.com",
		ProtocolType:   "anthropic",
		SecretAlias:    "anth-secret-1",
		Enabled:        true,
		ModelMapping:   map[string]string{"claude-3": "claude-3-opus-20240229"},
		TimeoutMs:      30000,
		RetryCount:     3,
		FallbackPriority: 1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var p2 Provider
	if err := json.Unmarshal(data, &p2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if p2.Name != p.Name {
		t.Errorf("Name: got %q, want %q", p2.Name, p.Name)
	}
	if p2.BaseURL != p.BaseURL {
		t.Errorf("BaseURL: got %q, want %q", p2.BaseURL, p.BaseURL)
	}
	if p2.ProtocolType != p.ProtocolType {
		t.Errorf("ProtocolType: got %q, want %q", p2.ProtocolType, p.ProtocolType)
	}
	if p2.FallbackPriority != p.FallbackPriority {
		t.Errorf("FallbackPriority: got %d, want %d", p2.FallbackPriority, p.FallbackPriority)
	}
	if p2.RetryCount != p.RetryCount {
		t.Errorf("RetryCount: got %d, want %d", p2.RetryCount, p.RetryCount)
	}
	if v, ok := p2.ModelMapping["claude-3"]; !ok || v != "claude-3-opus-20240229" {
		t.Errorf("ModelMapping: got %v", p2.ModelMapping)
	}
}

func TestAPIErrorJSONRoundTrip(t *testing.T) {
	original := APIError{
		StatusCode: 404,
		Code:       "NOT_FOUND",
		Message:    "Resource not found",
		Details:    map[string]string{"resource": "user_1"},
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var result APIError
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if result.StatusCode != 404 {
		t.Errorf("StatusCode: got %d, want 404", result.StatusCode)
	}
	if result.Code != "NOT_FOUND" {
		t.Errorf("Code: got %q, want %q", result.Code, "NOT_FOUND")
	}
	if result.Details["resource"] != "user_1" {
		t.Errorf("Details: %v", result.Details)
	}
}

func TestHealthResponseJSONRoundTrip(t *testing.T) {
	original := HealthResponse{
		Status: "ok",
		DB:     "connected",
		Providers: map[string]string{
			"anthropic": "healthy",
			"openai":    "degraded",
		},
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var result HealthResponse
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if result.Status != "ok" {
		t.Errorf("Status: got %q, want %q", result.Status, "ok")
	}
	if result.DB != "connected" {
		t.Errorf("DB: got %q, want %q", result.DB, "connected")
	}
	if result.Providers["anthropic"] != "healthy" {
		t.Errorf("Providers['anthropic']: got %q, want %q", result.Providers["anthropic"], "healthy")
	}
}

// --- Zero Values ---

func TestUserZeroValue(t *testing.T) {
	var u User
	if u.Enabled != false {
		t.Errorf("zero Enabled: got %v, want false", u.Enabled)
	}
	if u.CommandPermissionLevel != 0 {
		t.Errorf("zero CommandPermissionLevel: got %d, want 0", u.CommandPermissionLevel)
	}
	if u.CreatedAt.IsZero() == false {
		t.Errorf("zero CreatedAt: got %v, want zero time", u.CreatedAt)
	}
}

func TestProviderZeroValue(t *testing.T) {
	var p Provider
	if p.Enabled != false {
		t.Errorf("zero Enabled: got %v, want false", p.Enabled)
	}
	if p.TimeoutMs != 0 {
		t.Errorf("zero TimeoutMs: got %d, want 0", p.TimeoutMs)
	}
	if p.ModelMapping != nil {
		t.Errorf("zero ModelMapping: got %v, want nil", p.ModelMapping)
	}
}

func TestSecretAliasNullableRotatedAt(t *testing.T) {
	// Verify RotatedAt is *time.Time (nullable)
	var s SecretAlias
	if s.RotatedAt != nil {
		t.Errorf("zero RotatedAt: got %v, want nil pointer", s.RotatedAt)
	}

	// Set to a non-nil pointer and marshal
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.AliasName = "test-secret"
	s.EncryptedValue = "enc_xxx"
	s.AgePublicKey = "age1..."
	s.Enabled = true
	s.CreatedAt = now
	s.RotatedAt = &now

	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal with RotatedAt: %v", err)
	}

	var s2 SecretAlias
	if err := json.Unmarshal(data, &s2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if s2.RotatedAt == nil {
		t.Fatal("RotatedAt should be non-nil after round-trip")
	}
	if !s2.RotatedAt.Equal(now) {
		t.Errorf("RotatedAt: got %v, want %v", s2.RotatedAt, now)
	}
}

func TestPaginatedResponseJSONRoundTrip(t *testing.T) {
	original := PaginatedResponse{
		Data:   []interface{}{"item1", "item2"},
		Total:  100,
		Limit:  10,
		Offset: 0,
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var result PaginatedResponse
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if result.Total != 100 {
		t.Errorf("Total: got %d, want 100", result.Total)
	}
	if result.Limit != 10 {
		t.Errorf("Limit: got %d, want 10", result.Limit)
	}

	if len(result.Data) != 2 {
		t.Errorf("Data length: got %d, want 2", len(result.Data))
	}
}

func TestLoginResponseJSONRoundTrip(t *testing.T) {
	exp := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	original := LoginResponse{
		Token:     "jwt-token-abc",
		ExpiresAt: exp,
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var result LoginResponse
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if result.Token != "jwt-token-abc" {
		t.Errorf("Token: got %q, want %q", result.Token, "jwt-token-abc")
	}
	if !result.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt: got %v, want %v", result.ExpiresAt, exp)
	}
}

func TestModelsListResponseRoundTrip(t *testing.T) {
	original := ModelsListResponse{
		Object: "list",
		Data: []ModelInfo{
			{ID: "claude-3-opus", Object: "model", Created: 1700000000},
			{ID: "claude-3-sonnet", Object: "model", Created: 1700000001},
		},
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var result ModelsListResponse
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if result.Object != "list" {
		t.Errorf("Object: got %q, want %q", result.Object, "list")
	}
	if len(result.Data) != 2 {
		t.Errorf("Data length: got %d, want 2", len(result.Data))
	}
	if result.Data[0].ID != "claude-3-opus" {
		t.Errorf("Data[0].ID: got %q, want %q", result.Data[0].ID, "claude-3-opus")
	}
}
