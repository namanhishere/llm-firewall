package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/example/local-ai-gateway/internal/contextkeys"
	"github.com/example/local-ai-gateway/internal/types"
)

// ---- Mock UserRepository ----

type mockUserRepo struct {
	mu       sync.RWMutex
	users    map[int64]*types.User
	byName   map[string]int64
	nextID   int64
}

func newMockUserRepo() *mockUserRepo {
	return &mockUserRepo{
		users:  make(map[int64]*types.User),
		byName: make(map[string]int64),
		nextID: 1,
	}
}

func (m *mockUserRepo) CreateUser(user *types.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.byName[user.Username]; exists {
		return fmt.Errorf("username already exists")
	}

	id := m.nextID
	m.nextID++
	m.users[id] = user
	m.byName[user.Username] = id
	return nil
}

func (m *mockUserRepo) GetUserByID(id int64) (*types.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	user, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	return user, nil
}

func (m *mockUserRepo) GetUserByUsername(username string) (*types.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	id, ok := m.byName[username]
	if !ok {
		return nil, nil
	}
	user, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	return user, nil
}

func (m *mockUserRepo) ListUsers() ([]*types.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]*types.User, 0, len(m.users))
	for _, u := range m.users {
		copy := *u
		result = append(result, &copy)
	}
	return result, nil
}

func (m *mockUserRepo) UpdateUser(user *types.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	id, ok := m.byName[user.Username]
	if !ok {
		return fmt.Errorf("user not found")
	}
	m.users[id] = user
	return nil
}

func (m *mockUserRepo) DeleteUser(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, ok := m.users[id]
	if !ok {
		return fmt.Errorf("user not found")
	}
	user.Enabled = false
	return nil
}

// ---- Test helpers ----

// adminContext returns a context with admin privileges set using the shared context key.
func adminCtx() context.Context {
	return context.WithValue(context.Background(), contextkeys.IsAdminKey, true)
}

// nonAdminCtx returns a context without admin privileges.
func nonAdminCtx() context.Context {
	return context.Background()
}

// newUsersRequest creates an httptest request with the given context and optional JSON body.
func newUsersRequest(method, path, body string, ctx context.Context) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if ctx != nil {
		req = req.WithContext(ctx)
	}
	return req
}

// decodeUsersBody decodes the response body into a generic map.
func decodeUsersBody(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	return result
}

// ---- Tests ----

func TestHandleCreate_CreatesUser_ReturnsToken(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	body := `{
		"username": "testuser",
		"allowed_providers": ["anthropic"],
		"allowed_models": ["claude-sonnet-4-20250514"],
		"daily_token_quota": 100000,
		"monthly_token_quota": 3000000,
		"command_permission_level": 1
	}`

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", body, adminCtx())
	handler.HandleCreate(w, r)

	if w.Code != http.StatusCreated {
		t.Errorf("status = %d, want %d", w.Code, http.StatusCreated)
	}

	resp := decodeUsersBody(t, w.Body.Bytes())

	apiToken, ok := resp["api_token"].(string)
	if !ok || !strings.HasPrefix(apiToken, "gw_") {
		t.Errorf("api_token missing or does not start with gw_: %v", resp["api_token"])
	}

	if prefix, _ := resp["api_token_prefix"].(string); prefix != "gw_" {
		t.Errorf("api_token_prefix = %q, want gw_", prefix)
	}

	if msg, _ := resp["message"].(string); !strings.Contains(msg, "Store this token") {
		t.Errorf("message = %q, want token storage warning", msg)
	}

	userObj, ok := resp["user"].(map[string]interface{})
	if !ok {
		t.Fatal("user object missing from response")
	}
	if username, _ := userObj["username"].(string); username != "testuser" {
		t.Errorf("user.username = %q, want testuser", username)
	}
	if enabled, _ := userObj["enabled"].(bool); !enabled {
		t.Error("user.enabled should be true")
	}

	masked, _ := userObj["masked_api_token"].(string)
	if !strings.HasPrefix(masked, "gw_") || !strings.Contains(masked, "****") {
		t.Errorf("masked_api_token = %q, expected gw_****... pattern", masked)
	}
	if !strings.HasPrefix(masked, apiToken[:3]) {
		t.Errorf("masked_api_token prefix %q != token prefix %q", masked[:3], apiToken[:3])
	}
}

func TestHandleCreate_DuplicateUsername_Returns409(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	body := `{"username": "dupeuser"}`

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", body, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("first create: status = %d, want %d", w.Code, http.StatusCreated)
	}

	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodPost, "/api/admin/users", body, adminCtx())
	handler.HandleCreate(w2, r2)

	if w2.Code != http.StatusConflict {
		t.Errorf("duplicate create: status = %d, want %d", w2.Code, http.StatusConflict)
	}
	resp := decodeUsersBody(t, w2.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "conflict" {
		t.Errorf("error code = %q, want conflict", code)
	}
}

func TestHandleCreate_MissingUsername_Returns400(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	body := `{"daily_token_quota": 100}`

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", body, adminCtx())
	handler.HandleCreate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
	resp := decodeUsersBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "validation_error" {
		t.Errorf("error code = %q, want validation_error", code)
	}
}

func TestHandleCreate_InvalidPermissionLevel_Returns400(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	body := `{"username": "badperm", "command_permission_level": 5}`

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", body, adminCtx())
	handler.HandleCreate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleCreate_NegativeQuota_Returns400(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	tests := []struct {
		name string
		body string
	}{
		{"negative daily", `{"username": "test", "daily_token_quota": -1}`},
		{"negative monthly", `{"username": "test", "monthly_token_quota": -1}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := newUsersRequest(http.MethodPost, "/api/admin/users", tt.body, adminCtx())
			handler.HandleCreate(w, r)

			if w.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
			}
		})
	}
}

func TestHandleCreate_NonAdmin_Returns403(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	body := `{"username": "testuser"}`

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", body, nonAdminCtx())
	handler.HandleCreate(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
	resp := decodeUsersBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "forbidden" {
		t.Errorf("error code = %q, want forbidden", code)
	}
}

func TestHandleList_ReturnsAllUsers_WithMaskedTokens(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	for _, username := range []string{"alice", "bob"} {
		body := fmt.Sprintf(`{"username": "%s"}`, username)
		w := httptest.NewRecorder()
		r := newUsersRequest(http.MethodPost, "/api/admin/users", body, adminCtx())
		handler.HandleCreate(w, r)
		if w.Code != http.StatusCreated {
			t.Fatalf("failed to create user %s: %d", username, w.Code)
		}
	}

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodGet, "/api/admin/users", "", adminCtx())
	handler.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var users []map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &users); err != nil {
		t.Fatalf("failed to decode list: %v", err)
	}
	if len(users) != 2 {
		t.Errorf("list length = %d, want 2", len(users))
	}

	for _, u := range users {
		masked, _ := u["masked_api_token"].(string)
		if masked == "" {
			t.Error("masked_api_token should not be empty in list")
		}
		if !strings.Contains(masked, "gw_") {
			t.Errorf("masked_api_token %q should contain gw_ prefix", masked)
		}
		if !strings.Contains(masked, "*") {
			t.Errorf("masked_api_token %q should be masked", masked)
		}
	}
}

func TestHandleList_NonAdmin_Returns403(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodGet, "/api/admin/users", "", nonAdminCtx())
	handler.HandleList(w, r)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleList_EmptyList(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodGet, "/api/admin/users", "", adminCtx())
	handler.HandleList(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var users []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &users); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}
	if len(users) != 0 {
		t.Errorf("empty list length = %d, want 0", len(users))
	}
}

func TestHandleGet_ReturnsUser_WithMaskedToken(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	createBody := `{"username": "getuser", "daily_token_quota": 500}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", createBody, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodGet, "/api/admin/users/1", "", adminCtx())
	handler.HandleGet(w2, r2, 1)

	if w2.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w2.Code, http.StatusOK)
	}

	resp := decodeUsersBody(t, w2.Body.Bytes())
	if username, _ := resp["username"].(string); username != "getuser" {
		t.Errorf("username = %q, want getuser", username)
	}
	if quota, _ := resp["daily_token_quota"].(float64); quota != 500 {
		t.Errorf("daily_token_quota = %v, want 500", quota)
	}
	masked, _ := resp["masked_api_token"].(string)
	if masked == "" || !strings.Contains(masked, "gw_") {
		t.Errorf("masked_api_token = %q, should be masked with gw_ prefix", masked)
	}
	if _, ok := resp["api_token_hash"]; ok {
		t.Error("api_token_hash should not be exposed in response")
	}
}

func TestHandleGet_NotFound_Returns404(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodGet, "/api/admin/users/999", "", adminCtx())
	handler.HandleGet(w, r, 999)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
	resp := decodeUsersBody(t, w.Body.Bytes())
	errObj := resp["error"].(map[string]interface{})
	if code, _ := errObj["code"].(string); code != "not_found" {
		t.Errorf("error code = %q, want not_found", code)
	}
}

func TestHandleGet_NonAdmin_Returns403(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodGet, "/api/admin/users/1", "", nonAdminCtx())
	handler.HandleGet(w, r, 1)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleUpdate_UpdatesQuota_Reflected(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	createBody := `{"username": "updateuser", "daily_token_quota": 100}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", createBody, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	updateBody := `{"daily_token_quota": 9999}`
	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodPut, "/api/admin/users/1", updateBody, adminCtx())
	handler.HandleUpdate(w2, r2, 1)

	if w2.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w2.Code, http.StatusOK)
	}

	resp := decodeUsersBody(t, w2.Body.Bytes())
	if quota, _ := resp["daily_token_quota"].(float64); quota != 9999 {
		t.Errorf("daily_token_quota = %v, want 9999", quota)
	}
}

func TestHandleUpdate_DisableUser_EnabledFalse(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	createBody := `{"username": "disableme"}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", createBody, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	updateBody := `{"enabled": false}`
	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodPut, "/api/admin/users/1", updateBody, adminCtx())
	handler.HandleUpdate(w2, r2, 1)

	if w2.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w2.Code, http.StatusOK)
	}

	resp := decodeUsersBody(t, w2.Body.Bytes())
	if enabled, _ := resp["enabled"].(bool); enabled {
		t.Error("enabled should be false after disable update")
	}
}

func TestHandleUpdate_NotFound_Returns404(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	updateBody := `{"daily_token_quota": 100}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPut, "/api/admin/users/999", updateBody, adminCtx())
	handler.HandleUpdate(w, r, 999)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestHandleUpdate_NonAdmin_Returns403(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	updateBody := `{"daily_token_quota": 100}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPut, "/api/admin/users/1", updateBody, nonAdminCtx())
	handler.HandleUpdate(w, r, 1)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleUpdate_InvalidPermissionLevel_Returns400(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	createBody := `{"username": "permuser"}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", createBody, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	updateBody := `{"command_permission_level": 99}`
	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodPut, "/api/admin/users/1", updateBody, adminCtx())
	handler.HandleUpdate(w2, r2, 1)

	if w2.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w2.Code, http.StatusBadRequest)
	}
}

func TestHandleUpdate_NegativeQuota_Returns400(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	createBody := `{"username": "quotauser"}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", createBody, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	updateBody := `{"monthly_token_quota": -5}`
	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodPut, "/api/admin/users/1", updateBody, adminCtx())
	handler.HandleUpdate(w2, r2, 1)

	if w2.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w2.Code, http.StatusBadRequest)
	}
}

func TestHandleUpdate_PartialUpdate_OnlyChangedFieldsAffected(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	createBody := `{
		"username": "partial",
		"daily_token_quota": 100,
		"monthly_token_quota": 5000,
		"command_permission_level": 1
	}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", createBody, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	updateBody := `{"daily_token_quota": 777}`
	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodPut, "/api/admin/users/1", updateBody, adminCtx())
	handler.HandleUpdate(w2, r2, 1)

	if w2.Code != http.StatusOK {
		t.Fatalf("update failed: %d", w2.Code)
	}

	resp := decodeUsersBody(t, w2.Body.Bytes())
	if quota, _ := resp["daily_token_quota"].(float64); quota != 777 {
		t.Errorf("daily_token_quota = %v, want 777", quota)
	}
	if quota, _ := resp["monthly_token_quota"].(float64); quota != 5000 {
		t.Errorf("monthly_token_quota = %v, want 5000 (unchanged)", quota)
	}
	if perm, _ := resp["command_permission_level"].(float64); perm != 1 {
		t.Errorf("command_permission_level = %v, want 1 (unchanged)", perm)
	}
}

func TestHandleDelete_SoftDelete_DisablesUser(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	createBody := `{"username": "deleteuser"}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", createBody, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodDelete, "/api/admin/users/1", "", adminCtx())
	handler.HandleDelete(w2, r2, 1)

	if w2.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w2.Code, http.StatusOK)
	}

	resp := decodeUsersBody(t, w2.Body.Bytes())
	if status, _ := resp["status"].(string); status != "disabled" {
		t.Errorf("status = %q, want disabled", status)
	}

	w3 := httptest.NewRecorder()
	r3 := newUsersRequest(http.MethodGet, "/api/admin/users/1", "", adminCtx())
	handler.HandleGet(w3, r3, 1)

	if w3.Code != http.StatusOK {
		t.Fatalf("get failed: %d", w3.Code)
	}
	getResp := decodeUsersBody(t, w3.Body.Bytes())
	if enabled, _ := getResp["enabled"].(bool); enabled {
		t.Error("user should be disabled after soft delete")
	}
}

func TestHandleDelete_NonAdmin_Returns403(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodDelete, "/api/admin/users/1", "", nonAdminCtx())
	handler.HandleDelete(w, r, 1)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestHandleDelete_NotFound_Returns500(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodDelete, "/api/admin/users/999", "", adminCtx())
	handler.HandleDelete(w, r, 999)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
}

func TestHandleCreate_AllFieldsStoredCorrectly(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	body := `{
		"username": "fulluser",
		"allowed_providers": ["anthropic", "openai"],
		"allowed_models": ["claude-sonnet-4-20250514", "gpt-4o"],
		"daily_token_quota": 200000,
		"monthly_token_quota": 6000000,
		"command_permission_level": 2
	}`

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", body, adminCtx())
	handler.HandleCreate(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusCreated)
	}

	resp := decodeUsersBody(t, w.Body.Bytes())
	userObj := resp["user"].(map[string]interface{})

	if v, _ := userObj["username"].(string); v != "fulluser" {
		t.Errorf("username = %q", v)
	}
	if v, _ := userObj["daily_token_quota"].(float64); v != 200000 {
		t.Errorf("daily_token_quota = %v", v)
	}
	if v, _ := userObj["monthly_token_quota"].(float64); v != 6000000 {
		t.Errorf("monthly_token_quota = %v", v)
	}
	if v, _ := userObj["command_permission_level"].(float64); v != 2 {
		t.Errorf("command_permission_level = %v", v)
	}

	providers, _ := userObj["allowed_providers"].([]interface{})
	if len(providers) != 2 {
		t.Errorf("allowed_providers length = %d, want 2", len(providers))
	}

	models, _ := userObj["allowed_models"].([]interface{})
	if len(models) != 2 {
		t.Errorf("allowed_models length = %d, want 2", len(models))
	}
}

func TestMaskToken_EdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		token    string
		expected string
	}{
		{"normal token", "gw_abc123def456ghi789", "gw_****i789"},
		{"exactly 8 chars", "gw_12345", "gw_****2345"},
		{"exactly 7 chars", "gw_1234", "****"},
		{"empty", "", "****"},
		{"short 4 chars", "abcd", "****"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := maskToken(tt.token)
			if result != tt.expected {
				t.Errorf("maskToken(%q) = %q, want %q", tt.token, result, tt.expected)
			}
		})
	}
}

func TestExtractUserID(t *testing.T) {
	tests := []struct {
		path      string
		expected  int64
		shouldErr bool
	}{
		{"/api/admin/users/1", 1, false},
		{"/api/admin/users/42", 42, false},
		{"/api/admin/users/999", 999, false},
		{"/api/admin/users/", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			id, err := extractUserID(tt.path)
			if tt.shouldErr {
				if err == nil {
					t.Errorf("expected error for path %q", tt.path)
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				if id != tt.expected {
					t.Errorf("id = %d, want %d", id, tt.expected)
				}
			}
		})
	}
}

func TestNewUsersHandler(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)
	if handler == nil {
		t.Fatal("NewUsersHandler returned nil")
	}
	if handler.repo == nil {
		t.Fatal("handler.repo is nil")
	}
}

func TestGenerateInternalUserID_Uniqueness(t *testing.T) {
	ids := make(map[string]bool)
	for i := 0; i < 100; i++ {
		id, err := generateInternalUserID()
		if err != nil {
			t.Fatalf("generateInternalUserID failed: %v", err)
		}
		if ids[id] {
			t.Errorf("duplicate ID generated: %s", id)
		}
		ids[id] = true
		if !strings.HasPrefix(id, "user_") {
			t.Errorf("ID %s should have user_ prefix", id)
		}
	}
}

func TestHandleCreate_InternalUserIDGenerated(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	body := `{"username": "idtest"}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", body, adminCtx())
	handler.HandleCreate(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d", w.Code)
	}

	resp := decodeUsersBody(t, w.Body.Bytes())
	userObj := resp["user"].(map[string]interface{})
	internalID, _ := userObj["internal_user_id"].(string)
	if !strings.HasPrefix(internalID, "user_") {
		t.Errorf("internal_user_id = %q, should start with user_", internalID)
	}
}

func TestHandleCreate_InvalidJSON_Returns400(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", "not json", adminCtx())
	handler.HandleCreate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleUpdate_InvalidJSON_Returns400(t *testing.T) {
	repo := newMockUserRepo()
	handler := NewUsersHandler(repo)

	createBody := `{"username": "updatejson"}`
	w := httptest.NewRecorder()
	r := newUsersRequest(http.MethodPost, "/api/admin/users", createBody, adminCtx())
	handler.HandleCreate(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create failed: %d", w.Code)
	}

	w2 := httptest.NewRecorder()
	r2 := newUsersRequest(http.MethodPut, "/api/admin/users/1", "invalid", adminCtx())
	handler.HandleUpdate(w2, r2, 1)

	if w2.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w2.Code, http.StatusBadRequest)
	}
}
