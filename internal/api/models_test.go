package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

// stubModelLister is a controllable mock implementing ModelLister.
type stubModelLister struct {
	models []types.ModelInfo
	err    error
}

func (s *stubModelLister) GetModelsForUser(userID string) ([]types.ModelInfo, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.models, nil
}

// testCtxKeyUser is a private context key type for injecting test users without
// importing the middleware package (which would create an import cycle).
type testCtxKeyUser struct{}

var testKeyUser = testCtxKeyUser{}

func newTestModelsHandler(lister ModelLister) *ModelsHandler {
	return NewModelsHandler(lister, func(ctx context.Context) (interface{}, bool) {
		u := ctx.Value(testKeyUser)
		return u, u != nil
	})
}

func withTestUser(ctx context.Context, u interface{}) context.Context {
	return context.WithValue(ctx, testKeyUser, u)
}

func TestModelsHandler_ValidUser_ReturnsModels(t *testing.T) {
	lister := &stubModelLister{
		models: []types.ModelInfo{
			{ID: "claude-sonnet-4-20250514", Object: "model", Created: 1680000000},
			{ID: "claude-opus-4-20250514", Object: "model", Created: 1680000001},
		},
	}
	handler := newTestModelsHandler(lister)

	user := &types.User{
		InternalUserID: "user-abc",
		AllowedModels:  []string{"claude-sonnet-4-20250514", "claude-opus-4-20250514"},
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), user))

	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp types.ModelsListResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if resp.Object != "list" {
		t.Errorf("object = %q, want list", resp.Object)
	}
	if len(resp.Data) != 2 {
		t.Fatalf("len(data) = %d, want 2", len(resp.Data))
	}
	if resp.Data[0].ID != "claude-sonnet-4-20250514" {
		t.Errorf("data[0].id = %q, want claude-sonnet-4-20250514", resp.Data[0].ID)
	}
	if resp.Data[0].Object != "model" {
		t.Errorf("data[0].object = %q, want model", resp.Data[0].Object)
	}
	if resp.Data[0].Created != 1680000000 {
		t.Errorf("data[0].created = %d, want 1680000000", resp.Data[0].Created)
	}
	if resp.Data[1].ID != "claude-opus-4-20250514" {
		t.Errorf("data[1].id = %q, want claude-opus-4-20250514", resp.Data[1].ID)
	}
}

func TestModelsHandler_NoUserInContext_Returns401(t *testing.T) {
	lister := &stubModelLister{
		models: []types.ModelInfo{{ID: "m1", Object: "model", Created: 1}},
	}
	handler := newTestModelsHandler(lister)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)

	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusUnauthorized)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		t.Fatal("error object missing")
	}
	if errObj["code"] != "unauthorized" {
		t.Errorf("error.code = %q, want unauthorized", errObj["code"])
	}
}

func TestModelsHandler_AdminUserInContext_Returns401(t *testing.T) {
	lister := &stubModelLister{
		models: []types.ModelInfo{{ID: "m1", Object: "model", Created: 1}},
	}
	handler := newTestModelsHandler(lister)

	admin := &types.AdminUser{
		ID:       1,
		Username: "admin",
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), admin))

	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusUnauthorized)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		t.Fatal("error object missing")
	}
	if errObj["code"] != "unauthorized" {
		t.Errorf("error.code = %q, want unauthorized", errObj["code"])
	}
}

func TestModelsHandler_EmptyAllowedModels_ReturnsEmptyData(t *testing.T) {
	lister := &stubModelLister{
		models: make([]types.ModelInfo, 0),
	}
	handler := newTestModelsHandler(lister)

	user := &types.User{
		InternalUserID: "user-empty",
		AllowedModels:  []string{},
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), user))

	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp types.ModelsListResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if resp.Object != "list" {
		t.Errorf("object = %q, want list", resp.Object)
	}
	if len(resp.Data) != 0 {
		t.Errorf("len(data) = %d, want 0", len(resp.Data))
	}
	if resp.Data == nil {
		t.Error("data must be empty array, not null")
	}
}

func TestModelsHandler_ListerError_Returns500(t *testing.T) {
	lister := &stubModelLister{
		err: fmt.Errorf("database connection refused"),
	}
	handler := newTestModelsHandler(lister)

	user := &types.User{
		InternalUserID: "user-err",
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), user))

	handler.ServeHTTP(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		t.Fatal("error object missing")
	}
	if errObj["code"] != "internal_error" {
		t.Errorf("error.code = %q, want internal_error", errObj["code"])
	}
}

func TestModelsHandler_NilModelsTreatedAsEmpty(t *testing.T) {
	lister := &stubModelLister{
		models: nil,
	}
	handler := newTestModelsHandler(lister)

	user := &types.User{
		InternalUserID: "user-nil-models",
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), user))

	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp types.ModelsListResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if len(resp.Data) != 0 {
		t.Errorf("len(data) = %d, want 0", len(resp.Data))
	}
	if resp.Data == nil {
		t.Error("data must be empty array (nil converted to []), not null")
	}
}

func TestModelsHandler_ContentTypeIsJSON(t *testing.T) {
	lister := &stubModelLister{
		models: []types.ModelInfo{{ID: "gpt-4", Object: "model", Created: 1}},
	}
	handler := newTestModelsHandler(lister)

	user := &types.User{InternalUserID: "user-ct"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), user))

	handler.ServeHTTP(w, r)

	ct := w.Header().Get("Content-Type")
	if ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

func TestModelsHandler_ResponseFormatAnthropicCompatible(t *testing.T) {
	lister := &stubModelLister{
		models: []types.ModelInfo{
			{ID: "claude-1", Object: "model", Created: 1700000000},
		},
	}
	handler := newTestModelsHandler(lister)

	user := &types.User{
		InternalUserID: "user-fmt",
		Username:       "testuser",
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), user))

	handler.ServeHTTP(w, r)

	var raw map[string]json.RawMessage
	if err := json.NewDecoder(w.Body).Decode(&raw); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if _, ok := raw["data"]; !ok {
		t.Error("missing 'data' key in response")
	}
	if _, ok := raw["object"]; !ok {
		t.Error("missing 'object' key in response")
	}

	var obj string
	if err := json.Unmarshal(raw["object"], &obj); err != nil {
		t.Fatalf("unmarshal object: %v", err)
	}
	if obj != "list" {
		t.Errorf("object = %q, want list", obj)
	}

	var data []map[string]interface{}
	if err := json.Unmarshal(raw["data"], &data); err != nil {
		t.Fatalf("unmarshal data: %v", err)
	}
	if len(data) != 1 {
		t.Fatalf("len(data) = %d, want 1", len(data))
	}
	if data[0]["id"] != "claude-1" {
		t.Errorf("data[0].id = %q, want claude-1", data[0]["id"])
	}
	if data[0]["object"] != "model" {
		t.Errorf("data[0].object = %q, want model", data[0]["object"])
	}
	if _, ok := data[0]["created"]; !ok {
		t.Error("data[0] missing 'created' field")
	}
}

func TestModelsHandler_NewModelsHandler_NonNil(t *testing.T) {
	lister := &stubModelLister{}
	h := NewModelsHandler(lister, func(ctx context.Context) (interface{}, bool) {
		return nil, false
	})
	if h == nil {
		t.Fatal("NewModelsHandler returned nil")
	}
	if h.lister != lister {
		t.Error("lister not stored correctly")
	}
}

func TestModelsHandler_UserWithNoInternalUserID(t *testing.T) {
	lister := &stubModelLister{
		models: []types.ModelInfo{{ID: "default-model", Object: "model", Created: 1}},
	}
	handler := newTestModelsHandler(lister)

	user := &types.User{
		InternalUserID: "",
		Username:       "ghost",
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), user))

	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp types.ModelsListResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if len(resp.Data) != 1 {
		t.Errorf("len(data) = %d, want 1", len(resp.Data))
	}
}

func TestModelsHandler_DateFieldIsUnixTimestamp(t *testing.T) {
	created := time.Date(2024, 1, 15, 0, 0, 0, 0, time.UTC)
	lister := &stubModelLister{
		models: []types.ModelInfo{
			{ID: "claude-2024", Object: "model", Created: created.Unix()},
		},
	}
	handler := newTestModelsHandler(lister)

	user := &types.User{InternalUserID: "user-ts"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r = r.WithContext(withTestUser(r.Context(), user))

	handler.ServeHTTP(w, r)

	var resp types.ModelsListResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if resp.Data[0].Created != created.Unix() {
		t.Errorf("created = %d, want %d", resp.Data[0].Created, created.Unix())
	}
	if resp.Data[0].Created < 1700000000 || resp.Data[0].Created > 2000000000 {
		t.Errorf("created %d is outside expected Unix timestamp range", resp.Data[0].Created)
	}
}
