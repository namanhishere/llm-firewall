package middleware

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// mockAliasResolver implements AliasResolver for testing.
type mockAliasResolver struct {
	resolveFunc func(alias string) ([]byte, error)
}

func (m *mockAliasResolver) Resolve(alias string) ([]byte, error) {
	if m.resolveFunc != nil {
		return m.resolveFunc(alias)
	}
	return nil, fmt.Errorf("not found")
}

// ---- helper: decode error body ----

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeErrorBody(t *testing.T, resp *httptest.ResponseRecorder) errorBody {
	t.Helper()
	var eb errorBody
	if err := json.NewDecoder(resp.Body).Decode(&eb); err != nil {
		t.Fatalf("failed to decode error body: %v", err)
	}
	return eb
}

// ---- AliasMiddleware tests ----

func TestAliasMiddleware_ResolvesValidAlias(t *testing.T) {
	mock := &mockAliasResolver{
		resolveFunc: func(alias string) ([]byte, error) {
			if alias == "provider_main" {
				return []byte("sk-ant-real-key-12345"), nil
			}
			return nil, fmt.Errorf("alias %q not found", alias)
		},
	}

	mw := NewAliasMiddleware(mock)

	var capturedKey string
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedKey = r.Header.Get("x-api-key")
		w.WriteHeader(http.StatusOK)
	})

	handler := mw.ResolveAlias(downstream)

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.Header.Set("x-provider-key", "alias:provider_main")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if capturedKey != "sk-ant-real-key-12345" {
		t.Errorf("expected x-api-key 'sk-ant-real-key-12345', got %q", capturedKey)
	}
	// x-provider-key must be removed.
	if req.Header.Get("x-provider-key") != "" {
		t.Errorf("expected x-provider-key to be removed, got %q", req.Header.Get("x-provider-key"))
	}
}

func TestAliasMiddleware_AliasNotFoundReturns403(t *testing.T) {
	mock := &mockAliasResolver{
		resolveFunc: func(alias string) ([]byte, error) {
			return nil, fmt.Errorf("alias %q not found", alias)
		},
	}

	mw := NewAliasMiddleware(mock)

	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("downstream handler must not be called for 403")
	})

	handler := mw.ResolveAlias(downstream)

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.Header.Set("x-provider-key", "alias:unknown_alias")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	eb := decodeErrorBody(t, rec)
	if eb.Error.Code != "forbidden" {
		t.Errorf("expected error code 'forbidden', got %q", eb.Error.Code)
	}
	if eb.Error.Message == "" {
		t.Error("expected non-empty error message")
	}
}

func TestAliasMiddleware_NoAliasHeaderPassesThrough(t *testing.T) {
	mock := &mockAliasResolver{
		resolveFunc: func(alias string) ([]byte, error) {
			t.Fatal("resolver must not be called when no alias header")
			return nil, nil
		},
	}

	mw := NewAliasMiddleware(mock)

	downstreamCalled := false
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamCalled = true
		w.WriteHeader(http.StatusOK)
	})

	handler := mw.ResolveAlias(downstream)

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	// No x-provider-key header at all.

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !downstreamCalled {
		t.Error("downstream handler must be called for pass-through")
	}
}

func TestAliasMiddleware_NonAliasHeaderPassesThrough(t *testing.T) {
	mock := &mockAliasResolver{
		resolveFunc: func(alias string) ([]byte, error) {
			t.Fatal("resolver must not be called for non-alias header")
			return nil, nil
		},
	}

	mw := NewAliasMiddleware(mock)

	var capturedKey string
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedKey = r.Header.Get("x-provider-key")
		w.WriteHeader(http.StatusOK)
	})

	handler := mw.ResolveAlias(downstream)

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.Header.Set("x-provider-key", "sk-ant-direct-key-abcdef")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if capturedKey != "sk-ant-direct-key-abcdef" {
		t.Errorf("expected original x-provider-key preserved, got %q", capturedKey)
	}
}

func TestAliasMiddleware_EmptyAliasNameReturns403(t *testing.T) {
	mock := &mockAliasResolver{
		resolveFunc: func(alias string) ([]byte, error) {
			t.Fatal("resolver must not be called for empty alias name")
			return nil, nil
		},
	}

	mw := NewAliasMiddleware(mock)

	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("downstream must not be called for empty alias")
	})

	handler := mw.ResolveAlias(downstream)

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.Header.Set("x-provider-key", "alias:")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	eb := decodeErrorBody(t, rec)
	if eb.Error.Code != "forbidden" {
		t.Errorf("expected error code 'forbidden', got %q", eb.Error.Code)
	}
}

func TestAliasMiddleware_DisabledAliasReturns403(t *testing.T) {
	mock := &mockAliasResolver{
		resolveFunc: func(alias string) ([]byte, error) {
			return nil, fmt.Errorf("alias %q is disabled", alias)
		},
	}

	mw := NewAliasMiddleware(mock)

	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("downstream must not be called for disabled alias")
	})

	handler := mw.ResolveAlias(downstream)

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.Header.Set("x-provider-key", "alias:provider_main")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	eb := decodeErrorBody(t, rec)
	if eb.Error.Code != "forbidden" {
		t.Errorf("expected error code 'forbidden', got %q", eb.Error.Code)
	}
	if eb.Error.Message == "" {
		t.Error("expected non-empty error message")
	}
}
