package auth

import (
	"testing"
)

func TestGenerateAPIToken_GWPrefix(t *testing.T) {
	token, hash, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken() error = %v", err)
	}
	if len(token) < 40 {
		t.Errorf("token length = %d, want >= 40", len(token))
	}
	if token[:3] != "gw_" {
		t.Errorf("token prefix = %q, want %q", token[:3], "gw_")
	}
	if hash == "" {
		t.Error("hash is empty")
	}
}

func TestHashToken_Length(t *testing.T) {
	token := "gw_testtoken"
	h := HashToken(token)
	if len(h) != 64 {
		t.Errorf("HashToken() length = %d, want 64", len(h))
	}
}

func TestValidateAPIToken_Match(t *testing.T) {
	token, hash, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken() error = %v", err)
	}
	if !ValidateAPIToken(token, hash) {
		t.Error("ValidateAPIToken() should return true for matching token")
	}
}

func TestValidateAPIToken_NoMatch(t *testing.T) {
	token, hash, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken() error = %v", err)
	}
	if ValidateAPIToken("gw_wrongtoken", hash) {
		t.Error("ValidateAPIToken() should return false for wrong token")
	}
	if ValidateAPIToken(token, HashToken("gw_different")) {
		t.Error("ValidateAPIToken() should return false for different token's hash")
	}
}

func TestGenerateAPIToken_Unique(t *testing.T) {
	tokens := make(map[string]bool)
	hashes := make(map[string]bool)
	for i := 0; i < 50; i++ {
		token, hash, err := GenerateAPIToken()
		if err != nil {
			t.Fatalf("GenerateAPIToken() error on iteration %d = %v", i, err)
		}
		if token[:3] != "gw_" {
			t.Errorf("iteration %d: token prefix = %q, want %q", i, token[:3], "gw_")
		}
		if tokens[token] {
			t.Errorf("iteration %d: duplicate token generated", i)
		}
		if hashes[hash] {
			t.Errorf("iteration %d: duplicate hash generated", i)
		}
		tokens[token] = true
		hashes[hash] = true
		if !ValidateAPIToken(token, hash) {
			t.Errorf("iteration %d: ValidateAPIToken() should return true for own token", i)
		}
	}
}

func TestHashToken_Deterministic(t *testing.T) {
	token := "gw_test_deterministic"
	h1 := HashToken(token)
	h2 := HashToken(token)
	if h1 != h2 {
		t.Error("HashToken() should be deterministic for the same input")
	}
}

func TestHashToken_DifferentInputs(t *testing.T) {
	h1 := HashToken("gw_aaa")
	h2 := HashToken("gw_bbb")
	if h1 == h2 {
		t.Error("HashToken() should produce different hashes for different inputs")
	}
}

func TestValidateAPIToken_EmptyInput(t *testing.T) {
	_, hash, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken() error = %v", err)
	}
	if ValidateAPIToken("", hash) {
		t.Error("ValidateAPIToken() should return false for empty token")
	}
	if ValidateAPIToken("gw_something", "") {
		t.Error("ValidateAPIToken() should return false for empty hash")
	}
}
