package auth

import (
	"strings"
	"testing"
)

func TestHashPassword_NonEmpty(t *testing.T) {
	hash, err := HashPassword("test")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	if hash == "" {
		t.Fatal("HashPassword returned empty hash")
	}
}

func TestHashPassword_BcryptFormat(t *testing.T) {
	hash, err := HashPassword("test")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	if !strings.HasPrefix(hash, "$2a$12$") {
		t.Fatalf("HashPassword returned hash with wrong format, expected prefix $2a$12$, got: %s", hash)
	}
}

func TestHashPassword_EmptyPassword(t *testing.T) {
	hash, err := HashPassword("")
	if err != nil {
		t.Fatalf("HashPassword with empty password returned error: %v", err)
	}
	if hash == "" {
		t.Fatal("HashPassword with empty password returned empty hash")
	}
	if !strings.HasPrefix(hash, "$2a$12$") {
		t.Fatalf("HashPassword with empty password returned wrong format: %s", hash)
	}
}

func TestHashPassword_DifferentPasswordsDifferentHashes(t *testing.T) {
	hash1, err := HashPassword("password1")
	if err != nil {
		t.Fatalf("HashPassword('password1') returned error: %v", err)
	}
	hash2, err := HashPassword("password2")
	if err != nil {
		t.Fatalf("HashPassword('password2') returned error: %v", err)
	}
	if hash1 == hash2 {
		t.Fatal("Different passwords should produce different hashes")
	}
}

func TestHashPassword_SamePasswordDifferentHashes(t *testing.T) {
	// Same password should produce different hashes due to random salt
	hash1, err := HashPassword("samepassword")
	if err != nil {
		t.Fatalf("HashPassword iteration 1 returned error: %v", err)
	}
	hash2, err := HashPassword("samepassword")
	if err != nil {
		t.Fatalf("HashPassword iteration 2 returned error: %v", err)
	}
	if hash1 == hash2 {
		t.Fatal("Same password should produce different hashes due to random salt")
	}
}

func TestVerifyPassword_Match(t *testing.T) {
	hash, err := HashPassword("secret")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	if !VerifyPassword("secret", hash) {
		t.Fatal("VerifyPassword should return true for matching password")
	}
}

func TestVerifyPassword_NoMatch(t *testing.T) {
	hash, err := HashPassword("secret")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	if VerifyPassword("wrong", hash) {
		t.Fatal("VerifyPassword should return false for non-matching password")
	}
}

func TestVerifyPassword_EmptyPassword(t *testing.T) {
	hash, err := HashPassword("test")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	if VerifyPassword("", hash) {
		t.Fatal("VerifyPassword should return false for empty password")
	}
}

func TestVerifyPassword_EmptyHash(t *testing.T) {
	if VerifyPassword("something", "") {
		t.Fatal("VerifyPassword should return false for empty hash")
	}
}

func TestVerifyPassword_EmptyBoth(t *testing.T) {
	hash, err := HashPassword("")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	if !VerifyPassword("", hash) {
		t.Fatal("VerifyPassword should return true for empty password matching empty hash")
	}
}
