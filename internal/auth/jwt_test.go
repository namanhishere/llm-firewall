package auth

import (
	"strings"
	"testing"
	"time"
)

func TestJWT_GenerateToken_Valid(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, time.Hour, false)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token string")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 dot-separated JWT parts, got %d", len(parts))
	}
}

func TestJWT_ValidateToken_Valid(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, time.Hour, false)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	claims, err := ValidateToken(token, secret)
	if err != nil {
		t.Fatalf("ValidateToken failed on valid token: %v", err)
	}
	if claims.Subject != "admin" {
		t.Fatalf("expected sub=admin, got sub=%q", claims.Subject)
	}
}

func TestJWT_ValidateToken_Expired(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, -1*time.Second, false)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	_, err = ValidateToken(token, secret)
	if err == nil {
		t.Fatal("expected error for expired token, got nil")
	}
}

func TestJWT_ValidateToken_Tampered(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, time.Hour, false)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("invalid JWT structure")
	}
	tampered := parts[0] + "." + parts[1][:len(parts[1])-1] + "X" + "." + parts[2]

	_, err = ValidateToken(tampered, secret)
	if err == nil {
		t.Fatal("expected error for tampered token, got nil")
	}
}

func TestJWT_ValidateToken_WrongSecret(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	wrongSecret := []byte("wrong-secret-key-32-bytes-long!")

	token, err := GenerateToken("admin", secret, time.Hour, false)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	_, err = ValidateToken(token, wrongSecret)
	if err == nil {
		t.Fatal("expected error with wrong secret, got nil")
	}
}

func TestJWT_RefreshToken_WithinWindow(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, 10*time.Minute, false)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	newToken, err := RefreshToken(token, secret, time.Hour)
	if err != nil {
		t.Fatalf("RefreshToken failed within window: %v", err)
	}
	if newToken == "" {
		t.Fatal("expected non-empty refreshed token")
	}
	if newToken == token {
		t.Fatal("refreshed token should differ from original")
	}

	claims, err := ValidateToken(newToken, secret)
	if err != nil {
		t.Fatalf("refreshed token failed validation: %v", err)
	}
	if claims.Subject != "admin" {
		t.Fatalf("expected sub=admin in refreshed token, got %q", claims.Subject)
	}
}

func TestJWT_RefreshToken_OutsideWindow(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, 30*time.Minute, false)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	_, err = RefreshToken(token, secret, time.Hour)
	if err == nil {
		t.Fatal("expected error refreshing outside the 15min window, got nil")
	}
}

func TestJWT_RefreshToken_ExpiredToken(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, time.Hour, false)
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}

	_, err = RefreshToken(token, secret, time.Hour)
	if err == nil {
		t.Fatal("expected error refreshing expired token, got nil")
	}
}

func TestJWT_GenerateToken_IsAdminTrue(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, time.Hour, true)
	if err != nil {
		t.Fatalf("GenerateToken(isAdmin=true) failed: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token string")
	}

	claims, err := ValidateToken(token, secret)
	if err != nil {
		t.Fatalf("ValidateToken failed: %v", err)
	}
	if !claims.IsAdmin {
		t.Fatalf("expected is_admin=true in token, got false")
	}
}

func TestJWT_GenerateToken_IsAdminFalse(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("user", secret, time.Hour, false)
	if err != nil {
		t.Fatalf("GenerateToken(isAdmin=false) failed: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token string")
	}

	claims, err := ValidateToken(token, secret)
	if err != nil {
		t.Fatalf("ValidateToken failed: %v", err)
	}
	if claims.IsAdmin {
		t.Fatalf("expected is_admin=false in token, got true")
	}
}

func TestJWT_RefreshToken_PreservesIsAdmin(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-long!!")
	token, err := GenerateToken("admin", secret, 10*time.Minute, true)
	if err != nil {
		t.Fatalf("GenerateToken(isAdmin=true) failed: %v", err)
	}

	newToken, err := RefreshToken(token, secret, time.Hour)
	if err != nil {
		t.Fatalf("RefreshToken failed: %v", err)
	}

	claims, err := ValidateToken(newToken, secret)
	if err != nil {
		t.Fatalf("ValidateToken failed on refreshed token: %v", err)
	}
	if !claims.IsAdmin {
		t.Fatalf("expected is_admin=true in refreshed token, got false")
	}
}
