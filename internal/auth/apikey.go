package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// GenerateAPIToken creates a cryptographically random API token with the
// gw_ prefix and returns the raw token along with its SHA-256 hash.
// The raw token is base64url-encoded from 32 random bytes (≥256 bits entropy).
func GenerateAPIToken() (token string, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("auth: failed to read random bytes: %w", err)
	}
	token = "gw_" + base64.URLEncoding.EncodeToString(buf)
	hash = HashToken(token)
	return token, hash, nil
}

// HashToken returns the hex-encoded SHA-256 hash of the given token.
// The result is always a 64-character hex string.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ValidateAPIToken returns true if the hash of rawToken equals storedHash.
// Comparison uses crypto/subtle.ConstantTimeCompare to prevent timing
// side-channel attacks.
func ValidateAPIToken(rawToken string, storedHash string) bool {
	rawHash := HashToken(rawToken)
	// Convert both to byte slices for constant-time comparison.
	return subtle.ConstantTimeCompare([]byte(rawHash), []byte(storedHash)) == 1
}
