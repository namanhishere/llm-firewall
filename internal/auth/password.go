// Package auth provides authentication and authorization primitives.
package auth

import "golang.org/x/crypto/bcrypt"

const bcryptCost = 12

// HashPassword hashes a plaintext password using bcrypt with cost factor 12.
// Returns the resulting bcrypt hash string (prefixes with $2a$12$).
func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// VerifyPassword compares a plaintext password against a bcrypt hash.
// Returns true if the password matches the hash, false otherwise.
// bcrypt.CompareHashAndPassword uses constant-time comparison internally.
func VerifyPassword(password string, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}
