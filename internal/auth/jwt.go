package auth

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Claims wraps jwt.RegisteredClaims for JWT token payloads.
type Claims struct {
	jwt.RegisteredClaims
	IsAdmin bool `json:"is_admin,omitempty"`
}

// GenerateToken creates a new HS256-signed JWT with sub, iat, and exp claims.
func GenerateToken(username string, secret []byte, ttl time.Duration, isAdmin bool) (string, error) {
	now := time.Now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   username,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
		IsAdmin: isAdmin,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(secret)
}

// ValidateToken parses and validates a JWT token string. Returns the claims on success,
// or an error if the signature is invalid, the token is expired, or parsing fails.
func ValidateToken(tokenString string, secret []byte) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return secret, nil
	})
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	return claims, nil
}

// RefreshToken validates the existing token and issues a new one with extended expiry.
// The existing token must be valid and within 15 minutes of its expiry time.
// The subject (username) is preserved in the new token.
func RefreshToken(tokenString string, secret []byte, newTTL time.Duration) (string, error) {
	claims, err := ValidateToken(tokenString, secret)
	if err != nil {
		return "", fmt.Errorf("refresh token: %w", err)
	}

	timeToExpiry := time.Until(claims.ExpiresAt.Time)
	if timeToExpiry > 15*time.Minute {
		return "", fmt.Errorf("refresh token: token expires in %s, must be within 15m of expiry", timeToExpiry.Truncate(time.Second))
	}

	isAdmin := claims.IsAdmin
	return GenerateToken(claims.Subject, secret, newTTL, isAdmin)
}
