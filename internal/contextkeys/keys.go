// Package contextkeys provides type-safe context key types and accessor functions
// shared between api and middleware packages to avoid import cycles.
package contextkeys

import "context"

// UserKeyType is the context key type for the authenticated user.
// The stored value is *types.User (API user) or *types.AdminUser (admin user).
type UserKeyType struct{}

// IsAdminKeyType is the context key type for the admin boolean flag.
type IsAdminKeyType struct{}

// UserKey is the context key for the authenticated user value.
var UserKey UserKeyType

// IsAdminKey is the context key for the admin boolean flag.
var IsAdminKey IsAdminKeyType

// ProviderIDKeyType is the context key type for the provider ID.
type ProviderIDKeyType struct{}

// ProviderIDKey is the context key for the provider ID value.
var ProviderIDKey ProviderIDKeyType

// GetUser retrieves the authenticated user from the context.
// Returns the user value and true if found, nil and false otherwise.
func GetUser(ctx context.Context) (interface{}, bool) {
	user := ctx.Value(UserKey)
	return user, user != nil
}

// IsAdmin checks whether the context has admin privileges.
// Returns false if the context has no admin flag or it is not true.
func IsAdmin(ctx context.Context) bool {
	isAdmin, _ := ctx.Value(IsAdminKey).(bool)
	return isAdmin
}
