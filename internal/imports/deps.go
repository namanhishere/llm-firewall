// Package imports holds blank imports for dependencies required by the
// project but not yet wired into the main application skeleton. These will
// be removed as real usages are introduced during implementation.
package imports

import (
	_ "filippo.io/age"
	_ "github.com/awnumar/memguard"
	_ "github.com/golang-jwt/jwt/v5"
	_ "github.com/philiprehberger/go-slog-redact"
	_ "golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"
	_ "mvdan.cc/sh/v3/syntax"
)
