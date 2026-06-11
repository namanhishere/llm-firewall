// Package ui provides an embedded filesystem for the React SPA build output.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed dist/*
var distFS embed.FS

// Dist is the embedded UI filesystem with the dist/ prefix stripped.
// It contains index.html, assets/, icons.svg, favicon.svg, etc.
var Dist fs.FS

func init() {
	var err error
	Dist, err = fs.Sub(distFS, "dist")
	if err != nil {
		panic("ui: failed to strip dist/ prefix from embedded filesystem: " + err.Error())
	}
}
