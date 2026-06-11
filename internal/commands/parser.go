// Package commands provides AST-based shell command parsing and safety classification.
// It uses mvdan.cc/sh/v3/syntax to parse shell commands into a structured AST,
// then classifies them by risk level for use in HTTP middleware.
package commands

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ParseShellCommand parses a shell command string into a syntax.File AST.
// It uses the mvdan/sh syntax parser which handles the full POSIX shell grammar.
// Returns the parsed AST or an error for invalid syntax.
func ParseShellCommand(cmd string) (*syntax.File, error) {
	parser := syntax.NewParser()
	return parser.Parse(strings.NewReader(cmd), "")
}
