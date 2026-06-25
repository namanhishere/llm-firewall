// Package main provides the gateway-exec CLI tool for local command execution
// with gateway approval.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

const (
	// Exit codes
	exitSuccess  = 0
	exitBlocked = 1
	exitError   = 2
	exitTimeout = 3

	// Default gateway address
	defaultGatewayURL = "http://localhost:8080"

	// Default approval timeout
	defaultApprovalTimeout = 15 * time.Minute
)

func main() {
	os.Exit(run())
}

func run() int {
	// Parse command-line arguments
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: gateway-exec [--gateway URL] <command> [args...]")
		fmt.Fprintln(os.Stderr, "       gateway-exec /bin/sh -c \"command\"")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Options:")
		fmt.Fprintln(os.Stderr, "  --gateway URL   Gateway URL (default: http://localhost:8080)")
		fmt.Fprintln(os.Stderr, "  --timeout N     Approval timeout in minutes (default: 15)")
		return exitError
	}

	gatewayURL := defaultGatewayURL
	timeout := defaultApprovalTimeout

	// Parse flags
	args := os.Args[1:]
	commandIdx := 0
	for commandIdx < len(args) {
		arg := args[commandIdx]
		if arg == "--gateway" || arg == "-g" {
			if commandIdx+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --gateway requires a URL argument")
				return exitError
			}
			gatewayURL = args[commandIdx+1]
			commandIdx += 2
		} else if arg == "--timeout" || arg == "-t" {
			if commandIdx+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --timeout requires a minutes argument")
				return exitError
			}
			var minutes int
			if _, err := fmt.Sscanf(args[commandIdx+1], "%d", &minutes); err != nil {
				fmt.Fprintf(os.Stderr, "error: invalid timeout value %q: %v\n", args[commandIdx+1], err)
				return exitError
			}
			timeout = time.Duration(minutes) * time.Minute
			commandIdx += 2
		} else if arg == "--help" || arg == "-h" {
			fmt.Println("Usage: gateway-exec [--gateway URL] <command> [args...]")
			fmt.Println("       gateway-exec /bin/sh -c \"command\"")
			fmt.Println("")
			fmt.Println("Options:")
			fmt.Println("  --gateway URL   Gateway URL (default: http://localhost:8080)")
			fmt.Println("  --timeout N     Approval timeout in minutes (default: 15)")
			return exitSuccess
		} else {
			break
		}
	}

	if commandIdx >= len(args) {
		fmt.Fprintln(os.Stderr, "error: no command specified")
		return exitError
	}

	// Build command from remaining args
	command := args[commandIdx]
	var cmdArgs []string
	if commandIdx+1 < len(args) {
		cmdArgs = args[commandIdx+1:]
	}

	// Create gateway client
	client := NewGatewayClient(gatewayURL)

	// Request decision from gateway
	ctx := context.Background()
	decision, err := client.RequestDecision(ctx, command, cmdArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to request decision: %v\n", err)
		return exitError
	}

	// Handle decision
	switch decision.Decision {
	case types.RiskBlock:
		// Command is blocked by policy
		fmt.Fprintf(os.Stderr, "error: command blocked by policy: %s\n", decision.Reason)
		return exitBlocked

	case "allow":
		// Execute command directly
		return executeCommand(command, cmdArgs)

	case "require_approval":
		// Wait for approval
		if decision.ApprovalID == 0 {
			fmt.Fprintln(os.Stderr, "error: require_approval decision without approval ID")
			return exitError
		}

		fmt.Printf("Command requires approval (ID: %d)\n", decision.ApprovalID)
		fmt.Println("Waiting for admin approval...")

		status, err := client.WaitForApproval(ctx, decision.ApprovalID, timeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: approval wait failed: %v\n", err)
			return exitTimeout
		}

		switch status.Status {
		case "approved":
			fmt.Println("Command approved by:", status.ApprovedBy)
			// Execute the command
			return executeCommand(command, cmdArgs)

		case "rejected":
			fmt.Fprintf(os.Stderr, "error: command rejected by admin: %s\n", status.Reason)
			return exitBlocked

		case "expired":
			fmt.Fprintln(os.Stderr, "error: approval request expired")
			return exitTimeout

		default:
			fmt.Fprintf(os.Stderr, "error: unexpected approval status: %s\n", status.Status)
			return exitError
		}

	default:
		fmt.Fprintf(os.Stderr, "error: unknown decision: %s\n", decision.Decision)
		return exitError
	}
}

// executeCommand runs the specified command with args and returns the exit code.
// stdin/stdout/stderr are passed through for shell integration.
func executeCommand(command string, args []string) int {
	cmd := exec.Command(command, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		if exitError, ok := err.(*exec.ExitError); ok {
			return exitError.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "error: failed to execute command: %v\n", err)
		return exitError
	}

	return exitSuccess
}
