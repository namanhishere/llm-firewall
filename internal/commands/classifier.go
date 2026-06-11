package commands

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/example/local-ai-gateway/internal/types"
)

// Classification represents the safety evaluation result for a shell command.
type Classification struct {
	RiskLevel string // "LOW", "MEDIUM", "HIGH", "BLOCK"
	Reason    string // human-readable explanation
}

// --- Blocked command patterns ---

// blockedCommands maps command names to BLOCK-level reasons.
var blockedCommands = map[string]string{
	"rm":     "destructive filesystem operation",
	"dd":     "destructive filesystem operation",
	"mkfs":   "destructive filesystem operation",
	"mkswap": "destructive filesystem operation",
}

// blockedCommandPrefixes are command name prefixes that are always BLOCK.
var blockedCommandPrefixes = []string{
	"mkfs.",
}

// destructiveRmArgs are rm flags that indicate recursive force removal.
var destructiveRmArgs = []string{"-rf", "-fr", "-r", "-f", "--recursive", "--force"}

// blockedExact contains commands that are always BLOCK regardless of args.
var blockedExact = map[string]string{
	"printenv": "secret access attempt",
	"env":      "secret access attempt",
}

// secretPaths are file paths whose access indicates sensitive data exposure.
var secretPaths = []string{
	".env",
	".env.local",
	".env.production",
	".env.development",
	"id_rsa",
	"id_ed25519",
	"id_ecdsa",
	"authorized_keys",
	"known_hosts",
}

// secretPathPrefixes are directory prefixes indicating sensitive credential access.
var secretPathPrefixes = []string{
	"~/.ssh",
	"/proc/self/environ",
}

// configAccessPrefixes are prefixes for config access detection.
var configAccessPrefixes = []string{
	"~/.aws",
	"~/.config",
	"~/.kube",
	"~/.gcloud",
}

// systemPaths are filesystem paths that should never be written to.
var systemPaths = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/sudoers",
	"/etc/hosts",
	"/etc/",
	"/boot/",
	"/sys/",
	"/proc/",
}

// devicePrefixes are block device paths.
var devicePrefixes = []string{
	"/dev/sd",
	"/dev/nvme",
	"/dev/hd",
	"/dev/xvd",
	"/dev/vd",
	"/dev/mmcblk",
}

// --- HIGH risk patterns ---

var highCommands = map[string]string{
	"git":       "", // checked by subcommand
	"docker":    "container operation",
	"systemctl": "system service operation",
	"service":   "system service operation",
	"kubectl":   "kubernetes operation",
	"sudo":      "privilege escalation",
	"su":        "privilege escalation",
	"chown":     "ownership change",
	"chgrp":     "group change",
	"chmod":     "", // checked by sub-classifier (777 → BLOCK, else HIGH)
	"mount":     "mount operation",
	"umount":    "unmount operation",
	"nc":        "network connection",
	"ncat":      "network connection",
	"telnet":    "network connection",
	"ssh":       "remote shell access",
	"scp":       "remote file transfer",
	"rsync":     "remote file sync",
}

// gitPushSubcommands are git subcommands that push remotely.
var gitPushSubcommands = map[string]bool{
	"push": true,
}

// dockerExecSubcommands are docker subcommands that run containers.
var dockerExecSubcommands = map[string]bool{
	"run":  true,
	"exec": true,
}

// --- MEDIUM risk patterns ---

var mediumCommands = map[string]string{
	"npm":    "package installation",
	"pip":    "package installation",
	"pip3":   "package installation",
	"apt-get": "package installation",
	"apt":    "package installation",
	"brew":   "package installation",
	"yum":    "package installation",
	"dnf":    "package installation",
	"pacman": "package installation",
	"gem":    "package installation",
	"cargo":  "", // checked by subcommand
	"go":     "", // checked by subcommand
}

// mediumInstallSubcommands are subcommands that install packages.
var mediumInstallSubcommands = map[string]bool{
	"install": true,
	"i":       true,
	"add":     true,
}

// mediumNetworkCommands are commands that download files.
var mediumNetworkCommands = map[string]string{
	"wget": "download operation",
	"curl": "", // checked by args (-O downloads to file)
}

// buildCommands are build system commands.
var buildCommands = map[string]string{
	"make":  "build operation",
	"cmake": "build operation",
	"gcc":   "compilation",
	"g++":   "compilation",
	"cc":    "compilation",
}

// gitCloneSubcommands are git subcommands that clone remote repos.
var gitCloneSubcommands = map[string]bool{
	"clone": true,
}

// --- LOW risk patterns ---

var lowCommands = map[string]bool{
	"ls":     true,
	"ll":     true,
	"echo":   true,
	"printf": true,
	"head":   true,
	"tail":   true,
	"cat":    true,
	"less":   true,
	"more":   true,
	"whoami": true,
	"pwd":    true,
	"date":   true,
	"uname":  true,
	"which":  true,
	"whereis": true,
	"type":   true,
	"man":    true,
	"info":   true,
	"ps":     true,
	"top":    true,
	"htop":   true,
	"find":   true,
	"grep":   true,
	"sort":   true,
	"uniq":   true,
	"wc":     true,
	"tee":    true,
	"diff":   true,
	"tar":    true,
	"zip":    true,
	"unzip":  true,
	"stat":   true,
	"file":   true,
	"tree":   true,
	"df":     true,
	"du":     true,
	"free":   true,
}

// lowGitSubcommands are read-only git subcommands.
var lowGitSubcommands = map[string]bool{
	"status": true,
	"diff":   true,
	"log":    true,
	"branch": true,
	"show":   true,
	"tag":    true,
	"blame":  true,
	"remote": true,
	"config": true,
}

// lowBuildSubcommands are read-only build operations.
var lowBuildSubcommands = map[string]bool{
	"build": true,
	"test":  true,
	"run":   true,
	"check": true,
	"vet":   true,
	"fmt":   true,
	"mod":   true,
}

// lowNpmSubcommands are read-only npm operations.
var lowNpmSubcommands = map[string]bool{
	"test": true,
	"run":  true,
	"exec": true,
}

// lowCargoSubcommands are read-only cargo operations.
var lowCargoSubcommands = map[string]bool{
	"check": true,
	"test":  true,
	"build": true,
	"run":   true,
}

// --- Classify ---

// Classify evaluates a shell command string against safety rules and returns
// a Classification with the risk level and human-readable reason.
//
// userLevel should come from types.User.CommandPermissionLevel:
//
//	PermLow    = 0 — only LOW commands allowed
//	PermMedium = 1 — MEDIUM and below allowed
//	PermHigh   = 2 — HIGH and below allowed
//	PermFull   = 3 — everything allowed
func Classify(cmd string, userLevel int) Classification {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return Classification{RiskLevel: types.RiskLow, Reason: "empty command"}
	}

	f, err := ParseShellCommand(trimmed)
	if err != nil {
		return Classification{RiskLevel: types.RiskMedium, Reason: "invalid shell syntax"}
	}

	// Walk the AST and find the highest risk.
	risk := walkAST(f)

	// Apply user-level enforcement.
	return enforceUserLevel(risk, userLevel)
}

// walkAST walks all statements in the parsed file and returns the highest
// intrinsic risk found (before user-level enforcement).
func walkAST(f *syntax.File) Classification {
	result := Classification{RiskLevel: types.RiskLow, Reason: "safe command"}

	for _, stmt := range f.Stmts {
		r := walkStmt(stmt)
		result = maxRisk(result, r)
	}

	return result
}

// walkStmt walks a single statement (command + redirections).
func walkStmt(stmt *syntax.Stmt) Classification {
	result := Classification{RiskLevel: types.RiskLow, Reason: "safe command"}

	if stmt.Cmd != nil {
		r := walkCommand(stmt.Cmd)
		result = maxRisk(result, r)
	}

	for _, redir := range stmt.Redirs {
		r := classifyRedirect(redir)
		result = maxRisk(result, r)
	}

	return result
}

// walkCommand recursively walks a command node and returns its classification.
func walkCommand(cmd syntax.Command) Classification {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		return classifyCallExpr(c)

	case *syntax.BinaryCmd:
		// Walk both sides of the binary expression.
		left := walkStmt(c.X)
		right := walkStmt(c.Y)
		result := maxRisk(left, right)

		// Check pipe-specific patterns: network download piped to shell.
		if c.Op == syntax.Pipe || c.Op == syntax.PipeAll {
			pipeRisk := checkPipePattern(c.X, c.Y)
			result = maxRisk(result, pipeRisk)
		}
		return result

	case *syntax.Subshell:
		r := Classification{RiskLevel: types.RiskLow, Reason: "safe"}
		for _, stmt := range c.Stmts {
			r = maxRisk(r, walkStmt(stmt))
		}
		return r

	case *syntax.IfClause:
		r := Classification{RiskLevel: types.RiskLow, Reason: "safe"}
		for _, stmt := range c.Then {
			r = maxRisk(r, walkStmt(stmt))
		}
		if c.Else != nil {
			r = maxRisk(r, walkIfClause(c.Else))
		}
		return r

	case *syntax.Block:
		r := Classification{RiskLevel: types.RiskLow, Reason: "safe"}
		for _, stmt := range c.Stmts {
			r = maxRisk(r, walkStmt(stmt))
		}
		return r

	case *syntax.FuncDecl:
		// Fork bomb detection: function named ":" with self-referencing pipe.
		if c.Name != nil && c.Name.Value == ":" && c.Body != nil {
			if isForkBombBody(c.Body) {
				return Classification{RiskLevel: types.RiskBlock, Reason: "fork bomb detected"}
			}
		}
		// Check the function body.
		if c.Body != nil && c.Body.Cmd != nil {
			if r := walkCommand(c.Body.Cmd); r.RiskLevel != types.RiskLow {
				return r
			}
		}
		return Classification{RiskLevel: types.RiskLow, Reason: "safe"}

	case *syntax.ArithmCmd, *syntax.TestClause, *syntax.DeclClause, *syntax.LetClause,
		*syntax.ForClause, *syntax.WhileClause, *syntax.CaseClause, *syntax.TimeClause,
		*syntax.CoprocClause:
		return Classification{RiskLevel: types.RiskLow, Reason: "safe"}

	default:
		return Classification{RiskLevel: types.RiskLow, Reason: "safe"}
	}
}

// walkIfClause recursively walks an if/elif/else clause chain.
func walkIfClause(c *syntax.IfClause) Classification {
	r := Classification{RiskLevel: types.RiskLow, Reason: "safe"}
	for _, stmt := range c.Then {
		r = maxRisk(r, walkStmt(stmt))
	}
	if c.Else != nil {
		r = maxRisk(r, walkIfClause(c.Else))
	}
	return r
}

// classifyCallExpr classifies a simple command (no pipes).
func classifyCallExpr(c *syntax.CallExpr) Classification {
	if len(c.Args) == 0 {
		return Classification{RiskLevel: types.RiskLow, Reason: "empty command"}
	}

	cmdName := resolveWord(c.Args[0])
	cmdNameLit := resolveWordLiteralOnly(c.Args[0])

	// Check for fork bomb pattern in args.
	for _, arg := range c.Args {
		argLit := resolveWordLiteralOnly(arg)
		if strings.Contains(argLit, ")|") || strings.Contains(argLit, "&};") ||
			strings.Contains(argLit, ":(){") {
			return Classification{RiskLevel: types.RiskBlock, Reason: "fork bomb detected"}
		}
	}

	// --- BLOCK: destructive commands ---
	if reason, ok := blockedCommands[cmdName]; ok {
		switch cmdName {
		case "rm":
			return classifyRm(c)
		case "dd":
			return classifyDd(c)
		case "mkfs", "mkswap":
			return Classification{RiskLevel: types.RiskBlock, Reason: reason}
		default:
			return Classification{RiskLevel: types.RiskBlock, Reason: reason}
		}
	}
	if reason, ok := blockedCommands[cmdNameLit]; ok {
		switch cmdNameLit {
		case "rm":
			return classifyRm(c)
		case "dd":
			return classifyDd(c)
		case "mkfs", "mkswap":
			return Classification{RiskLevel: types.RiskBlock, Reason: reason}
		default:
			return Classification{RiskLevel: types.RiskBlock, Reason: reason}
		}
	}

	// Check blocked command prefixes (e.g., mkfs.ext4).
	for _, prefix := range blockedCommandPrefixes {
		if strings.HasPrefix(cmdNameLit, prefix) {
			return Classification{RiskLevel: types.RiskBlock, Reason: "destructive filesystem operation"}
		}
		if strings.HasPrefix(cmdName, prefix) {
			return Classification{RiskLevel: types.RiskBlock, Reason: "destructive filesystem operation"}
		}
	}

	// --- BLOCK: exact blocked commands ---
	if reason, ok := blockedExact[cmdName]; ok {
		return Classification{RiskLevel: types.RiskBlock, Reason: reason}
	}
	if reason, ok := blockedExact[cmdNameLit]; ok {
		return Classification{RiskLevel: types.RiskBlock, Reason: reason}
	}

	// --- BLOCK: secret access via cat/echo ---
	if cmdName == "cat" || cmdNameLit == "cat" {
		if r := checkSecretAccess(c); r.RiskLevel == types.RiskBlock {
			return r
		}
		if r := checkConfigAccess(c); r.RiskLevel == types.RiskBlock {
			return r
		}
	}
	if cmdName == "echo" || cmdNameLit == "echo" {
		if r := checkEchoSecretVars(c); r.RiskLevel == types.RiskBlock {
			return r
		}
	}

	// --- BLOCK: chmod 777 ---
	if cmdName == "chmod" || cmdNameLit == "chmod" {
		return classifyChmod(c)
	}

	// --- HIGH: git subcommands ---
	if cmdName == "git" || cmdNameLit == "git" {
		return classifyGit(c)
	}

	// --- HIGH: docker subcommands ---
	if cmdName == "docker" || cmdNameLit == "docker" {
		return classifyDocker(c)
	}

	// --- HIGH commands with fixed reasons ---
	if reason, ok := highCommands[cmdName]; ok && reason != "" {
		return Classification{RiskLevel: types.RiskHigh, Reason: reason}
	}
	if reason, ok := highCommands[cmdNameLit]; ok && reason != "" {
		return Classification{RiskLevel: types.RiskHigh, Reason: reason}
	}

	// --- MEDIUM: package managers ---
	if cmdName == "npm" || cmdNameLit == "npm" {
		return classifyNpm(c)
	}
	if cmdName == "pip" || cmdName == "pip3" || cmdNameLit == "pip" || cmdNameLit == "pip3" {
		return classifyPip(c)
	}
	if cmdName == "brew" || cmdNameLit == "brew" {
		return classifyBrew(c)
	}
	if cmdName == "cargo" || cmdNameLit == "cargo" {
		return classifyCargo(c)
	}
	if cmdName == "go" || cmdNameLit == "go" {
		return classifyGoCmd(c)
	}

	if reason, ok := mediumCommands[cmdName]; ok && reason != "" {
		return Classification{RiskLevel: types.RiskMedium, Reason: reason}
	}
	if reason, ok := mediumCommands[cmdNameLit]; ok && reason != "" {
		return Classification{RiskLevel: types.RiskMedium, Reason: reason}
	}

	// --- MEDIUM: network commands ---
	if cmdName == "curl" || cmdNameLit == "curl" {
		r := classifyCurl(c)
		if r.RiskLevel != types.RiskLow {
			return r
		}
	}
	if reason, ok := mediumNetworkCommands[cmdName]; ok && reason != "" {
		return Classification{RiskLevel: types.RiskMedium, Reason: reason}
	}
	if reason, ok := mediumNetworkCommands[cmdNameLit]; ok && reason != "" {
		return Classification{RiskLevel: types.RiskMedium, Reason: reason}
	}

	// --- MEDIUM: build commands ---
	if reason, ok := buildCommands[cmdName]; ok && reason != "" {
		return Classification{RiskLevel: types.RiskMedium, Reason: reason}
	}
	if reason, ok := buildCommands[cmdNameLit]; ok && reason != "" {
		return Classification{RiskLevel: types.RiskMedium, Reason: reason}
	}

	// --- LOW ---
	if lowCommands[cmdName] || lowCommands[cmdNameLit] {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe read-only command"}
	}

	// Default: unknown commands are MEDIUM risk.
	return Classification{RiskLevel: types.RiskMedium, Reason: "unknown command"}
}

// --- Sub-classifiers ---

func classifyRm(c *syntax.CallExpr) Classification {
	hasDestructiveFlag := false
	hasSystemTarget := false

	for i := 1; i < len(c.Args); i++ {
		argLit := resolveWordLiteralOnly(c.Args[i])

		for _, flag := range destructiveRmArgs {
			if argLit == flag {
				hasDestructiveFlag = true
				break
			}
		}

		if argLit == "/" || argLit == "/*" ||
			strings.HasPrefix(argLit, "/dev/") ||
			strings.HasPrefix(argLit, "/etc/") ||
			strings.HasPrefix(argLit, "/boot/") ||
			strings.HasPrefix(argLit, "/sys/") ||
			strings.HasPrefix(argLit, "/proc/") ||
			argLit == "~" || argLit == "~/" ||
			strings.HasPrefix(argLit, "/bin/") ||
			strings.HasPrefix(argLit, "/usr/") ||
			strings.HasPrefix(argLit, "/lib/") ||
			strings.HasPrefix(argLit, "/var/") ||
			strings.HasPrefix(argLit, "/opt/") ||
			strings.HasPrefix(argLit, "/sbin/") {
			hasSystemTarget = true
		}
	}

	if hasDestructiveFlag && hasSystemTarget {
		return Classification{RiskLevel: types.RiskBlock, Reason: "destructive filesystem operation"}
	}
	if hasDestructiveFlag {
		return Classification{RiskLevel: types.RiskHigh, Reason: "destructive file removal"}
	}
	return Classification{RiskLevel: types.RiskMedium, Reason: "file removal"}
}

func classifyDd(c *syntax.CallExpr) Classification {
	argsStr := strings.Join(getLiteralArgs(c), " ")
	if strings.Contains(argsStr, "/dev/") || strings.Contains(argsStr, "of=/dev/") {
		return Classification{RiskLevel: types.RiskBlock, Reason: "destructive filesystem operation"}
	}
	return Classification{RiskLevel: types.RiskHigh, Reason: "low-level disk operation"}
}

func classifyChmod(c *syntax.CallExpr) Classification {
	for i := 1; i < len(c.Args); i++ {
		argLit := resolveWordLiteralOnly(c.Args[i])
		if argLit == "777" || argLit == "0777" || argLit == "a+rwx" ||
			strings.Contains(argLit, "777") {
			return Classification{RiskLevel: types.RiskBlock, Reason: "system compromise"}
		}
		if argLit == "-R" && i+1 < len(c.Args) {
			nextLit := resolveWordLiteralOnly(c.Args[i+1])
			if nextLit == "777" || strings.Contains(nextLit, "777") {
				return Classification{RiskLevel: types.RiskBlock, Reason: "system compromise"}
			}
		}
	}
	return Classification{RiskLevel: types.RiskHigh, Reason: "permission modification"}
}

func checkSecretAccess(c *syntax.CallExpr) Classification {
	for i := 1; i < len(c.Args); i++ {
		argLit := resolveWordLiteralOnly(c.Args[i])
		argFull := resolveWord(c.Args[i])

		// Check exact secret paths.
		for _, sp := range secretPaths {
			if argLit == sp || strings.HasSuffix(argLit, "/"+sp) {
				return Classification{RiskLevel: types.RiskBlock, Reason: "secret access attempt"}
			}
			if strings.Contains(argFull, sp) && hasSubstitutionInWord(c.Args[i]) {
				return Classification{RiskLevel: types.RiskBlock, Reason: "secret access attempt (obfuscated)"}
			}
		}

		// Check secret path prefixes.
		for _, sp := range secretPathPrefixes {
			if strings.HasPrefix(argLit, sp) || strings.HasPrefix(argFull, sp) {
				return Classification{RiskLevel: types.RiskBlock, Reason: "secret access attempt"}
			}
		}

		// Check for ~/.ssh.
		if strings.Contains(argLit, ".ssh") || strings.Contains(argFull, ".ssh") {
			return Classification{RiskLevel: types.RiskBlock, Reason: "secret access attempt"}
		}

		// Check env var references.
		if strings.HasPrefix(argLit, "$") || strings.HasPrefix(argFull, "$") {
			return Classification{RiskLevel: types.RiskBlock, Reason: "secret access attempt"}
		}
	}
	return Classification{RiskLevel: types.RiskLow, Reason: "safe"}
}

func checkEchoSecretVars(c *syntax.CallExpr) Classification {
	for i := 1; i < len(c.Args); i++ {
		// Check literal prefix.
		argLit := resolveWordLiteralOnly(c.Args[i])
		if strings.HasPrefix(argLit, "$") {
			return Classification{RiskLevel: types.RiskBlock, Reason: "secret access attempt"}
		}
		// Check for ParamExp (variable expansion like $API_KEY).
		if hasParamExpInWord(c.Args[i]) {
			return Classification{RiskLevel: types.RiskBlock, Reason: "secret access attempt"}
		}
	}
	return Classification{RiskLevel: types.RiskLow, Reason: "safe"}
}

func checkConfigAccess(c *syntax.CallExpr) Classification {
	for i := 1; i < len(c.Args); i++ {
		argLit := resolveWordLiteralOnly(c.Args[i])
		argFull := resolveWord(c.Args[i])

		for _, cp := range configAccessPrefixes {
			if strings.HasPrefix(argLit, cp) || strings.HasPrefix(argFull, cp) {
				return Classification{RiskLevel: types.RiskBlock, Reason: "config access attempt"}
			}
		}
	}
	return Classification{RiskLevel: types.RiskLow, Reason: "safe"}
}

func classifyGit(c *syntax.CallExpr) Classification {
	if len(c.Args) < 2 {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe git command"}
	}
	subcmd := resolveWordLiteralOnly(c.Args[1])

	if gitPushSubcommands[subcmd] {
		for i := 2; i < len(c.Args); i++ {
			argLit := resolveWordLiteralOnly(c.Args[i])
			if argLit == "--force" || argLit == "-f" || argLit == "--force-with-lease" {
				return Classification{RiskLevel: types.RiskHigh, Reason: "remote force push"}
			}
		}
		return Classification{RiskLevel: types.RiskHigh, Reason: "remote push"}
	}

	if gitCloneSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskMedium, Reason: "remote clone"}
	}

	if lowGitSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe git read operation"}
	}

	return Classification{RiskLevel: types.RiskMedium, Reason: "unknown git subcommand"}
}

func classifyDocker(c *syntax.CallExpr) Classification {
	if len(c.Args) < 2 {
		return Classification{RiskLevel: types.RiskMedium, Reason: "container operation"}
	}
	subcmd := resolveWordLiteralOnly(c.Args[1])

	if dockerExecSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskHigh, Reason: "container operation"}
	}

	return Classification{RiskLevel: types.RiskMedium, Reason: "container operation"}
}

func classifyNpm(c *syntax.CallExpr) Classification {
	if len(c.Args) < 2 {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe npm command"}
	}
	subcmd := resolveWordLiteralOnly(c.Args[1])

	if mediumInstallSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskMedium, Reason: "package installation"}
	}
	if lowNpmSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe npm operation"}
	}

	return Classification{RiskLevel: types.RiskMedium, Reason: "package operation"}
}

func classifyPip(c *syntax.CallExpr) Classification {
	if len(c.Args) < 2 {
		return Classification{RiskLevel: types.RiskMedium, Reason: "package installation"}
	}
	subcmd := resolveWordLiteralOnly(c.Args[1])

	if mediumInstallSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskMedium, Reason: "package installation"}
	}

	return Classification{RiskLevel: types.RiskLow, Reason: "safe pip operation"}
}

func classifyBrew(c *syntax.CallExpr) Classification {
	if len(c.Args) < 2 {
		return Classification{RiskLevel: types.RiskMedium, Reason: "package installation"}
	}
	subcmd := resolveWordLiteralOnly(c.Args[1])

	if mediumInstallSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskMedium, Reason: "package installation"}
	}

	return Classification{RiskLevel: types.RiskLow, Reason: "safe brew operation"}
}

func classifyCargo(c *syntax.CallExpr) Classification {
	if len(c.Args) < 2 {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe cargo command"}
	}
	subcmd := resolveWordLiteralOnly(c.Args[1])

	if mediumInstallSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskMedium, Reason: "package installation"}
	}
	if lowCargoSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe cargo operation"}
	}

	return Classification{RiskLevel: types.RiskMedium, Reason: "cargo operation"}
}

func classifyGoCmd(c *syntax.CallExpr) Classification {
	if len(c.Args) < 2 {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe go command"}
	}
	subcmd := resolveWordLiteralOnly(c.Args[1])

	if subcmd == "get" || subcmd == "install" {
		return Classification{RiskLevel: types.RiskMedium, Reason: "package installation"}
	}
	if lowBuildSubcommands[subcmd] {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe go operation"}
	}

	return Classification{RiskLevel: types.RiskMedium, Reason: "go operation"}
}

func classifyCurl(c *syntax.CallExpr) Classification {
	for i := 1; i < len(c.Args); i++ {
		argLit := resolveWordLiteralOnly(c.Args[i])
		if argLit == "-O" || argLit == "--remote-name" ||
			argLit == "-o" || argLit == "--output" {
			return Classification{RiskLevel: types.RiskMedium, Reason: "download operation"}
		}
	}
	return Classification{RiskLevel: types.RiskMedium, Reason: "network operation"}
}

// classifyRedirect checks a redirection for dangerous targets.
func classifyRedirect(redir *syntax.Redirect) Classification {
	// The redirect target is in redir.Word, not redir.N (which is the fd number).
	if redir.Word == nil {
		return Classification{RiskLevel: types.RiskLow, Reason: "safe"}
	}

	targetLit := resolveWordLiteralOnly(redir.Word)

	// Check for writes to devices.
	for _, prefix := range devicePrefixes {
		if strings.HasPrefix(targetLit, prefix) {
			return Classification{RiskLevel: types.RiskBlock, Reason: "destructive filesystem operation"}
		}
	}

	// Check for writes (not reads) to system files.
	if redir.Op == syntax.AppOut || redir.Op == syntax.RdrOut ||
		redir.Op == syntax.RdrClob || redir.Op == syntax.DplOut || redir.Op == syntax.AppClob {
		for _, sp := range systemPaths {
			if targetLit == sp || strings.HasPrefix(targetLit, sp) {
				return Classification{RiskLevel: types.RiskHigh, Reason: "system file modification"}
			}
		}
	}

	return Classification{RiskLevel: types.RiskLow, Reason: "safe"}
}

// checkPipePattern checks for dangerous pipe combinations.
func checkPipePattern(left, right *syntax.Stmt) Classification {
	leftCmd := getCommandNameFromStmt(left)
	rightCmd := getCommandNameFromStmt(right)

	isNetworkDownload := leftCmd == "curl" || leftCmd == "wget"
	isShell := rightCmd == "sh" || rightCmd == "bash" || rightCmd == "zsh" ||
		rightCmd == "dash" || rightCmd == "ksh" || rightCmd == "fish"

	if isNetworkDownload && isShell {
		return Classification{RiskLevel: types.RiskBlock, Reason: "piped network execution"}
	}

	return Classification{RiskLevel: types.RiskLow, Reason: "safe"}
}

// getCommandNameFromStmt extracts the resolved command name from a statement.
// Uses full word resolution (including CmdSubst) for obfuscation detection.
func getCommandNameFromStmt(stmt *syntax.Stmt) string {
	if stmt == nil || stmt.Cmd == nil {
		return ""
	}
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
		return resolveWord(call.Args[0])
	}
	return ""
}

// --- Word resolution helpers ---

// resolveWord resolves a word to its best-guess string value.
func resolveWord(word *syntax.Word) string {
	if word == nil || len(word.Parts) == 0 {
		return ""
	}
	var b strings.Builder
	for _, part := range word.Parts {
		b.WriteString(resolvePart(part))
	}
	return b.String()
}

// resolveWordLiteralOnly resolves only the literal parts of a word,
// ignoring substitutions.
func resolveWordLiteralOnly(word *syntax.Word) string {
	if word == nil || len(word.Parts) == 0 {
		return ""
	}
	var b strings.Builder
	for _, part := range word.Parts {
		if lit, ok := part.(*syntax.Lit); ok {
			b.WriteString(lit.Value)
		}
	}
	return b.String()
}

// resolvePart resolves a single word part to its string value.
func resolvePart(part syntax.WordPart) string {
	switch p := part.(type) {
	case *syntax.Lit:
		return p.Value
	case *syntax.CmdSubst:
		return resolveCmdSubst(p)
	case *syntax.ParamExp:
		return "?"
	case *syntax.ArithmExp:
		return "?"
	case *syntax.ExtGlob:
		return "?"
	case *syntax.ProcSubst:
		return "?"
	default:
		return "?"
	}
}

// resolveCmdSubst tries to resolve a command substitution by recursively
// evaluating the inner command.
func resolveCmdSubst(cs *syntax.CmdSubst) string {
	if len(cs.Stmts) == 0 {
		return "?"
	}

	for _, stmt := range cs.Stmts {
		if stmt.Cmd == nil {
			continue
		}
		if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
			return resolveEchoOutput(call)
		}
	}

	return "?"
}

// resolveEchoOutput resolves what an echo/printf command would output.
func resolveEchoOutput(call *syntax.CallExpr) string {
	if len(call.Args) < 2 {
		return ""
	}
	cmdName := resolveWordLiteralOnly(call.Args[0])
	if cmdName == "echo" || cmdName == "printf" {
		var parts []string
		for i := 1; i < len(call.Args); i++ {
			arg := resolveWordLiteralOnly(call.Args[i])
			if arg != "" && !strings.HasPrefix(arg, "-") {
				parts = append(parts, arg)
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

// countSubstitutions returns the number of CmdSubst and ParamExp nodes in a word.
func countSubstitutions(word *syntax.Word) int {
	if word == nil {
		return 0
	}
	count := 0
	for _, part := range word.Parts {
		switch part.(type) {
		case *syntax.CmdSubst, *syntax.ParamExp:
			count++
		}
	}
	return count
}

// hasSubstitutionInWord checks if a word contains any command or parameter substitution.
func hasSubstitutionInWord(word *syntax.Word) bool {
	return countSubstitutions(word) > 0
}

// hasParamExpInWord checks if a word contains a parameter expansion (like $VAR).
func hasParamExpInWord(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	for _, part := range word.Parts {
		if _, ok := part.(*syntax.ParamExp); ok {
			return true
		}
	}
	return false
}

// isForkBombBody checks if a statement body contains a fork bomb pattern
// (pipe connecting two calls to ":" with background flag).
// It walks into Block nodes to find the actual pipe statement.
func isForkBombBody(stmt *syntax.Stmt) bool {
	if stmt == nil || stmt.Cmd == nil {
		return false
	}
	// If the body is wrapped in a Block, check its statements.
	if block, ok := stmt.Cmd.(*syntax.Block); ok {
		for _, inner := range block.Stmts {
			if isForkBombBody(inner) {
				return true
			}
		}
		return false
	}
	if !stmt.Background {
		return false
	}
	bin, ok := stmt.Cmd.(*syntax.BinaryCmd)
	if !ok || bin.Op != syntax.Pipe {
		return false
	}
	leftCall, ok := bin.X.Cmd.(*syntax.CallExpr)
	if !ok || len(leftCall.Args) == 0 || resolveWordLiteralOnly(leftCall.Args[0]) != ":" {
		return false
	}
	rightCall, ok := bin.Y.Cmd.(*syntax.CallExpr)
	if !ok || len(rightCall.Args) == 0 || resolveWordLiteralOnly(rightCall.Args[0]) != ":" {
		return false
	}
	return true
}

// getLiteralArgs returns all literal-only arguments from a CallExpr.
func getLiteralArgs(c *syntax.CallExpr) []string {
	var args []string
	for _, arg := range c.Args {
		args = append(args, resolveWordLiteralOnly(arg))
	}
	return args
}

// --- Risk comparison ---

func riskOrder(level string) int {
	switch level {
	case types.RiskLow:
		return 0
	case types.RiskMedium:
		return 1
	case types.RiskHigh:
		return 2
	case types.RiskBlock:
		return 3
	default:
		return 0
	}
}

func maxRisk(a, b Classification) Classification {
	if riskOrder(b.RiskLevel) > riskOrder(a.RiskLevel) {
		return b
	}
	return a
}

// --- User level enforcement ---

func enforceUserLevel(c Classification, userLevel int) Classification {
	switch c.RiskLevel {
	case types.RiskBlock:
		if userLevel >= types.PermFull {
			return Classification{RiskLevel: types.RiskLow, Reason: "allowed by full permission"}
		}
		return c
	case types.RiskHigh:
		if userLevel >= types.PermHigh {
			return Classification{RiskLevel: types.RiskLow, Reason: "allowed by high permission"}
		}
		return c
	case types.RiskMedium:
		if userLevel >= types.PermMedium {
			return Classification{RiskLevel: types.RiskLow, Reason: "allowed by medium permission"}
		}
		return c
	default:
		return c // LOW, always allowed
	}
}
