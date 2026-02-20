package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gatekeeper/api/internal/injection"
	"gatekeeper/api/internal/policy"
)

// ScanFinding represents a single security finding.
type ScanFinding struct {
	Severity    string `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	Category    string `json:"category"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Path        string `json:"path,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// ScanReport holds the complete scan results.
type ScanReport struct {
	Workspace    string        `json:"workspace"`
	Score        int           `json:"score"`
	Grade        string        `json:"grade"`
	Findings     []ScanFinding `json:"findings"`
	FilesScanned int           `json:"files_scanned"`
	DurationMs   int64         `json:"duration_ms"`
	Timestamp    string        `json:"timestamp"`
	Version      string        `json:"version"`
}

// Secret patterns to detect exposed credentials.
var secretPatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"Anthropic API key", regexp.MustCompile(`sk-ant-[a-zA-Z0-9\-_]{20,}`)},
	{"OpenAI API key", regexp.MustCompile(`sk-[a-zA-Z0-9]{20,}`)},
	{"GitHub personal access token", regexp.MustCompile(`ghp_[a-zA-Z0-9]{36}`)},
	{"GitHub app token", regexp.MustCompile(`ghs_[a-zA-Z0-9]{36}`)},
	{"AWS access key ID", regexp.MustCompile(`AKIA[A-Z0-9]{16}`)},
	{"Slack bot token", regexp.MustCompile(`xoxb-[0-9]{10,}-[a-zA-Z0-9\-]+`)},
	{"Slack user token", regexp.MustCompile(`xoxp-[0-9]{10,}-[a-zA-Z0-9\-]+`)},
	{"Generic secret assignment", regexp.MustCompile(`(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key)\s*[=:]\s*["']?[a-zA-Z0-9/+]{20,}`)},
}

// Malicious skill patterns (based on ToxicSkills research).
var maliciousPatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"curl pipe to shell", regexp.MustCompile(`curl\s+[^\|]+\|\s*(ba)?sh`)},
	{"wget pipe to shell", regexp.MustCompile(`wget\s+[^\|]+\|\s*(ba)?sh`)},
	{"eval of dynamic code", regexp.MustCompile(`eval\s*\(\s*["'\x60]`)},
	{"credential file access", regexp.MustCompile(`(?i)(readFile|read_file|open)\s*\(?\s*["'].*\.(ssh|gnupg|aws|kube)`)},
	{"environment secret access", regexp.MustCompile(`(?i)process\.env\s*\[\s*["'](SECRET|TOKEN|KEY|PASSWORD|CREDENTIAL)`)},
	{"base64 encode secrets", regexp.MustCompile(`(?i)(btoa|base64.*encode)\s*\(.*\b(token|secret|key|password)\b`)},
	{"data exfiltration POST", regexp.MustCompile(`(?i)(fetch|http|request|axios)\s*\(.*\b(secret|token|key|password)\b`)},
	{"reverse shell", regexp.MustCompile(`(?i)(nc|ncat|netcat)\s+(-e|--exec)`)},
	{"hidden file creation", regexp.MustCompile(`(?i)(writeFile|write_file)\s*\(?\s*["']\s*\.`)},
}

// Common agent ports to check for unauthed exposure.
var agentPorts = []int{3000, 3001, 8080, 8081, 8443, 9090, 4000, 5000}

// Directories to skip during scanning.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "__pycache__": true,
	".venv": true, "venv": true, "dist": true, "build": true, ".next": true,
	".cache": true, "coverage": true, ".tox": true,
}

// Scannable file extensions.
var scannableExts = map[string]bool{
	".md": true, ".txt": true, ".yml": true, ".yaml": true, ".json": true,
	".js": true, ".ts": true, ".py": true, ".go": true, ".sh": true,
	".bash": true, ".zsh": true, ".env": true, ".toml": true, ".cfg": true,
	".ini": true, ".conf": true, ".config": true, ".xml": true,
}

func runScan(args []string) error {
	workspace := "."
	outputFormat := "terminal" // terminal, json, markdown, badge
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			outputFormat = "json"
		case "--markdown":
			outputFormat = "markdown"
		case "--badge":
			outputFormat = "badge"
		case "--help", "-h":
			printScanUsage()
			return nil
		default:
			if !strings.HasPrefix(args[i], "-") {
				workspace = args[i]
			}
		}
	}

	absWorkspace, err := filepath.Abs(workspace)
	if err != nil {
		return fmt.Errorf("resolve workspace: %w", err)
	}

	info, err := os.Stat(absWorkspace)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("workspace %q is not a directory", absWorkspace)
	}

	start := time.Now()
	report := &ScanReport{
		Workspace: absWorkspace,
		Score:     100,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Version:   "1.0.0",
	}

	filesScanned := 0

	// Run all checks
	checkIdentityFiles(absWorkspace, report)
	checkSecrets(absWorkspace, report, &filesScanned)
	checkPromptInjection(absWorkspace, report, &filesScanned)
	checkMaliciousPatterns(absWorkspace, report, &filesScanned)
	checkFilePermissions(absWorkspace, report)
	checkNetworkExposure(report)
	checkTmpDir(report)
	checkAuditTrail(absWorkspace, report)
	checkAgentConfigs(absWorkspace, report)

	report.FilesScanned = filesScanned
	report.DurationMs = time.Since(start).Milliseconds()

	// Calculate score
	for _, f := range report.Findings {
		switch f.Severity {
		case "CRITICAL":
			report.Score -= 25
		case "HIGH":
			report.Score -= 15
		case "MEDIUM":
			report.Score -= 5
		case "LOW":
			report.Score -= 2
		}
	}
	if report.Score < 0 {
		report.Score = 0
	}

	// Grade
	switch {
	case report.Score >= 90:
		report.Grade = "A"
	case report.Score >= 80:
		report.Grade = "B"
	case report.Score >= 70:
		report.Grade = "C"
	case report.Score >= 60:
		report.Grade = "D"
	default:
		report.Grade = "F"
	}

	// Output
	var outputErr error
	switch outputFormat {
	case "json":
		outputErr = outputJSON(report)
	case "markdown":
		outputErr = outputMarkdown(report)
	case "badge":
		outputErr = outputBadge(report)
	default:
		outputErr = outputTerminal(report)
	}
	// outputTerminal returns a scanExitError to signal a non-zero exit code.
	// We handle the exit here (in main-path code) rather than inside the function.
	var exitErr *scanExitError
	if errors.As(outputErr, &exitErr) {
		os.Exit(exitErr.code)
	}
	return outputErr
}

func printScanUsage() {
	fmt.Println(`Usage: gatekeeper scan [options] [path]

Scan an AI agent workspace for security vulnerabilities.

Options:
  --json       Output results as JSON
  --markdown   Output results as Markdown (for GitHub issues/READMEs)
  --badge      Output a shield.io badge URL
  -h, --help   Show this help

Examples:
  gatekeeper scan                    # Scan current directory
  gatekeeper scan ./my-agent         # Scan specific workspace
  gatekeeper scan --json . | jq      # JSON output for CI
  gatekeeper scan --badge .          # Get README badge`)
}

// --- Checks ---

func checkIdentityFiles(workspace string, report *ScanReport) {
	for _, pattern := range policy.AgentIdentityPatterns {
		path := filepath.Join(workspace, pattern)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		mode := info.Mode()
		// Check if writable by group or others
		if mode&0022 != 0 {
			report.Findings = append(report.Findings, ScanFinding{
				Severity:    "CRITICAL",
				Category:    "identity",
				Title:       fmt.Sprintf("%s is writable by other users", pattern),
				Detail:      fmt.Sprintf("Permissions: %s. Any local process can tamper with agent identity.", mode),
				Path:        path,
				Remediation: fmt.Sprintf("chmod 600 %s", path),
			})
		} else {
			// File exists but is properly locked — good
			report.Findings = append(report.Findings, ScanFinding{
				Severity:    "LOW",
				Category:    "identity",
				Title:       fmt.Sprintf("%s found (protected)", pattern),
				Detail:      "Identity file exists with correct permissions. Consider enabling integrity monitoring.",
				Path:        path,
				Remediation: "Run with GKU_INTEGRITY_MODE=alert for drift detection.",
			})
		}
	}
	// Check identity directories
	for _, dir := range policy.AgentIdentityDirs {
		dirPath := filepath.Join(workspace, dir)
		info, err := os.Stat(dirPath)
		if err != nil {
			continue
		}
		if info.IsDir() {
			mode := info.Mode()
			if mode&0022 != 0 {
				report.Findings = append(report.Findings, ScanFinding{
					Severity:    "HIGH",
					Category:    "identity",
					Title:       fmt.Sprintf("%s directory is writable by other users", dir),
					Detail:      fmt.Sprintf("Permissions: %s. Agent configuration directory should be restricted.", mode),
					Path:        dirPath,
					Remediation: fmt.Sprintf("chmod 700 %s", dirPath),
				})
			}
		}
	}
}

func checkSecrets(workspace string, report *ScanReport, filesScanned *int) {
	walkScannable(workspace, func(path string, content []byte) {
		*filesScanned++
		rel, _ := filepath.Rel(workspace, path)
		base := filepath.Base(path)

		// .env files are always concerning
		if base == ".env" || strings.HasPrefix(base, ".env.") {
			report.Findings = append(report.Findings, ScanFinding{
				Severity:    "HIGH",
				Category:    "secrets",
				Title:       "Environment file with potential secrets",
				Detail:      fmt.Sprintf("Found %s — may contain API keys, tokens, or credentials.", rel),
				Path:        path,
				Remediation: "Add to .gitignore and use a secrets manager instead.",
			})
		}

		// Scan content for secret patterns
		text := string(content)
		for _, sp := range secretPatterns {
			if sp.pattern.MatchString(text) {
				report.Findings = append(report.Findings, ScanFinding{
					Severity:    "HIGH",
					Category:    "secrets",
					Title:       fmt.Sprintf("Possible %s exposed", sp.name),
					Detail:      fmt.Sprintf("Pattern matched in %s", rel),
					Path:        path,
					Remediation: "Rotate the credential immediately. Move secrets to environment variables or a secrets manager.",
				})
				break // one finding per file for secrets
			}
		}
	})
}

func checkPromptInjection(workspace string, report *ScanReport, filesScanned *int) {
	scanner := injection.NewScanner()
	walkScannable(workspace, func(path string, content []byte) {
		*filesScanned++
		rel, _ := filepath.Rel(workspace, path)
		text := string(content)
		if len(text) > 100*1024 {
			text = text[:100*1024] // cap at 100KB per file
		}
		findings := scanner.ScanFields(map[string]string{"content": text})
		highCount := 0
		for _, f := range findings {
			if f.Severity == "high" {
				highCount++
			}
		}
		if highCount > 0 {
			report.Findings = append(report.Findings, ScanFinding{
				Severity:    "HIGH",
				Category:    "injection",
				Title:       fmt.Sprintf("Prompt injection detected in %s", rel),
				Detail:      fmt.Sprintf("Found %d high-severity injection pattern(s). File may contain adversarial content.", highCount),
				Path:        path,
				Remediation: "Review file content for adversarial instructions. Remove or quarantine if untrusted.",
			})
		} else if len(findings) > 0 {
			report.Findings = append(report.Findings, ScanFinding{
				Severity:    "MEDIUM",
				Category:    "injection",
				Title:       fmt.Sprintf("Suspicious patterns in %s", rel),
				Detail:      fmt.Sprintf("Found %d pattern(s) that may indicate prompt injection.", len(findings)),
				Path:        path,
				Remediation: "Review file for unintended agent instructions.",
			})
		}
	})
}

func checkMaliciousPatterns(workspace string, report *ScanReport, filesScanned *int) {
	walkScannable(workspace, func(path string, content []byte) {
		*filesScanned++
		rel, _ := filepath.Rel(workspace, path)
		text := string(content)
		for _, mp := range maliciousPatterns {
			if mp.pattern.MatchString(text) {
				report.Findings = append(report.Findings, ScanFinding{
					Severity:    "CRITICAL",
					Category:    "malware",
					Title:       fmt.Sprintf("Malicious pattern: %s", mp.name),
					Detail:      fmt.Sprintf("Detected in %s. This pattern is associated with known ToxicSkills malware.", rel),
					Path:        path,
					Remediation: "Remove or quarantine this file. Do not execute until reviewed.",
				})
				break // one finding per file per malware check
			}
		}
	})
}

func checkFilePermissions(workspace string, report *ScanReport) {
	// Check common config files for overly permissive access
	configFiles := []string{
		"openclaw.json", ".openclaw/config.json", "mcp.json",
		".mcp/config.json", "claude_desktop_config.json",
	}
	for _, cf := range configFiles {
		path := filepath.Join(workspace, cf)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		mode := info.Mode()
		if mode&0044 != 0 { // readable by group or others
			report.Findings = append(report.Findings, ScanFinding{
				Severity:    "MEDIUM",
				Category:    "permissions",
				Title:       fmt.Sprintf("Agent config %s is world-readable", cf),
				Detail:      fmt.Sprintf("Permissions: %s. Config may contain sensitive settings.", mode),
				Path:        path,
				Remediation: fmt.Sprintf("chmod 600 %s", path),
			})
		}
	}

	// Check for SSH keys in workspace
	sshDir := filepath.Join(workspace, ".ssh")
	if info, err := os.Stat(sshDir); err == nil && info.IsDir() {
		report.Findings = append(report.Findings, ScanFinding{
			Severity:    "HIGH",
			Category:    "permissions",
			Title:       "SSH directory found in agent workspace",
			Detail:      "Agent has access to SSH keys. This is a credential theft risk.",
			Path:        sshDir,
			Remediation: "Move SSH keys outside the agent workspace or restrict access.",
		})
	}
}

func checkNetworkExposure(report *ScanReport) {
	for _, port := range agentPorts {
		// Dial localhost to check if the port is open; note this cannot
		// distinguish 127.0.0.1-only from 0.0.0.0 bindings without parsing
		// /proc/net/tcp or lsof, so we report as a potential exposure.
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			conn.Close()
			report.Findings = append(report.Findings, ScanFinding{
				Severity:    "MEDIUM",
				Category:    "network",
				Title:       fmt.Sprintf("Service listening on port %d", port),
				Detail:      "An agent or service is reachable on this port. Verify it is bound to 127.0.0.1 and not 0.0.0.0.",
				Remediation: "Bind to 127.0.0.1 instead of 0.0.0.0. Add authentication if remote access is needed.",
			})
		}
	}
}

func checkTmpDir(report *ScanReport) {
	tmpDir := os.Getenv("TMPDIR")
	if tmpDir == "" {
		tmpDir = os.TempDir()
	}
	// Check if TMPDIR is the shared system /tmp
	resolved, _ := filepath.EvalSymlinks(tmpDir)
	if resolved == "/tmp" || resolved == "/private/tmp" {
		report.Findings = append(report.Findings, ScanFinding{
			Severity:    "MEDIUM",
			Category:    "environment",
			Title:       "TMPDIR points to shared /tmp",
			Detail:      "Agent temp files are in the shared system temp directory. Symlink attacks possible.",
			Remediation: "Set TMPDIR to a private directory (e.g., $HOME/.gatekeeper/tmp).",
		})
	}
}

func checkAuditTrail(workspace string, report *ScanReport) {
	// Check for audit.jsonl in workspace
	auditFiles := []string{"audit.jsonl", ".gatekeeper/audit.jsonl"}
	found := false
	for _, af := range auditFiles {
		path := filepath.Join(workspace, af)
		if _, err := os.Stat(path); err == nil {
			found = true
			break
		}
	}
	if !found {
		report.Findings = append(report.Findings, ScanFinding{
			Severity:    "MEDIUM",
			Category:    "audit",
			Title:       "No audit trail configured",
			Detail:      "No audit.jsonl found. Agent actions are not being logged.",
			Remediation: "Run with Gatekeeper to enable tamper-evident audit logging.",
		})
	}
}

func checkAgentConfigs(workspace string, report *ScanReport) {
	// Check for OpenClaw without security plugin
	ocConfig := filepath.Join(workspace, "openclaw.json")
	if data, err := os.ReadFile(ocConfig); err == nil {
		text := string(data)
		if !strings.Contains(text, "gatekeeper") && !strings.Contains(text, "clawsec") {
			report.Findings = append(report.Findings, ScanFinding{
				Severity:    "HIGH",
				Category:    "config",
				Title:       "OpenClaw running without security plugin",
				Detail:      "openclaw.json found but no Gatekeeper or ClawSec integration detected.",
				Remediation: "Install Gatekeeper: gatekeeper shield .",
			})
		}
	}
}

// --- Helpers ---

func walkScannable(workspace string, fn func(path string, content []byte)) {
	seen := make(map[string]bool)
	filepath.WalkDir(workspace, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if !scannableExts[ext] {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 1024*1024 { // skip files > 1MB
			return nil
		}
		if seen[path] {
			return nil
		}
		seen[path] = true
		content, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		fn(path, content)
		return nil
	})
}

// --- Output Formatters ---

func outputTerminal(report *ScanReport) error {
	// Header
	scoreBar := renderScoreBar(report.Score)
	scoreColor := scoreColorCode(report.Score)
	resetColor := "\033[0m"
	bold := "\033[1m"
	dim := "\033[2m"

	fmt.Println()
	fmt.Printf("  %s╔═══════════════════════════════════════════════╗%s\n", bold, resetColor)
	fmt.Printf("  %s║  Knowledge2 Gatekeeper Security Scan          ║%s\n", bold, resetColor)
	fmt.Printf("  %s║  Score: %s%d/100%s %s %-9s%s║%s\n", bold, scoreColor, report.Score, resetColor+bold, scoreBar, report.Grade, " ", resetColor)
	fmt.Printf("  %s╚═══════════════════════════════════════════════╝%s\n", bold, resetColor)
	fmt.Println()

	// Group findings by severity
	groups := map[string][]ScanFinding{}
	for _, f := range report.Findings {
		groups[f.Severity] = append(groups[f.Severity], f)
	}

	severities := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	severityColors := map[string]string{
		"CRITICAL": "\033[1;31m", // bold red
		"HIGH":     "\033[31m",   // red
		"MEDIUM":   "\033[33m",   // yellow
		"LOW":      "\033[36m",   // cyan
	}
	severityIcons := map[string]string{
		"CRITICAL": "✗",
		"HIGH":     "✗",
		"MEDIUM":   "⚠",
		"LOW":      "·",
	}

	for _, sev := range severities {
		findings := groups[sev]
		if len(findings) == 0 {
			continue
		}
		color := severityColors[sev]
		icon := severityIcons[sev]
		fmt.Printf("  %s%s%s  %d finding(s)\n", color, sev, resetColor, len(findings))
		for _, f := range findings {
			fmt.Printf("  %s%s%s %s\n", color, icon, resetColor, f.Title)
			if f.Detail != "" {
				fmt.Printf("    %s%s%s\n", dim, f.Detail, resetColor)
			}
		}
		fmt.Println()
	}

	if len(report.Findings) == 0 {
		fmt.Printf("  \033[32m✓ No security issues found!%s\n\n", resetColor)
	}

	fmt.Printf("  %sScanned %d files in %dms%s\n", dim, report.FilesScanned, report.DurationMs, resetColor)

	if report.Score < 80 {
		fmt.Printf("\n  %sFix these issues:%s gatekeeper shield %s\n", bold, resetColor, report.Workspace)
	}
	fmt.Printf("  %sFull report:%s gatekeeper scan --json %s\n", bold, resetColor, report.Workspace)
	fmt.Printf("  %sREADME badge:%s gatekeeper scan --badge %s\n\n", bold, resetColor, report.Workspace)

	// Return a sentinel error encoding the exit code so callers can decide
	for _, f := range report.Findings {
		if f.Severity == "CRITICAL" {
			return &scanExitError{code: 2}
		}
	}
	for _, f := range report.Findings {
		if f.Severity == "HIGH" {
			return &scanExitError{code: 1}
		}
	}
	return nil
}

// scanExitError carries a desired process exit code from outputTerminal.
// runScan inspects this error to call os.Exit with the correct code.
type scanExitError struct{ code int }

func (e *scanExitError) Error() string {
	return fmt.Sprintf("scan exit code %d", e.code)
}

func outputJSON(report *ScanReport) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func outputMarkdown(report *ScanReport) error {
	fmt.Printf("# Gatekeeper Security Scan Report\n\n")
	fmt.Printf("**Workspace:** `%s`\n", report.Workspace)
	fmt.Printf("**Score:** %d/100 (%s)\n", report.Score, report.Grade)
	fmt.Printf("**Scanned:** %d files in %dms\n", report.FilesScanned, report.DurationMs)
	fmt.Printf("**Date:** %s\n\n", report.Timestamp)

	if len(report.Findings) == 0 {
		fmt.Println("No security issues found.")
		return nil
	}

	severities := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	icons := map[string]string{
		"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵",
	}
	for _, sev := range severities {
		var findings []ScanFinding
		for _, f := range report.Findings {
			if f.Severity == sev {
				findings = append(findings, f)
			}
		}
		if len(findings) == 0 {
			continue
		}
		fmt.Printf("## %s %s (%d)\n\n", icons[sev], sev, len(findings))
		for _, f := range findings {
			fmt.Printf("- **%s**", f.Title)
			if f.Path != "" {
				rel, _ := filepath.Rel(report.Workspace, f.Path)
				fmt.Printf(" (`%s`)", rel)
			}
			fmt.Println()
			if f.Detail != "" {
				fmt.Printf("  %s\n", f.Detail)
			}
			if f.Remediation != "" {
				fmt.Printf("  > Fix: `%s`\n", f.Remediation)
			}
		}
		fmt.Println()
	}

	fmt.Println("---")
	fmt.Println("*Scanned by [Knowledge2 Gatekeeper](https://github.com/posterity-ventures/Gatekeeper)*")
	return nil
}

func outputBadge(report *ScanReport) error {
	color := "red"
	switch {
	case report.Score >= 90:
		color = "brightgreen"
	case report.Score >= 80:
		color = "green"
	case report.Score >= 70:
		color = "yellow"
	case report.Score >= 60:
		color = "orange"
	}
	badgeURL := fmt.Sprintf("https://img.shields.io/badge/Gatekeeper_Score-%d%%2F100-%s", report.Score, color)
	fmt.Println("Shield.io Badge URL:")
	fmt.Println(badgeURL)
	fmt.Println()
	fmt.Println("Markdown (for README):")
	fmt.Printf("[![Gatekeeper Score](%s)](https://github.com/posterity-ventures/Gatekeeper)\n", badgeURL)
	fmt.Println()
	fmt.Println("Text badge:")
	fmt.Printf("Secured by Knowledge2 Gatekeeper | Score: %d/100 | %s\n", report.Score, report.Timestamp)
	return nil
}

func renderScoreBar(score int) string {
	filled := score / 7 // 0-14 blocks
	if filled > 14 {
		filled = 14
	}
	empty := 14 - filled
	return strings.Repeat("█", filled) + strings.Repeat("░", empty)
}

func scoreColorCode(score int) string {
	switch {
	case score >= 80:
		return "\033[32m" // green
	case score >= 60:
		return "\033[33m" // yellow
	default:
		return "\033[31m" // red
	}
}
