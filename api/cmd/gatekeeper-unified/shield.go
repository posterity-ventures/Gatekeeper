package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// runShield auto-detects the agent type and delegates to runAgent.
func runShield(args []string) error {
	// Parse shield-specific flags
	var workspace string
	var agent string
	var profile string
	var passthrough []string

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--agent":
			if i+1 < len(args) {
				agent = args[i+1]
				i++
			}
		case "--profile":
			if i+1 < len(args) {
				profile = args[i+1]
				i++
			}
		case "--help", "-h":
			printShieldUsage()
			return nil
		default:
			if !strings.HasPrefix(args[i], "-") && workspace == "" {
				workspace = args[i]
			} else {
				passthrough = append(passthrough, args[i])
			}
		}
	}

	if workspace == "" {
		workspace = "."
	}
	absWorkspace, err := filepath.Abs(workspace)
	if err != nil {
		return fmt.Errorf("resolve workspace: %w", err)
	}

	// Auto-detect agent type if not specified
	if agent == "" {
		agent = detectAgentType(absWorkspace)
		if agent == "" {
			return fmt.Errorf("could not detect agent type in %s\nUse --agent to specify (e.g., gatekeeper shield --agent openclaw .)", absWorkspace)
		}
		fmt.Printf("Auto-detected agent: %s\n", agent)
	}

	// Build args for runAgent
	runArgs := []string{"--agent", agent, "--workspace", absWorkspace}
	if profile != "" {
		runArgs = append(runArgs, "--profile", profile)
	}
	runArgs = append(runArgs, passthrough...)

	fmt.Println()
	fmt.Println("  ╔═══════════════════════════════════════════════╗")
	fmt.Println("  ║  Knowledge2 Gatekeeper Shield                 ║")
	fmt.Printf("  ║  Agent: %-39s║\n", agent)
	fmt.Printf("  ║  Workspace: %-35s║\n", truncPath(absWorkspace, 35))
	fmt.Println("  ╚═══════════════════════════════════════════════╝")
	fmt.Println()

	return runAgent(runArgs)
}

// detectAgentType examines the workspace to determine what agent framework is in use.
func detectAgentType(workspace string) string {
	// OpenClaw indicators
	openClawFiles := []string{
		"openclaw.json",
		".openclaw/config.json",
		".openclaw",
	}
	for _, f := range openClawFiles {
		if _, err := os.Stat(filepath.Join(workspace, f)); err == nil {
			return "openclaw"
		}
	}

	// Check package.json for OpenClaw dependency
	pkgJSON := filepath.Join(workspace, "package.json")
	if data, err := os.ReadFile(pkgJSON); err == nil {
		text := strings.ToLower(string(data))
		if strings.Contains(text, "openclaw") || strings.Contains(text, "moltbot") {
			return "openclaw"
		}
	}

	// Check for SKILL.md (OpenClaw skill format)
	if _, err := os.Stat(filepath.Join(workspace, "SKILL.md")); err == nil {
		return "openclaw"
	}

	return ""
}

func truncPath(path string, maxLen int) string {
	if len(path) <= maxLen {
		return path
	}
	return "..." + path[len(path)-maxLen+3:]
}

func printShieldUsage() {
	fmt.Println(`Usage: gatekeeper shield [options] [path]

Wrap an AI agent with Gatekeeper's security enforcement.
Auto-detects the agent type from workspace files.

Options:
  --agent <name>     Agent type (openclaw). Auto-detected if not set.
  --profile <name>   Security profile (strict, read-only, develop, etc.)
  -h, --help         Show this help

Examples:
  gatekeeper shield .                         # Auto-detect and shield
  gatekeeper shield --agent openclaw .        # Explicit agent type
  gatekeeper shield --profile strict .        # With security profile
  gatekeeper shield ~/projects/my-agent       # Specific workspace

First time? Run 'gatekeeper scan .' to see security findings first.`)
}
