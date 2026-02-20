package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RunConfig holds the parsed flags for `gatekeeper run`.
type RunConfig struct {
	Agent     string
	Profile   string
	Workspace string
	PluginDir string
	Port      int
}

// supportedAgents lists all recognized agent names.
var supportedAgents = map[string]bool{
	"openclaw":    true,
	"claude-code": true,
	"cline":       true,
	"aider":       true,
	"continue":    true,
}

// agentCategory returns the connection category for a given agent.
// "managed" agents are launched as child processes, "mcp" agents connect via
// MCP transport, and "rest" agents use the REST API directly.
// Unknown or empty agent names default to "mcp".
func agentCategory(agent string) string {
	switch agent {
	case "openclaw":
		return "managed"
	case "claude-code", "cline", "continue":
		return "mcp"
	case "aider":
		return "rest"
	default:
		return "mcp"
	}
}

func parseRunArgs(args []string) (RunConfig, error) {
	rc := RunConfig{
		Workspace: ".",
		PluginDir: "",
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--agent":
			if i+1 >= len(args) {
				return rc, fmt.Errorf("--agent requires a value")
			}
			i++
			rc.Agent = args[i]
		case "--profile":
			if i+1 >= len(args) {
				return rc, fmt.Errorf("--profile requires a value")
			}
			i++
			rc.Profile = args[i]
		case "--workspace":
			if i+1 >= len(args) {
				return rc, fmt.Errorf("--workspace requires a value")
			}
			i++
			rc.Workspace = args[i]
		case "--plugin-dir":
			if i+1 >= len(args) {
				return rc, fmt.Errorf("--plugin-dir requires a value")
			}
			i++
			rc.PluginDir = args[i]
		case "--port":
			if i+1 >= len(args) {
				return rc, fmt.Errorf("--port requires a value")
			}
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil {
				return rc, fmt.Errorf("--port must be a number: %w", err)
			}
			rc.Port = v
		default:
			if !strings.HasPrefix(args[i], "-") && rc.Workspace == "." {
				rc.Workspace = args[i]
			} else {
				return rc, fmt.Errorf("unknown flag: %s", args[i])
			}
		}
	}
	if rc.Agent != "" && !supportedAgents[rc.Agent] {
		names := make([]string, 0, len(supportedAgents))
		for k := range supportedAgents {
			names = append(names, k)
		}
		sort.Strings(names)
		return rc, fmt.Errorf("unsupported agent %q (supported: %s)", rc.Agent, strings.Join(names, ", "))
	}
	return rc, nil
}

func checkPrereqs(rc RunConfig) error {
	// Check node >= 18
	out, err := exec.Command("node", "--version").Output()
	if err != nil {
		return fmt.Errorf("node not found in PATH.\n  Install it: https://nodejs.org/")
	}
	version := strings.TrimSpace(strings.TrimPrefix(string(out), "v"))
	parts := strings.SplitN(version, ".", 3)
	if len(parts) >= 1 {
		major, err := strconv.Atoi(parts[0])
		if err != nil {
			return fmt.Errorf("cannot parse node version %q", version)
		}
		if major < 18 {
			return fmt.Errorf("node >= 18 required, found v%s", version)
		}
	}

	// Check openclaw is installed
	if _, err := exec.LookPath("openclaw"); err != nil {
		return fmt.Errorf("openclaw not found in PATH.\n  Install it: npm install -g openclaw\n  Docs: https://docs.openclaw.ai/cli")
	}

	// Check plugin dir exists
	pluginDir := rc.PluginDir
	if pluginDir == "" {
		pluginDir = "openclaw-plugin"
	}
	if _, err := os.Stat(pluginDir); os.IsNotExist(err) {
		return fmt.Errorf("plugin directory not found: %s", pluginDir)
	}
	return nil
}

func ensurePluginBuilt(pluginDir string) error {
	distIndex := filepath.Join(pluginDir, "dist", "index.js")
	if _, err := os.Stat(distIndex); err == nil {
		return nil // already built
	}

	log.Printf("Building OpenClaw plugin in %s ...", pluginDir)
	install := exec.Command("npm", "install")
	install.Dir = pluginDir
	install.Stdout = os.Stderr
	install.Stderr = os.Stderr
	if err := install.Run(); err != nil {
		return fmt.Errorf("npm install failed in %s: %w", pluginDir, err)
	}

	build := exec.Command("npm", "run", "build")
	build.Dir = pluginDir
	build.Stdout = os.Stderr
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		return fmt.Errorf("npm run build failed in %s: %w", pluginDir, err)
	}

	if _, err := os.Stat(distIndex); err != nil {
		return fmt.Errorf("plugin build succeeded but %s not found", distIndex)
	}
	log.Printf("Plugin built successfully.")
	return nil
}

// prepareOpenClawEnv creates a temporary directory with an openclaw.json config file.
// Returns the temp dir path, a cleanup function, and any error.
func prepareOpenClawEnv(gkPort int, workspace, pluginDir string) (string, func(), error) {
	absWorkspace, err := filepath.Abs(workspace)
	if err != nil {
		return "", nil, fmt.Errorf("resolve workspace path: %w", err)
	}
	absPluginDir, err := filepath.Abs(pluginDir)
	if err != nil {
		return "", nil, fmt.Errorf("resolve plugin path: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "gatekeeper-openclaw-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp dir: %w", err)
	}
	// Resolve symlinks so macOS sandbox-exec sees the real path
	// (e.g. /var -> /private/var)
	if real, err := filepath.EvalSymlinks(tmpDir); err == nil {
		tmpDir = real
	}
	cleanup := func() {
		os.RemoveAll(tmpDir)
	}

	// Generate a random token for the OpenClaw gateway
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", nil, fmt.Errorf("generate gateway token: %w", err)
	}
	gwToken := hex.EncodeToString(tokenBytes)

	config := map[string]any{
		"gateway": map[string]any{
			"mode": "local",
			"auth": map[string]any{
				"token": gwToken,
			},
		},
		"plugins": map[string]any{
			"load": map[string]any{
				"paths": []string{absPluginDir},
			},
			"entries": map[string]any{
				"openclaw-plugin": map[string]any{
					"enabled": true,
					"config": map[string]any{
						"mcpUrl":                  fmt.Sprintf("http://127.0.0.1:%d/mcp", gkPort),
						"workspaceRoot":           absWorkspace,
						"workspaceMount":          absWorkspace,
						"approvalTimeoutSeconds":  "60",
					},
				},
			},
		},
		"tools": map[string]any{
			"deny":  []string{"group:openclaw"},
			"allow": []string{"gk_shell_exec", "gk_fs_read", "gk_fs_write", "gk_net_fetch"},
		},
	}

	configJSON, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("marshal config: %w", err)
	}

	configPath := filepath.Join(tmpDir, "openclaw.json")
	if err := os.WriteFile(configPath, configJSON, 0644); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("write config: %w", err)
	}

	return tmpDir, cleanup, nil
}

// startEmbeddedServer starts a Gatekeeper HTTP server on 127.0.0.1:0 (OS-assigned port).
// cfg.Addr is passed through for server configuration but the listen port is always
// auto-assigned. Returns the actual port, a shutdown function, and any error.
func startEmbeddedServer(cfg Config) (int, func(), error) {
	server, handler, err := buildServer(cfg)
	if err != nil {
		return 0, nil, fmt.Errorf("build server: %w", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, fmt.Errorf("listen: %w", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port

	httpServer := &http.Server{Handler: handler}
	go func() {
		if err := httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("embedded server error: %v", err)
		}
	}()

	shutdown := func() {
		if server.stopIntegrity != nil {
			server.stopIntegrity()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			log.Printf("server shutdown error: %v", err)
		}
	}

	return port, shutdown, nil
}

func waitHealthy(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	url := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	client := &http.Client{Timeout: 1 * time.Second}
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("server at port %d did not become healthy within %s", port, timeout)
}

func launchOpenClaw(ctx context.Context, rc RunConfig, tmpDir string, gkPort int) (int, error) {
	binary, err := exec.LookPath("openclaw")
	if err != nil {
		return 1, fmt.Errorf("openclaw not in PATH: %w", err)
	}

	cmd := buildAgentSandboxCmd(binary, rc.Workspace, tmpDir, gkPort, "gateway", "--allow-unconfigured")
	// Create a tmp subdirectory within the sandbox-allowed tmpDir
	agentTmpDir := filepath.Join(tmpDir, "tmp")
	os.MkdirAll(agentTmpDir, 0755)

	env := append(os.Environ(),
		"OPENCLAW_HOME="+tmpDir,
		"OPENCLAW_CONFIG_PATH="+filepath.Join(tmpDir, "openclaw.json"),
		"TMPDIR="+agentTmpDir,
	)
	// Forward API keys to the sandboxed process if set
	for _, key := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// Use a process group so we can signal the child tree
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("start openclaw: %w", err)
	}

	// Wait for context cancellation or process exit
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case <-ctx.Done():
		// Send SIGINT to the process group
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
		}
		select {
		case err := <-done:
			if err != nil {
				if exitErr, ok := err.(*exec.ExitError); ok {
					return exitErr.ExitCode(), nil
				}
				return 1, err
			}
			return 0, nil
		case <-time.After(5 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			return 1, fmt.Errorf("openclaw did not exit after SIGINT")
		}
	case err := <-done:
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				return exitErr.ExitCode(), nil
			}
			return 1, err
		}
		return 0, nil
	}
}

// waitForSignal blocks until SIGINT or SIGTERM is received.
func waitForSignal() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	<-sigCh
	log.Printf("Received signal, shutting down...")
}

// printMCPInstructions prints agent-specific MCP configuration instructions.
func printMCPInstructions(agent string, port int) {
	switch agent {
	case "claude-code":
		fmt.Fprintf(os.Stderr, `
╔══════════════════════════════════════════════════════════════╗
║  Connect Claude Code to Gatekeeper                         ║
╚══════════════════════════════════════════════════════════════╝

Run this command in another terminal:

  claude mcp add --transport http gatekeeper http://127.0.0.1:%d/mcp

Then start Claude Code normally. All tool calls will be routed
through Gatekeeper's policy engine.

Approval UI: http://127.0.0.1:%d/ui/
Press Ctrl+C to stop.
`, port, port)

	case "cline":
		fmt.Fprintf(os.Stderr, `
╔══════════════════════════════════════════════════════════════╗
║  Connect Cline to Gatekeeper                               ║
╚══════════════════════════════════════════════════════════════╝

Add this to your cline_mcp_settings.json:

  {
    "mcpServers": {
      "gatekeeper": {
        "url": "http://127.0.0.1:%d/mcp"
      }
    }
  }

Config locations:
  macOS:   ~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json
  Linux:   ~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json
  Windows: %%APPDATA%%\Code\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json

Then reload the Cline extension in VS Code.

Approval UI: http://127.0.0.1:%d/ui/
Press Ctrl+C to stop.
`, port, port)

	case "continue":
		fmt.Fprintf(os.Stderr, `
╔══════════════════════════════════════════════════════════════╗
║  Connect Continue to Gatekeeper                            ║
╚══════════════════════════════════════════════════════════════╝

Add this to your ~/.continue/config.json under "mcpServers":

  {
    "mcpServers": [
      {
        "name": "gatekeeper",
        "transport": {
          "type": "http",
          "url": "http://127.0.0.1:%d/mcp"
        }
      }
    ]
  }

Then restart the Continue extension.

Approval UI: http://127.0.0.1:%d/ui/
Press Ctrl+C to stop.
`, port, port)

	default:
		fmt.Fprintf(os.Stderr, `
Gatekeeper MCP endpoint: http://127.0.0.1:%d/mcp
Approval UI:             http://127.0.0.1:%d/ui/

Point your MCP-compatible agent at the endpoint above.
Press Ctrl+C to stop.
`, port, port)
	}
}

// printRESTInstructions prints REST API usage instructions for agents
// that don't support MCP (currently: aider).
func printRESTInstructions(agent string, port int) {
	title := fmt.Sprintf("Connect %s to Gatekeeper via REST API", agent)
	const boxWidth = 60
	pad := boxWidth - len(title)
	if pad < 0 {
		pad = 0
	}
	fmt.Fprintf(os.Stderr, "\n╔══════════════════════════════════════════════════════════════╗\n║  %s%s║\n╚══════════════════════════════════════════════════════════════╝\n", title, strings.Repeat(" ", pad))
	fmt.Fprintf(os.Stderr, `
Submit actions to the REST API:

  curl -X POST http://127.0.0.1:%d/v1/actions/submit \
    -H 'Content-Type: application/json' \
    -d '{"tool":"shell.exec","argv":["ls","-la"],"session_id":"my-session"}'

Check pending approvals:

  curl http://127.0.0.1:%d/v1/approvals/pending

See docs/INTEGRATION_AIDER.md for a wrapper script example.

Approval UI: http://127.0.0.1:%d/ui/
Press Ctrl+C to stop.
`, port, port, port)
}

// runManagedAgent runs the OpenClaw agent as a managed child process.
func runManagedAgent(rc RunConfig, gkPort int) error {
	if rc.PluginDir == "" {
		rc.PluginDir = "openclaw-plugin"
	}

	if err := checkPrereqs(rc); err != nil {
		return err
	}

	if err := ensurePluginBuilt(rc.PluginDir); err != nil {
		return err
	}

	tmpDir, cleanup, err := prepareOpenClawEnv(gkPort, rc.Workspace, rc.PluginDir)
	if err != nil {
		return err
	}
	defer cleanup()

	log.Printf("Launching OpenClaw (workspace: %s)...", rc.Workspace)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			log.Printf("Received signal, shutting down...")
			cancel()
		case <-ctx.Done():
		}
	}()

	exitCode, err := launchOpenClaw(ctx, rc, tmpDir, gkPort)
	if err != nil {
		return fmt.Errorf("openclaw exited with error: %w", err)
	}
	if exitCode != 0 {
		return fmt.Errorf("openclaw exited with code %d", exitCode)
	}
	return nil
}

func runAgent(args []string) error {
	rc, err := parseRunArgs(args)
	if err != nil {
		return err
	}

	// Resolve workspace to absolute path (and follow symlinks for sandbox-exec)
	absWorkspace, err := filepath.Abs(rc.Workspace)
	if err != nil {
		return fmt.Errorf("resolve workspace: %w", err)
	}
	if real, err := filepath.EvalSymlinks(absWorkspace); err == nil {
		absWorkspace = real
	}
	rc.Workspace = absWorkspace

	// Build embedded server config
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	cfg := Config{
		Addr:            fmt.Sprintf("127.0.0.1:%d", rc.Port),
		RulepackDir:     "./rulepacks/default",
		PubKeyPath:      "./rulepacks/dev-pubkey/public.pem",
		AuditPath:       filepath.Join(os.TempDir(), fmt.Sprintf("gatekeeper-audit-%d.jsonl", os.Getpid())),
		Workspace:       rc.Workspace,
		ApprovalSecret:  hex.EncodeToString(secret),
		SandboxMode:     "auto",
		UnsafeDevMode:   false,
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    50.0,
		RateLimitBurst:  100,
		ProfileName:     rc.Profile,
	}

	log.Printf("Starting embedded Gatekeeper server...")
	gkPort, shutdown, err := startEmbeddedServer(cfg)
	if err != nil {
		return fmt.Errorf("start embedded server: %w", err)
	}
	defer shutdown()

	log.Printf("Gatekeeper listening on http://127.0.0.1:%d", gkPort)
	log.Printf("  Approval UI: http://127.0.0.1:%d/ui/", gkPort)

	if err := waitHealthy(gkPort, 5*time.Second); err != nil {
		return err
	}

	// Server-only mode when no --agent specified
	if rc.Agent == "" {
		log.Printf("Server-only mode. Connect any agent to http://127.0.0.1:%d/mcp or http://127.0.0.1:%d/v1/", gkPort, gkPort)
		log.Printf("  Approval UI: http://127.0.0.1:%d/ui/", gkPort)
		waitForSignal()
		return nil
	}

	// Dispatch based on agent category
	category := agentCategory(rc.Agent)
	switch category {
	case "managed":
		return runManagedAgent(rc, gkPort)
	case "mcp":
		printMCPInstructions(rc.Agent, gkPort)
		waitForSignal()
		return nil
	case "rest":
		printRESTInstructions(rc.Agent, gkPort)
		waitForSignal()
		return nil
	default:
		return fmt.Errorf("internal error: unknown agent category %q for agent %q", category, rc.Agent)
	}
}
