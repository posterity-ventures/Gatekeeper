# Integrating Claude Code with Gatekeeper

Claude Code connects to Gatekeeper via MCP (Model Context Protocol) over HTTP transport. All tool calls made by Claude Code are routed through Gatekeeper's policy engine for evaluation and enforcement.

## Quickstart

### Step 1: Start Gatekeeper

```bash
gatekeeper run --agent claude-code --workspace /path/to/your/project
```

Gatekeeper starts and prints the MCP endpoint URL and setup command.

### Step 2: Register Gatekeeper as an MCP server

In a separate terminal:

```bash
claude mcp add --transport http gatekeeper http://127.0.0.1:<PORT>/mcp
```

Replace `<PORT>` with the port printed by Gatekeeper.

### Step 3: Use Claude Code normally

Start Claude Code as usual. Tool calls (shell commands, file reads/writes, network requests) are now routed through Gatekeeper's policy engine.

## Available Tools via MCP

When Claude Code connects to Gatekeeper's MCP endpoint, these tools are available:

| Tool | Description |
|------|-------------|
| `gk_shell_exec` | Execute shell commands in a sandboxed environment |
| `gk_fs_read` | Read files within the workspace |
| `gk_fs_write` | Write files within the workspace |
| `gk_net_fetch` | Make HTTP requests through the egress proxy |

## Approval Workflow

When Claude Code invokes a tool that Gatekeeper evaluates as `ASK`:

1. Gatekeeper pauses the action and returns a pending status to Claude Code
2. The pending approval appears in the Gatekeeper UI at `http://127.0.0.1:<PORT>/ui/`
3. You approve or deny in the UI
4. Claude Code receives the result and continues

Actions evaluated as `ALLOW` execute immediately. Actions evaluated as `DENY` are blocked and Claude Code receives an error.

## Using Profiles

Profiles let you control what Claude Code is allowed to do:

```bash
# Read-only mode — Claude Code can read but not write
gatekeeper run --agent claude-code --profile read-only --workspace /path/to/project

# Strict mode — everything requires approval
gatekeeper run --agent claude-code --profile strict --workspace /path/to/project

# Develop mode — common dev actions allowed, git push requires approval
gatekeeper run --agent claude-code --profile develop --workspace /path/to/project
```

## Server-Only Mode

You can also start Gatekeeper without specifying an agent:

```bash
gatekeeper run --workspace /path/to/project
```

Then register it with Claude Code manually at any time.

## Troubleshooting

**Claude Code can't connect to Gatekeeper**
- Verify Gatekeeper is running: `curl http://127.0.0.1:<PORT>/healthz`
- Verify the MCP server is registered: `claude mcp list`
- Remove and re-add if needed: `claude mcp remove gatekeeper && claude mcp add --transport http gatekeeper http://127.0.0.1:<PORT>/mcp`

**Actions are all being denied**
- Check which profile is active: `curl http://127.0.0.1:<PORT>/v1/profile`
- Check the policy rules: `curl http://127.0.0.1:<PORT>/v1/rulesets`
- Try a permissive profile: `--profile develop`

**Port conflicts**
- Use `--port 9090` to pick a specific port
- Or omit `--port` to let Gatekeeper auto-assign one
