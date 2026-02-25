# Integrating Cline with Gatekeeper

Cline (VS Code extension) connects to Gatekeeper via MCP over HTTP. All tool calls are evaluated by Gatekeeper's policy engine before execution.

## Quickstart

### Step 1: Start Gatekeeper

```bash
gatekeeper run --agent cline --workspace /path/to/your/project
```

Gatekeeper prints the MCP endpoint and the JSON config snippet you need.

### Step 2: Add Gatekeeper to Cline's MCP settings

Open `cline_mcp_settings.json` and add the Gatekeeper server:

```json
{
  "mcpServers": {
    "gatekeeper": {
      "url": "http://127.0.0.1:<PORT>/mcp"
    }
  }
}
```

Replace `<PORT>` with the port printed by Gatekeeper.

### Config file locations

| OS | Path |
|----|------|
| macOS | `~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |
| Linux | `~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |
| Windows | `%APPDATA%\Code\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json` |

### Step 3: Reload Cline

Reload the VS Code window (`Cmd+Shift+P` > "Developer: Reload Window") or restart VS Code.

## Approval Workflow

When Cline invokes a tool that requires approval:

1. The action is paused by Gatekeeper
2. Open the approval UI at `http://127.0.0.1:<PORT>/ui/` and click the **Approvals** tab
3. Approve or deny the action
4. Cline receives the result and continues

## Using Profiles

```bash
# Read-only mode
gatekeeper run --agent cline --profile read-only --workspace /path/to/project

# Strict mode
gatekeeper run --agent cline --profile strict --workspace /path/to/project
```

## Troubleshooting

**Cline doesn't see Gatekeeper tools**
- Verify the `cline_mcp_settings.json` path is correct for your OS
- Verify the JSON is valid (no trailing commas)
- Reload VS Code after changing the config
- Check Gatekeeper is running: `curl http://127.0.0.1:<PORT>/healthz`

**Actions timeout**
- Check the Gatekeeper approval UI for pending approvals
- Increase the approval timeout if needed
