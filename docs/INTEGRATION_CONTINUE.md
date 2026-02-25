# Integrating Continue with Gatekeeper

Continue (VS Code / JetBrains extension) connects to Gatekeeper via MCP over HTTP. All tool calls are routed through Gatekeeper's policy engine.

## Quickstart

### Step 1: Start Gatekeeper

```bash
gatekeeper run --agent continue --workspace /path/to/your/project
```

Gatekeeper prints the MCP endpoint and config snippet.

### Step 2: Add Gatekeeper to Continue's config

Open `~/.continue/config.json` and add Gatekeeper under `mcpServers`:

```json
{
  "mcpServers": [
    {
      "name": "gatekeeper",
      "transport": {
        "type": "http",
        "url": "http://127.0.0.1:<PORT>/mcp"
      }
    }
  ]
}
```

Replace `<PORT>` with the port printed by Gatekeeper.

### Step 3: Restart Continue

Restart the Continue extension or reload your IDE.

## Approval Workflow

When Continue invokes a tool that requires approval:

1. The action is paused by Gatekeeper
2. Open the approval UI at `http://127.0.0.1:<PORT>/ui/`
3. Approve or deny the action
4. Continue receives the result

## Using Profiles

```bash
# Read-only mode
gatekeeper run --agent continue --profile read-only --workspace /path/to/project

# Develop mode — common actions allowed, risky ones need approval
gatekeeper run --agent continue --profile develop --workspace /path/to/project
```

## Troubleshooting

**Continue doesn't see Gatekeeper tools**
- Verify `~/.continue/config.json` is valid JSON
- Restart the IDE after changing the config
- Check Gatekeeper is running: `curl http://127.0.0.1:<PORT>/healthz`

**Connection refused errors**
- Verify the port matches what Gatekeeper printed at startup
- Ensure Gatekeeper is still running (check the terminal)
