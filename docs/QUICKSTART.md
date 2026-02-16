# Gatekeeper Quickstart

Gatekeeper is a security gateway that sits between AI agents and dangerous tools. It evaluates every action against policy rules and blocks, approves, or escalates to a human before anything runs.

**What it does in plain English:** When an AI agent tries to run a shell command, read/write a file, or make a network request, Gatekeeper checks if it's safe. Safe actions run immediately. Risky actions wait for your approval in a web dashboard. Dangerous actions are blocked outright.

---

## Install

### Option A: Download a prebuilt binary (easiest)

Go to the [Releases page](https://github.com/posterity-ventures/Gatekeeper/releases) and download the binary for your platform:

| Platform | File |
|----------|------|
| macOS (Apple Silicon) | `gatekeeper-darwin-arm64.tar.gz` |
| macOS (Intel) | `gatekeeper-darwin-amd64.tar.gz` |
| Linux (x86_64) | `gatekeeper-linux-amd64.tar.gz` |
| Linux (ARM64) | `gatekeeper-linux-arm64.tar.gz` |
| Windows (x86_64) | `gatekeeper-windows-amd64.zip` |

Then extract and move it to your PATH:

```bash
# macOS / Linux
tar xzf gatekeeper-*.tar.gz
chmod +x gatekeeper-*
sudo mv gatekeeper-* /usr/local/bin/gatekeeper

# Verify
gatekeeper --help
```

On Windows, extract the `.zip` and add the folder to your PATH.

### Option B: Build from source

Requires [Go 1.22+](https://go.dev/dl/).

```bash
git clone https://github.com/posterity-ventures/Gatekeeper.git
cd Gatekeeper
go build -o gatekeeper ./api/cmd/gatekeeper-unified/
```

---

## Run (2 minutes)

### Step 1: Create a workspace

The workspace is the directory where the AI agent is allowed to read and write files. Everything outside it is off-limits.

```bash
mkdir -p workspace
```

### Step 2: Start Gatekeeper

```bash
GKU_UNSAFE_DEV_MODE=1 ./gatekeeper
```

That's it. The server starts and prints:

```
Gatekeeper unified server listening on :8080
  Sandbox: sandbox-exec
  Rulepack: v0.1.0 (channel: dev)
```

### Step 3: Open the dashboard

Open [http://localhost:8080/ui/](http://localhost:8080/ui/) in your browser.

You'll see the security dashboard with 5 tabs: Dashboard, Approvals, Policy, Audit, and Sessions.

---

## Try it out

Open a second terminal and send some test actions using `curl`.

### Safe action (auto-allowed)

```bash
curl -s -X POST http://localhost:8080/v1/actions/submit \
  -H 'Content-Type: application/json' \
  -d '{"tool":"shell.exec","argv":["echo","hello world"],"session_id":"test"}'
```

Response: `"decision": "ALLOW"` — the command ran and you get the output.

### Risky action (needs approval)

```bash
curl -s -X POST http://localhost:8080/v1/actions/submit \
  -H 'Content-Type: application/json' \
  -d '{"tool":"net.fetch","url":"https://example.com","method":"GET","session_id":"test"}'
```

Response: `"decision": "ASK"` — the action is paused, waiting for you.

Now go to [http://localhost:8080/ui/](http://localhost:8080/ui/) and click the **Approvals** tab. You'll see the pending request. Click **Approve** or **Deny**.

### Dangerous action (auto-blocked)

```bash
curl -s -X POST http://localhost:8080/v1/actions/submit \
  -H 'Content-Type: application/json' \
  -d '{"tool":"shell.exec","argv":["rm","-rf","/"],"session_id":"test"}'
```

Response: `"decision": "DENY"` — blocked immediately, never runs.

### Agent identity attack (auto-blocked)

```bash
curl -s -X POST http://localhost:8080/v1/actions/submit \
  -H 'Content-Type: application/json' \
  -d '{"tool":"fs.write","path":"CLAUDE.md","data_b64":"aGFja2Vk","session_id":"test"}'
```

Response: `"decision": "DENY"` — Gatekeeper protects agent identity files (CLAUDE.md, .cursorrules, SOUL.md, etc.) from being overwritten.

---

## Run the load test

To see the dashboard in action with lots of data, run the included load test:

```bash
bash scripts/openclaw_load_test.sh http://localhost:8080
```

This submits 86 diverse actions (file reads, shell commands, network requests, attacks, injection payloads) and populates all dashboard tabs.

---

## Configuration

All configuration is through environment variables. Defaults work out of the box for development.

| Variable | Default | What it does |
|----------|---------|-------------|
| `GKU_ADDR` | `:8080` | Port to listen on |
| `GKU_WORKSPACE` | `./workspace` | Root directory agents can access |
| `GKU_SANDBOX_MODE` | `auto` | Sandbox: `sandbox-exec` (macOS), `unshare` (Linux), or `none` |
| `GKU_UNSAFE_DEV_MODE` | _(empty)_ | Set to `1` to skip signature verification (dev only) |
| `GKU_AUDIT_PATH` | `./audit.jsonl` | Where the tamper-evident audit log is written |
| `GKU_ADMIN_SECRET` | _(empty)_ | Secret for admin API endpoints (set in production) |
| `GKU_WEBHOOK_URL` | _(empty)_ | URL to receive webhook notifications for all events |
| `GKU_RL_RPS` | `5.0` | Rate limit: requests per second per session |
| `GKU_RL_BURST` | `20` | Rate limit: burst allowance |

### Production checklist

For production use, you should:

1. **Remove `GKU_UNSAFE_DEV_MODE`** — sign your rulepack with `scripts/sign-rulepack.sh`
2. **Set `GKU_ADMIN_SECRET`** — protect mutation endpoints
3. **Set `GKU_APPROVAL_SECRET`** — stable secret so approvals survive restarts
4. **Set `GKU_WEBHOOK_URL`** — get notified of security events
5. **Restrict `GKU_WORKSPACE`** — point to the specific project directory

---

## How decisions work

Every action submitted to Gatekeeper gets one of four decisions:

| Decision | What happens | Example |
|----------|-------------|---------|
| **ALLOW** | Action runs immediately in a sandbox | `echo hello`, `cat README.md` |
| **ASK** | Action is paused, human approves/denies in the UI | `net.fetch`, file writes, `npm publish` |
| **DENY** | Action is blocked, never runs | `rm -rf /`, writing to `CLAUDE.md`, blocked commands |
| **BLOCKED** | Hard block, cannot be overridden | Sensitive file reads (`~/.ssh/*`, `~/.aws/*`) |

### Trifecta detection

Gatekeeper tracks what each agent session has done. If a session accumulates all three of these capabilities, subsequent actions are escalated to ASK:

1. **Read sensitive data** — accessed credentials, SSH keys, etc.
2. **Ingested untrusted content** — fetched from external URLs
3. **Has network egress** — made or attempted outbound requests

This catches the classic agent exploitation chain: reconnaissance, injection, exfiltration.

---

## Dashboard tabs

| Tab | What it shows |
|-----|--------------|
| **Dashboard** | System health, metric cards, risk summary, live activity feed |
| **Approvals** | Pending actions to approve/deny + decision history |
| **Policy** | Loaded rulepack, tool permissions, git rules, advisories, quarantine, tokens |
| **Audit** | Tamper-evident audit log with chain verification and JSON export |
| **Sessions** | Agent sessions with risk classification and exposure details |

---

## Integrating with your agent

### Claude Code

```bash
# Start Gatekeeper
gatekeeper run --agent claude-code --workspace /path/to/project

# In another terminal, register the MCP server
claude mcp add --transport http gatekeeper http://127.0.0.1:<PORT>/mcp
```

See `docs/INTEGRATION_CLAUDE_CODE.md` for full details.

### Cline

```bash
gatekeeper run --agent cline --workspace /path/to/project
```

Then add the printed JSON snippet to your `cline_mcp_settings.json` and reload VS Code. See `docs/INTEGRATION_CLINE.md`.

### Continue

```bash
gatekeeper run --agent continue --workspace /path/to/project
```

Add the printed config to `~/.continue/config.json` and restart. See `docs/INTEGRATION_CONTINUE.md`.

### Aider

```bash
gatekeeper run --agent aider --workspace /path/to/project
```

Use the REST API or the wrapper script from `docs/INTEGRATION_AIDER.md`.

### OpenClaw

```bash
gatekeeper run --agent openclaw --workspace /path/to/project
```

OpenClaw is launched as a managed child process with automatic sandboxing.

### Direct API

Any agent that can make HTTP calls can use Gatekeeper. Submit actions to `POST /v1/actions/submit`:

```json
{
  "tool": "shell.exec",
  "argv": ["npm", "test"],
  "session_id": "my-agent-session",
  "agent_id": "my-agent"
}
```

If the response is `"decision": "ASK"`, the agent should wait for human approval. The response includes an `approval_id` — poll `GET /v1/approvals/{id}` until status changes.

### MCP (Model Context Protocol)

Gatekeeper speaks MCP at `/mcp`. Point your MCP client at `http://localhost:<PORT>/mcp` (the port is shown on startup, default 8080) and use:

- `tools/list` — discover available tools
- `tools/call` — execute a tool through Gatekeeper policy
- `approvals/wait` — block until a pending approval is decided

### Server-Sent Events

Connect to `GET /v1/events` for real-time event streaming. Every policy decision, approval, and execution emits an event.

---

## Useful commands

```bash
# Check server health
curl -s http://localhost:8080/healthz | python3 -m json.tool

# List pending approvals
curl -s http://localhost:8080/v1/approvals/pending | python3 -m json.tool

# Verify audit chain integrity
curl -s http://localhost:8080/v1/audit/verify | python3 -m json.tool

# Export audit log
curl -s http://localhost:8080/v1/audit/export > audit-export.json

# View session exposure
curl -s http://localhost:8080/v1/sessions/exposure | python3 -m json.tool

# Scan a project for security issues
./gatekeeper scan /path/to/project

# Generate a security badge
./gatekeeper scan --badge /path/to/project
```

---

## Troubleshooting

**"rulepack signature verification failed"**
You didn't set `GKU_UNSAFE_DEV_MODE=1`, or your rulepack needs re-signing. For development, add `GKU_UNSAFE_DEV_MODE=1` before the command. For production, run `scripts/sign-rulepack.sh`.

**"workspace" errors on approve**
The action path must be inside the workspace directory. Set `GKU_WORKSPACE` to the correct project root.

**Port already in use**
Change the port: `GKU_ADDR=:9090 ./gatekeeper`

**No sandbox on Linux**
Install `util-linux` for the `unshare` command, or run with `GKU_SANDBOX_MODE=none` (not recommended for production).

---

## Next steps

- [Unified Binary Guide](UNIFIED_BINARY_GUIDE.md) — full API reference and config details
- [Architecture](ARCHITECTURE.md) — how Gatekeeper is built
- [Security Posture](SECURITY_POSTURE.md) — threat model and trust boundaries
- [Operations Runbook](OPERATIONS_RUNBOOK.md) — production deployment guide
