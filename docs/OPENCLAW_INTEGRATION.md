# OpenClaw Integration (Gatekeeper Tools)

This guide shows how to route OpenClaw tool calls through Gatekeeper so that
policy decisions and execution happen inside the Gatekeeper sandbox runner.

## Overview

Gatekeeper provides the enforcement boundary. OpenClaw becomes a client that
submits tool requests to Gatekeeper via the MCP proxy. The core guarantees are:

- Policy decisions happen in Gatekeeper (ALLOW / ASK / DENY)
- Execution happens in the sandbox runner, not on the host
- Tokens can only satisfy ASK, never override DENY/BLOCKED

## Prerequisites

- Docker + Docker Compose
- OpenClaw installed locally or via the container profile
- Node 18+ (for the plugin build)

## Plugin

The OpenClaw plugin lives in `openclaw-plugin/`. It registers:

- `gk.shell.exec`
- `gk.fs.read`
- `gk.fs.write`
- `gk.net.fetch`

Build it (optional if OpenClaw can load TS directly):

```
cd openclaw-plugin
npm install
npm run build
```

## Mode A: Local OpenClaw + Docker Gatekeeper

### Fast path

Run first-time setup in one command:

```
scripts/gatekeeper_bootstrap.sh \
  --openclaw-config "${HOME}/.openclaw/openclaw.json" \
  --workspace-root "/path/to/your/project"
```

Then verify the whole Gatekeeper stack health:

```
scripts/gatekeeper_doctor.sh --openclaw-config "${HOME}/.openclaw/openclaw.json" --format json | jq
```

Legacy first-run wrapper is still available:

```
scripts/openclaw_first_run.sh \
  --config "${HOME}/.openclaw/openclaw.json" \
  --workspace-root "/path/to/your/project"
```

### 1) Start Gatekeeper with a workspace bind mount

```
export GK_WORKSPACE=/path/to/your/project
docker compose -f docker-compose.yml -f docker-compose.host.yml -f docker-compose.workspace.yml up -d --build
```

This mounts your project into the runner container at `/workspace`.

### 2) Apply hardening config (recommended)

Use the setup script to merge required plugin/tool policy into your OpenClaw
config:

```
scripts/openclaw_harden_setup.sh \
  --config "${HOME}/.openclaw/openclaw.json" \
  --workspace-root "${GK_WORKSPACE}"
```

The script enforces:

- `tools.deny` includes `group:openclaw`
- `tools.allow` includes `gk.shell.exec`, `gk.fs.read`, `gk.fs.write`, `gk.net.fetch`
- plugin entry `openclaw-plugin` with `mcpUrl`, `workspaceRoot`, `workspaceMount`

Then verify:

```
scripts/openclaw_harden_doctor.sh \
  --config "${HOME}/.openclaw/openclaw.json" \
  --require-mcp
```

### 3) Point OpenClaw at the hardened config

```
export OPENCLAW_CONFIG_PATH="${HOME}/.openclaw/openclaw.json"
```

### 4) Run a tool call

Example prompt to an OpenClaw agent:

```
List files using gk.shell.exec with argv ["ls","-la","/workspace"].
```

Approvals appear in the Gatekeeper UI at `http://localhost:3000`.

### Manual config fallback

If you prefer manual editing, start from `openclaw-config/local.json` and update
`workspaceRoot` to your project path.

### Test script

```
scripts/test_openclaw_first_run.sh
scripts/test_openclaw_local.sh
scripts/test_openclaw_hardening_local.sh
scripts/test_gatekeeper_bootstrap.sh
scripts/test_gatekeeper_doctor.sh
```

## Mode B: Fully Containerized

### 1) Start the stack with OpenClaw

```
export GK_WORKSPACE=/path/to/your/project
export OPENCLAW_IMAGE=alpine/openclaw:latest
docker compose --profile openclaw up -d --build
```

### 2) Config

`openclaw-config/docker.json` is mounted into the container and references:

- MCP URL: `http://mcp-server:8081/mcp`
- Workspace root: `/workspace`
- Plugin load path: `/app/openclaw-plugin`
- Plugin entry id: `openclaw-plugin`

### Test script

```
scripts/test_openclaw_docker.sh
```

### net.fetch approval E2E (CI-safe)

```
scripts/test_openclaw_netfetch_e2e.sh
```

## Security Notes

- Built-in OpenClaw tools are denied by default via `tools.deny: ["group:openclaw"]`.
- Gatekeeper remains the enforcement point and the sandbox runner is the backstop.
- For containerized mode, the OpenClaw container is isolated from `gk_runner_net`
  and `gk_egress_net`.

Security verification script:

```
scripts/test_openclaw_security.sh
```

## PR6 net.fetch production profile

Start with a narrow allowlist and expand only per destination/service:

- Policy allowlist:
  - domains: exact hosts only (no wildcard broadening)
  - methods: minimal set (typically `GET` first)
- Scoped approvals:
  - grant only for the exact destination/method needed
  - set `max_response_bytes` conservatively
  - keep short TTL and low `uses`

Stable rejection reasons to monitor and alert on:

- Policy rejections:
  - `net_fetch_invalid_url`
  - `net_fetch_invalid_scheme`
  - `net_fetch_blocked_host`
  - `net_fetch_domain_not_allowed`
  - `net_fetch_method_not_allowed`
- Approval scope validation:
  - `net_fetch_scope_tool_mismatch`
  - `net_fetch_scope_missing`
  - `net_fetch_scope_domain_not_allowed`
  - `net_fetch_scope_method_not_allowed`
  - `net_fetch_scope_invalid_limits`
- Request size guard:
  - `net_fetch_body_too_large`

## Remote Workspace Sync (Optional)

For remote/managed Gatekeeper instances, use the workspace sync API:

```
POST /v1/workspace/files
GET  /v1/workspace/files?path=...&session_id=...
DELETE /v1/workspace/files?path=...&session_id=...
```

These endpoints reuse Gatekeeper policy checks and enforce scoped tokens.

## Troubleshooting

- **No tools available**: Ensure OpenClaw is loading the plugin config.
- **Approval timeout**: Increase `approvalTimeoutSeconds` under plugin config.
- **Path errors**: `workspaceRoot` must match your local project root and
  `workspaceMount` must be `/workspace` (runner default).
