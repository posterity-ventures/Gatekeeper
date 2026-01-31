# Gatekeeper MCP Proxy (PR5)

This document describes the PR5 MCP proxy: a small HTTP JSON-RPC service (`mcp-server`) that exposes a minimal tool surface to agents and forwards tool calls to Gatekeeper. The proxy is a protocol adapter and does not execute anything itself.

Gatekeeper remains the source of truth for policy decisions and enforcement. The sandbox runner remains the execution backstop.

PR5 intentionally keeps scope tight. It supports HTTP JSON-RPC only (no stdio transport), has no MCP-level authentication, uses polling for approvals (no SSE client), and does not implement `net.fetch`.

## What “tool-surface shaping” means

Gatekeeper already decides whether an action is allowed, requires approval, or is denied. Tool-surface shaping is an additional UX/agent-safety layer: the agent should not even see disruptive tools unless a human has granted them for the current session via a scoped token.

In PR5 the shaping rules are conservative:
- Always visible (baseline SAFE tools): `fs.read` and `shell.exec` constrained to `argv0=["ls"]`.
- Conditionally visible (DISRUPTIVE tools): `fs.write` and `fs.delete` appear only if the session has matching scoped tokens.
- Tokens are not embedded in tool listings. A token is returned only after approval via `approvals/wait`.

Tool-surface shaping is not security enforcement. It reduces accidental footguns and makes agent behavior more predictable. Security enforcement happens in Gatekeeper and the runner.

## Architecture and trust boundaries

The MCP proxy talks only to the Gatekeeper API. It never talks directly to the runner. The Gatekeeper API evaluates policy, may create an approval request, and if allowed executes via the sandbox runner.

The runner is on an internal network and additionally requires a shared-secret header from the API. Even if the MCP proxy were compromised, it cannot directly execute commands in the runner.

## MCP proxy interface

The MCP proxy exposes a single HTTP endpoint: `POST /mcp` on port 8081. Payloads are JSON-RPC 2.0.

It implements three methods:
- `tools/list` lists tools available for a given `session_id` and `agent_id` after shaping.
- `tools/call` maps a tool call into a Gatekeeper normalized action and submits it to Gatekeeper.
- `approvals/wait` polls Gatekeeper approval state until approved, denied, or timeout; if approved it returns `token_id`.

This is enough to support an end-to-end workflow where an agent can discover safe tools, attempt a disruptive action, receive an approval request, and then retry with a token once a human has approved.

## MCP methods

### `tools/list`

Lists tools available for a `session_id` after shaping.

Shaping rules:
- Always listed: `fs.read`, `shell.exec` (argv0=["ls"])
- Conditionally listed: `fs.write`, `fs.delete` only if scoped tokens exist for the session
- Never listed in PR5: `net.fetch`
- `token_id` is never returned in tool definitions

### `tools/call`

Maps tool call requests to Gatekeeper `/v1/actions/submit`. Token handling:
- If `token` is provided, it is passed to Gatekeeper (`X-GK-Token`).
- If no token and decision is `ASK`, returns `approval_required`.
- `DENY`/`BLOCKED` map to a JSON-RPC error code `-32001`.

### `approvals/wait`

Polls Gatekeeper approval status via `GET /v1/approvals/{id}` until:
- approved → returns `{status:"approved", token_id:"tok_..."}`
- denied → returns `{status:"denied"}`
- timeout → returns `{status:"timeout"}`

Polling uses exponential backoff (max ~2s). No SSE client is used in PR5.

## Gatekeeper API endpoints used by the MCP proxy (PR5)

- `POST /v1/actions/submit` to submit actions.
- `GET /v1/tokens/active?session_id=...` to shape the tool surface (scoped tokens only).
- `GET /v1/approvals/{id}` to implement approval polling.

## Running

Start the stack:

```
docker compose up --build
```

Endpoints:
- UI: `http://localhost:3000`
- Gatekeeper API: `http://localhost:8080`
- MCP proxy: `http://localhost:8081/mcp`

For a guided demo, run `scripts/demo_mcp.sh`. The demo lists tools, attempts a disruptive write (which triggers approval), prompts you to approve in the UI, waits for approval, retries the write with the token, and finally tries a blocked shell escape to show consistent denial.

For CI-style verification, run `scripts/test_mcp_integration.sh`. This must not require interactive UI steps; it should verify baseline `tools/list` and a deterministic denied/blocked call path. Existing hardening checks should continue to pass (`scripts/redteam_runner.sh`).

Note: approving in the UI executes the action immediately and consumes one token use. For the demo to succeed, approve with a **scoped** token and set `uses >= 2` so a token remains available for the subsequent MCP retry.

## Security notes

This system does not rely on “agent safety by prompt.” Enforcement happens in Gatekeeper and the runner.

Gatekeeper makes the decision (ALLOW / ASK / DENY/BLOCKED) and logs/audits it. Tokens can only satisfy ASK decisions; they never override DENY/BLOCKED. The runner enforces strict allowlists, escape-binary blocking, symlink-safe workspace filesystem, bounded decoding, and timeouts/output caps.

Runner exec endpoints require `X-Gatekeeper-Runner-Token`. In non-dev mode, default or missing secrets refuse startup (see `docs/SECURITY_POSTURE.md`).

PR5 does not implement MCP-level authentication; it assumes a trusted deployment boundary (self-hosted dev or internal network). Adding MCP auth is a future PR.

## Scripts

- `scripts/demo_mcp.sh`: interactive demo with manual approval
- `scripts/test_mcp_integration.sh`: CI-safe integration smoke test

## Appendix

Request/response examples are kept in a separate file to keep this document continuous:

- `docs/MCP_PROXY_EXAMPLES.jsonl`

## Roadmap

The next likely step is an “Anton incident suite”: a deterministic regression set of real destructive patterns (dotfiles, kubeconfig, package managers, shell escapes, credential paths) to keep policy and runner protections honest.

Optional later work includes MCP stdio transport, MCP-level auth, and rulepack OTA updates.
