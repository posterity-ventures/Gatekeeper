# Gatekeeper MCP Proxy (PR6)

This document describes the PR6 MCP proxy: an HTTP JSON-RPC service (`mcp-server`) that exposes a minimal, policy-shaped tool surface and forwards tool calls to Gatekeeper.

Gatekeeper remains the source of truth for policy decisions and enforcement. The sandbox runner remains the execution backstop.

PR6 scope:
- Transport: HTTP JSON-RPC only (`POST /mcp`)
- MCP auth: out of scope
- SSE client: out of scope (use polling via `approvals/wait`)
- `net.fetch`: in scope, enforced by Gatekeeper policy and scoped approval tokens
- Default rulepack allowlist: `GET` to `example.com` and `mcp-server`

## Tool-Surface Shaping

Tool-surface shaping is a UX/safety layer on top of policy enforcement.

- Always visible SAFE baseline tools:
  - `fs.read`
  - `shell.exec` constrained to `argv0=["ls"]`
- Conditionally visible DISRUPTIVE tools:
  - `fs.write`
  - `fs.delete`
  - `net.fetch`
  These appear only when matching scoped tokens exist for the session.
- `token_id` is never included in `tools/list` output. Token IDs are returned only by `approvals/wait` after approval.

## Trust Boundaries

- MCP proxy talks only to Gatekeeper API.
- Gatekeeper API evaluates policy and executes through the sandbox runner when allowed.
- Runner is isolated on internal network and requires `X-Gatekeeper-Runner-Token`.

## MCP Interface

Single endpoint:
- `POST /mcp` on port `8081`

Methods:
- `tools/list`
- `tools/call`
- `approvals/wait`

### `tools/list`

Returns shaped tools for a session.

### `tools/call`

Maps tool calls to Gatekeeper `/v1/actions/submit`.

Token handling:
- If `token` is present, MCP forwards it as `X-GK-Token`.
- `ASK` returns `approval_required`.
- `DENY`/`BLOCKED` map to JSON-RPC error `-32001` (`action_denied`).
- `ASK` responses may include `approval_artifact` for signed approval replay protection.

### `approvals/wait`

Polls `GET /v1/approvals/{id}` until:
- `approved` -> returns `{status:"approved", token_id:"..."}`
- `denied` -> returns `{status:"denied"}`
- timeout -> returns `{status:"timeout"}`

## Gatekeeper API Endpoints Used

- `POST /v1/actions/submit`
- `GET /v1/tokens/active?session_id=...`
- `GET /v1/approvals/{id}`

## Running

```bash
docker compose up --build
```

Endpoints:
- UI: `http://localhost:3000`
- Gatekeeper API: `http://localhost:8080`
- MCP proxy: `http://localhost:8081/mcp`

## Verification Scripts

- `scripts/demo_mcp.sh` (interactive)
- `scripts/test_mcp_integration.sh` (CI-safe)
- `scripts/test_openclaw_netfetch_e2e.sh` (CI-safe OpenClaw path for `net.fetch`)
- `scripts/redteam_runner.sh` (runner hardening checks)

The CI-safe integration test validates both:
- denied `net.fetch` for non-allowlisted domains
- approved `net.fetch` flow (`ASK` -> scoped grant -> tokened execution path)

## Security Notes

Enforcement does not rely on prompt instructions.

- Policy decides `ALLOW` / `ASK` / `DENY` / `BLOCKED`.
- Tokens only satisfy `ASK`; they never override `DENY`/`BLOCKED`.
- Trifecta escalation is monotone and can raise eligible `ALLOW` actions to `ASK` with reason `trifecta_escalation`.
- Runner enforces allowlisted argv0, escape-binary block, symlink-safe FS, bounded decode, timeout and output caps.
- Runner exec endpoints require `X-Gatekeeper-Runner-Token`.

In non-dev mode, missing/default shared secrets fail startup (see `docs/SECURITY_POSTURE.md`).

## Stable net.fetch reasons

PR6 uses stable snake_case reason enums for net.fetch-related rejections:

- Policy: `net_fetch_invalid_url`, `net_fetch_invalid_scheme`, `net_fetch_blocked_host`, `net_fetch_domain_not_allowed`, `net_fetch_method_not_allowed`
- Scope validation on approve: `net_fetch_scope_tool_mismatch`, `net_fetch_scope_missing`, `net_fetch_scope_domain_not_allowed`, `net_fetch_scope_method_not_allowed`, `net_fetch_scope_invalid_limits`
- Request-body limit: `net_fetch_body_too_large`
- Egress runtime enforcement: `egress_denied`, `egress_policy_drift`
- Scoped capability monotonicity: `capability_escalation`
- Trifecta post-policy escalation: `trifecta_escalation`

## Appendix

Request/response examples:
- `docs/MCP_PROXY_EXAMPLES.jsonl`
