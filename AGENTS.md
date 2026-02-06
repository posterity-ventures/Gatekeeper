# Gatekeeper – Agent Instructions (Cursor/Codex)

## Project intent
Gatekeeper is a self-hosted execution gateway for agent tools.
It normalizes tool actions, evaluates policy, gates disruptive actions behind approvals, and executes allowed actions in a hardened runner with audit + metrics.

## Core invariants (must not break)
- Policy is the source of truth. Tokens only satisfy ASK decisions; they must never override DENY/BLOCKED.
- Runner is a second line of defense:
  - strict allowed_argv0 enforcement
  - escape binary hard-block
  - symlink-safe workspace filesystem
  - bounded decoding for fs.write
  - timeouts and output caps (stdout/stderr truncation flags reliable)
- No high-cardinality metrics labels (never include full commands, raw paths, hostnames, approval IDs, etc. in labels).
- Audit logs must never include sensitive payloads (fs.write data is sanitized; log only lengths/metadata).
- Secrets:
  - Runner exec endpoints require `X-Gatekeeper-Runner-Token` (`GK_RUNNER_SHARED_SECRET`).
  - If `GK_ENV != dev`, missing/default secrets must fail startup (stable reason: `runner_secret_invalid`).

## PR6 (MCP proxy + net.fetch) scope rules
- Transport: HTTP JSON-RPC only (`POST /mcp`). No stdio support in PR6.
- MCP auth: out of scope in PR6.
- SSE client: out of scope in PR6 (use polling via `approvals/wait`).
- net.fetch: in scope in PR6, but only via Gatekeeper policy + scoped approval tokens.
- Tool-surface shaping:
  - Always list SAFE baseline tools:
    - `fs.read`
    - `shell.exec` constrained to `argv0=["ls"]`
  - List DISRUPTIVE tools (`fs.write`, `fs.delete`, `net.fetch`) only if matching scoped tokens exist for the session.
  - Do not leak `token_id` values in `tools/list` responses (token IDs are returned only by `approvals/wait` after approval).

## API endpoints added in PR5/PR6
- `GET /v1/tokens/active?session_id=...` returns scoped tokens only (one-shot tokens omitted).
- `GET /v1/approvals/{id}` returns approval status and includes `token_id` only when approved.

## Error/enum stability
- New rejections must use stable reason enums (snake_case) and propagate consistently through:
  - HTTP responses
  - audit JSONL
  - SSE events
  - JSON-RPC errors (for MCP)

## Testing expectations
- `go test ./...` must pass.
- Redteam harness `scripts/redteam_runner.sh` must keep passing.
- Provide deterministic scripts:
  - `scripts/demo_mcp.sh` (may include an interactive approval step)
  - `scripts/test_mcp_integration.sh` (CI-safe: no interactive steps)

## Documentation expectations
- Maintain `docs/SECURITY_POSTURE.md`.
- Add/maintain `docs/MCP_PROXY.md` and link from README.
- Document ports, networks, and trust boundaries clearly (agent_net vs runner_net).

## Guardrails (don’t do these)
- Don’t introduce new ports without documenting them and wiring networks intentionally.
- Don’t add heavyweight deps (DBs, message buses) for PR5/PR6 unless explicitly requested.
- Don’t weaken runner isolation, token semantics, or logging redaction for convenience.
