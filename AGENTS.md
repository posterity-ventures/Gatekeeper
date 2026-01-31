# AGENTS.md — Gatekeeper (Execution Gating for AI Agents)

Gatekeeper is a self-hosted execution gate for AI agents.
Agents are untrusted. Gatekeeper is the policy boundary.

This document defines repo expectations, architecture, and testing.

---

## 1) Accepted design decisions
- Dashboard early, but don’t overbuild:
  - MVP built-in UI for approvals + live feed + simple aggregates.
  - Investor-grade charts via Prometheus+Grafana compose profile (pre-provisioned).
- OTA:
  - Ship signed rulepack OTA first (ed25519, channels, atomic apply, rollback).
  - No binary OTA in MVP.
  - Future functionality updates via signed plugins (prefer WASM).
- Steering:
  - Mainly via tool-surface shaping (dynamic tools/list filtering).
  - Planning advice is optional and advisory only.

---

## 2) MVP goals
- Prevent destructive/disruptive actions unless explicitly approved.
- Run entirely in Docker/Compose (no laptop side effects).
- Provide approval workflow (UI + API).
- Provide audit log + demo-ready metrics.

---

## 3) Supported action types (MVP)
- shell.exec
- fs.read / fs.write / fs.delete
- net.fetch (GET/POST)
- tool.install / tool.enable (classify + ASK/DENY; execute later)

Decisions:
- ALLOW: safe + within token scope
- ASK: requires explicit user approval → mint token
- DENY: blocked

Every attempt generates an audit event.

---

## 4) Non-bypassable enforcement (MVP definition)
- Agent runs in a container and cannot access host tools directly.
- Agent only accesses tools via Gatekeeper endpoints (MCP or HTTP).
- Sandbox container has restricted mounts and default no-network.
- Gatekeeper validates token before execution.

Not claiming kernel-level enforcement.

---

## 5) Architecture (docker-compose services)
Default:
- gatekeeper-api: policy, approvals, tokens, audit log, events, metrics
- gatekeeper-ui: approvals + live feed + tokens + ruleset view
- sandbox-runner: executes approved actions (may be embedded at first)
- reference-agent: contract tests

Profiles:
- obs: prometheus + grafana (pre-provisioned)
- openclaw: OpenClaw/Moltbot integration target (optional)

---

## 6) Interfaces
### HTTP endpoints (minimum)
- POST /v1/actions/submit
- GET  /v1/approvals/pending
- POST /v1/approvals/{id}/approve
- POST /v1/approvals/{id}/deny
- POST /v1/tokens/validate
- GET  /v1/tokens/active
- GET  /v1/rulesets
- POST /v1/rulesets/reload
- GET  /v1/events (SSE)
- GET  /metrics (Prometheus)

### MCP
Provide an MCP server wrapping core tools (shell/fs/net).
Design for tool-surface shaping:
- tools/list filtered to SAFE by default
- broader tools appear after approvals/tokens

---

## 7) Policy engine
Rules-first, deterministic.

Risk levels:
- SAFE | SENSITIVE | DISRUPTIVE | BLOCKED
Decisions:
- ALLOW | ASK | DENY

Default policy:
- deny-by-default for writes/deletes/network/installs
- allowlists for safe commands/paths/domains

Must detect:
- destructive shell patterns (rm -rf, sudo, chmod/chown, package managers, profile edits)
- writes outside allowlisted roots
- network egress to non-allowlisted domains
- sensitive paths (~/.ssh, kubeconfig, cloud creds)

Policy source:
- signed rulepacks (YAML/JSON)

---

## 8) Capability tokens
Must be:
- scoped (tool + constraints)
- time-limited (ttl)
- usage-limited (uses)
- bound to session/agent id
- visible in UI

MVP storage: in-memory.

---

## 9) Sandbox runner
Defaults:
- non-root
- minimal mounts (/workspace, optional /output)
- no network by default
- resource limits where possible

If network is granted:
- prefer Gatekeeper-controlled proxy
- avoid full outbound unless explicitly configured

---

## 10) Audit logging
JSONL append-only.
Log every action attempt with:
- timestamp
- session/agent id
- normalized action + action_hash
- risk + rule hits
- decision
- token metadata if any
- execution outcome
Redact secrets; truncate output.

---

## 11) Metrics & dashboard
Built-in UI (MVP):
- approvals queue with scope editor
- live event feed
- tokens view
- ruleset/version view
- simple aggregates (counts/top-N)

Prometheus metrics required:
- gk_requests_total{tool,risk,decision}
- gk_approvals_total{decision}
- gk_execution_seconds_bucket{tool,decision}
- gk_policy_eval_seconds_bucket
- gk_active_tokens
- gk_denies_total{reason}
- gk_net_requests_total{domain,method,decision}
- gk_fs_bytes_total{op,decision}

Grafana profile:
- provisioning files committed
- dashboard JSON committed
- `docker compose --profile obs up` shows charts immediately

---

## 12) OTA rulepacks
Rulepack bundle:
- rules/policy.yaml (or json)
- metadata.json: version, channel, created_at, min_gatekeeper_version
- signature: ed25519

Gatekeeper:
- embeds trusted public keys
- verifies signature
- validates schema + compatibility
- applies atomically + rollback
- logs update events + dashboard annotations

No binary OTA in MVP.
Future: signed plugins (WASM preferred).

---

## 13) Steering (future-ready)
Steering must not weaken enforcement.
- Primary: tool-surface shaping via MCP tools/list filtering.
- Optional: /v1/planning/advice endpoint (advisory only).

---

## 14) Testing
Tier 0: unit tests (rules, tokens, TTL, scope matching)
Tier 1: Docker integration tests with reference-agent
Tier 2: optional OpenClaw/Moltbot profile integration tests

Manual:
- MCP Inspector against Gatekeeper MCP server.

---

## 15) Repo conventions
- Keep core minimal and testable.
- No direct host exec from scripts.
- Any expansion of allowed execution requires policy rules + tests + docs.
- Document limitations clearly.
