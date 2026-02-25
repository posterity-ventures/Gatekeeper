# Gatekeeper Architecture

Gatekeeper is a self-hosted execution gate for AI agents.
Agents are untrusted. Gatekeeper is the policy boundary.

The system intercepts tool execution requests (shell/fs/net/etc), classifies them using deterministic policy, and either:
- ALLOW: execute immediately (only if within existing capability scope)
- ASK: queue for human approval → mint scoped capability token → execute
- DENY: block and log

Gatekeeper is designed to run entirely in Docker/Compose on an isolated host (not a developer laptop).

---

## 1) Core design principles

### 1.1 Non-bypassable (MVP definition)
For MVP, “non-bypassable” means:
- the agent runs in a container with restricted mounts and no network by default
- the agent can only access tools via Gatekeeper endpoints (HTTP or MCP)
- Gatekeeper validates capability tokens before executing any action
- the sandbox runner executes actions in a constrained environment

We are not claiming kernel-level enforcement in v1. We are creating a robust boundary for common agent frameworks.

### 1.2 Deny-by-default for side effects
Writes, deletes, installs, and network egress are denied unless:
- explicitly allowlisted by policy, or
- covered by an active capability token minted by an approval decision

### 1.3 Deterministic enforcement first
Rules-based policy decides allow/ask/deny.
Any LLM “judge” is advisory only (explanations, risk annotation, optional escalation). The judge never overrides deterministic policy.

### 1.4 Human approvals become capabilities
Approvals do not mean “trust the agent.”
They mint scoped, time-limited, usage-limited capability tokens.

### 1.5 Observable by default
Every attempted action generates:
- audit event (JSONL)
- metrics
- UI event (live feed)

---

## 2) High-level architecture (services)

### 2.1 Default docker-compose services
- **gatekeeper-api**
  - policy engine (rules)
  - approvals queue
  - capability token issuance + validation
  - sandbox execution routing
  - event stream (SSE)
  - audit log writer (JSONL)
  - Prometheus metrics (/metrics)

- **gatekeeper-ui**
  - approvals queue UI (approve/deny + scope editor)
  - live event feed (SSE)
  - tokens view (active grants)
  - ruleset view (version/channel/last update)
  - basic aggregates (last hour counts, top-N)

- **sandbox-runner**
  - executes approved actions in container constraints
  - may be embedded in gatekeeper-api for MVP, but must be abstracted behind an interface

- **reference-agent**
  - deterministic tool caller for integration tests
  - generates SAFE and DISRUPTIVE actions to validate gating behavior

### 2.2 Optional profiles
- **obs**
  - prometheus
  - grafana (pre-provisioned dashboard JSON)
  - used for investor-friendly time-series charts

- **openclaw**
  - OpenClaw/Moltbot container(s) configured to use Gatekeeper MCP tools
  - integration validation (not required for MVP correctness)

---

## 3) Primary data flows

### 3.1 Action execution flow
1. Agent submits a tool request (HTTP or MCP).
2. Gatekeeper normalizes request into a canonical Action object:
   - tool type
   - args
   - resolved resources (paths/domains/verbs)
   - session_id/agent_id
   - action_hash (stable canonical hash)
3. Policy engine evaluates Action:
   - rules match → risk level (SAFE/SENSITIVE/DISRUPTIVE/BLOCKED)
   - deterministic decision (ALLOW/ASK/DENY)
4. Post-policy monotone escalation checks run (for example trifecta escalation can raise `ALLOW` to `ASK` for exfiltration actions).
5. If ALLOW:
   - verify covered by allowlist or token
   - execute in sandbox
6. If ASK:
   - enqueue approval request
   - emit event to UI + increment metrics
   - wait for approve/deny
7. If approved:
   - mint capability token (scoped + ttl + uses)
   - execute in sandbox
8. If denied:
   - return denial to agent
9. Always:
   - write audit event
   - emit UI event
   - update metrics

### 3.2 Approval flow
1. UI lists pending approvals (GET /v1/approvals/pending).
2. User clicks approve/deny.
3. Approve includes:
   - selected scope template (one-shot vs session vs custom)
   - ttl + uses
4. Gatekeeper mints token, attaches to approval record, emits event + logs.

### 3.3 Tools/list shaping (steering via surface)
- MCP server’s tools/list returns SAFE tool set by default.
- When a token is granted that expands scope, tools/list may include additional tools or parameters.
- This is “steering” via constrained affordances, not by trusting the agent.

---

## 4) Core components (inside gatekeeper-api)

### 4.1 Policy engine
Inputs:
- normalized Action
- active tokens for session
- current ruleset (from rulepack)
Outputs:
- risk level (SAFE/SENSITIVE/DISRUPTIVE/BLOCKED)
- decision (ALLOW/ASK/DENY)
- rule hits + reasons (for UI + logs)

Rules should cover:
- shell: rm -rf, sudo, chmod/chown, package managers, profile edits, curl|bash patterns
- fs: writes outside allowed roots; sensitive path access
- net: egress to non-allowlisted domains; private IP ranges; metadata endpoints
- installs: package installs, enabling services, adding MCP servers

### 4.2 Capability tokens
Token fields (MVP):
- token_id
- session_id / agent_id binding
- scope (structured constraints)
- ttl (expiry timestamp)
- uses_remaining
- issued_at, issued_by (user)
- reason/approval_id link

Matching:
- Action must match token scope AND token must be valid (ttl, uses).

### 4.3 Sandbox runner
Responsibilities:
- execute action in constrained container environment
- enforce default no-network
- mount only required paths (/workspace, /output)
- run as non-root
- apply resource limits where possible

Network enabling (later):
- Gatekeeper-controlled proxy or network policy toggling tied to capability scope.

### 4.4 Audit logger
Append-only JSONL log:
- action attempt and outcome
- approval and token issuance events
- ruleset update events
- escalation events (for example `trifecta_escalation`)
Redact secrets and truncate payloads.

### 4.5 Metrics + events
- /metrics: Prometheus counters/histograms/gauges
- /v1/events: SSE stream to UI
- annotate ruleset changes as events for dashboards

---

## 5) Interfaces (minimum)

HTTP endpoints:
- POST /v1/actions/submit
- GET  /v1/approvals/pending
- POST /v1/approvals/{id}/approve
- POST /v1/approvals/{id}/deny
- POST /v1/tokens/validate
- GET  /v1/tokens/active
- GET  /v1/rulesets
- POST /v1/rulesets/reload
- GET  /v1/events (SSE)
- GET  /metrics

MCP:
- Provide MCP tools for shell/fs/net.
- Provide dynamic tools/list shaping based on policy + tokens.

---

## 6) OTA rulepacks (architecture)

Rulepack bundle:
- rules/policy.yaml (or json)
- metadata.json (version/channel/created_at/min_gatekeeper_version)
- signature (ed25519 over bundle hash)
- optional changelog.md

Update flow:
- fetch manifest (or load local)
- verify signature
- validate schema + compatibility
- atomic apply (swap active pointer)
- rollback on failure
- emit audit event + UI event + metric increments

No binary OTA in MVP.
Future functionality updates via signed plugins (WASM preferred).

---

## 7) Roadmap notes
- MVP correctness is proven with reference-agent + Docker integration tests.
- OpenClaw/Moltbot profile proves compatibility but must not block MVP.
- Add planning-advice endpoint later if useful; steering should remain tool-surface shaping primarily.
