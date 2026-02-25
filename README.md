# Gatekeeper

[![ci-fast](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-fast.yml/badge.svg)](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-fast.yml)
[![ci-e2e](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-e2e.yml/badge.svg)](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-e2e.yml)
[![release-preview](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/release-preview.yml/badge.svg)](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/release-preview.yml)

Gatekeeper is a self-hosted execution boundary for untrusted AI agents. It sits
between an agent and side-effectful tools, applies deterministic policy, gates
disruptive actions behind approvals, and executes allowed actions in a hardened
runner with audit and metrics.

## Who This Is For

- Teams running AI coding agents (Claude Code, Cline, Continue, Aider, OpenClaw) that need policy controls.
- Security-minded engineering organizations that want deterministic enforcement.
- Builders integrating MCP or REST-based tool calling with approval workflows.

## What Gatekeeper Gives You

- Deterministic decisions per action: `ALLOW`, `ASK`, `DENY`, `BLOCKED`.
- Approval to scoped-capability-token flow for disruptive actions.
- Monotone trifecta escalation that upgrades risky exfiltration paths from `ALLOW` to `ASK`.
- Sandbox runner isolation as a second line of defense.
- Audit events and metrics for operational visibility.

Critical invariants:

- Policy is the source of truth.
- Tokens only satisfy `ASK`; they never override `DENY` or `BLOCKED`.
- Runner defenses remain active even after an approval decision.

## 5-Minute Evaluation Path

1) Generate a dev keypair and sign the default rulepack.

```bash
./scripts/gen-dev-keypair.sh
./scripts/sign-rulepack.sh
```

2) Start Gatekeeper with your agent of choice.

```bash
# Claude Code
gatekeeper run --agent claude-code --workspace /path/to/your/project

# Cline
gatekeeper run --agent cline --workspace /path/to/your/project

# Aider
gatekeeper run --agent aider --workspace /path/to/your/project

# Continue
gatekeeper run --agent continue --workspace /path/to/your/project

# OpenClaw (managed mode)
gatekeeper run --agent openclaw --workspace /path/to/your/project

# Server-only (connect any agent manually)
gatekeeper run --workspace /path/to/your/project
```

3) Follow the printed instructions to connect your agent, then open the approval UI.

- UI: `http://127.0.0.1:<PORT>/ui/`
- API: `http://127.0.0.1:<PORT>/v1/`
- MCP: `http://127.0.0.1:<PORT>/mcp`

## Pilot / Support

If you want help evaluating Gatekeeper in your environment, open a pilot/support
request:

- Primary: [Open Pilot/Support Request](https://github.com/posterity-ventures/Gatekeeper/issues/new?template=pilot_support.yml)
- Fallback: [Open a General Issue](https://github.com/posterity-ventures/Gatekeeper/issues/new)

## Security And Trust Boundaries

Gatekeeper enforces policy and approval semantics; the runner enforces execution
constraints. Enforcement does not rely on prompt instructions.

- Security posture: `docs/SECURITY_POSTURE.md`
- Architecture and trust boundaries: `docs/ARCHITECTURE.md`
- MCP proxy behavior: `docs/MCP_PROXY.md`

## Integration Paths

### MCP Agents (Claude Code, Cline, Continue)

Connect directly to Gatekeeper's MCP endpoint over HTTP transport. No bridge or plugin needed.

- Claude Code: `claude mcp add --transport http gatekeeper http://127.0.0.1:<PORT>/mcp`
- Cline: Add to `cline_mcp_settings.json`
- Continue: Add to `~/.continue/config.json`
- MCP methods: `tools/list`, `tools/call`, `approvals/wait`
- Guides: `docs/INTEGRATION_CLAUDE_CODE.md`, `docs/INTEGRATION_CLINE.md`, `docs/INTEGRATION_CONTINUE.md`

### REST Agents (Aider)

Agents without MCP support use the REST API directly.

- Endpoint: `POST /v1/actions/submit`
- Guide: `docs/INTEGRATION_AIDER.md`

### OpenClaw (Managed Mode)

Launched as a sandboxed child process with automatic plugin configuration.

- Local hardening and validation scripts:
  - `scripts/gatekeeper_bootstrap.sh`
  - `scripts/openclaw_first_run.sh`
  - `scripts/openclaw_harden_setup.sh`
  - `scripts/openclaw_harden_doctor.sh`
  - `scripts/gatekeeper_doctor.sh --format json`
- Guide: `docs/OPENCLAW_INTEGRATION.md`

### Direct API / MCP Proxy

- MCP endpoint: `POST /mcp`
- REST endpoint: `POST /v1/actions/submit`
- Integration details: `docs/MCP_PROXY.md`

### JS SDK

- SDK path: `sdk/js`
- Core methods:
  - `tools/list`
  - `tools/call`
  - `approvals/wait`
  - `callWithApproval(...)`

## Reliability And Release Maturity

- CI lanes:
  - `ci-fast` (`scripts/ci_fast.sh`) for fast merge confidence.
  - `ci-e2e` (`scripts/ci_e2e.sh`) for deeper integration coverage.
- Tamper-evident audit verification:
  - `scripts/verify_audit_chain.sh /var/log/gatekeeper/audit.jsonl`
  - `scripts/test_verify_audit_chain.sh`
- `net.fetch` fail-closed drift checks:
  - `scripts/test_net_fetch_policy.sh`
  - `scripts/test_egress_drift_failclosed.sh`
- Preview release policy:
  - Tag format: `preview/v*`
  - Build script: `scripts/release_preview.sh`
  - Process doc: `docs/RELEASE_PREVIEW.md`
- Branch protection strict-mode helpers:
  - Profile verify (solo/strict): `scripts/branch_protection_profile.sh --verify --profile solo --repo posterity-ventures/Gatekeeper`
  - Profile apply (solo/strict): `scripts/branch_protection_profile.sh --apply --profile strict --repo posterity-ventures/Gatekeeper`
  - Strict wrapper (backward-compatible): `scripts/branch_protection_strict.sh ...`
- Drift automation:
  - `.github/workflows/compliance-branch-protection.yml`

## Operational Docs Index

- CI policy: `docs/CI.md`
- Branch protection baseline: `docs/BRANCH_PROTECTION.md`
- Operations runbook: `docs/OPERATIONS_RUNBOOK.md`
- OpenClaw integration guide: `docs/OPENCLAW_INTEGRATION.md`
- Egress model and controls: `docs/EGRESS_PROXY.md`

## API Reference (Core Endpoints)

- `POST /v1/actions/submit`
- `GET /v1/approvals/pending`
- `POST /v1/approvals/{id}/approve`
- `POST /v1/approvals/{id}/deny`
- `POST /v1/tokens/validate`
- `GET /v1/tokens/active`
- `GET /v1/rulesets`
- `POST /v1/rulesets/reload`
- `GET /v1/events` (SSE)
- `GET /metrics`
- `GET /healthz`

## Testing

Fast local confidence:

```bash
scripts/ci_fast.sh
```

Full integration confidence:

```bash
scripts/ci_e2e.sh
```

Additional checks:

```bash
go test ./...
node --test sdk/js/index.test.js
scripts/test_gatekeeper_bootstrap.sh
scripts/test_gatekeeper_doctor.sh
scripts/test_openclaw_security.sh
scripts/test_preview_sdk_install.sh
scripts/test_verify_audit_chain.sh
scripts/test_net_fetch_policy.sh
scripts/test_egress_drift_failclosed.sh
scripts/test_reference_agent_trifecta_e2e.sh
```

## Contributing And Roadmap

- Architecture details and constraints: `docs/ARCHITECTURE.md`
- Open issues and feature requests: `https://github.com/posterity-ventures/Gatekeeper/issues`
