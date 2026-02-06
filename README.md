# Gatekeeper

[![ci-fast](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-fast.yml/badge.svg)](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-fast.yml)
[![ci-e2e](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-e2e.yml/badge.svg)](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-e2e.yml)
[![release-preview](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/release-preview.yml/badge.svg)](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/release-preview.yml)

Gatekeeper is a self-hosted execution boundary for untrusted AI agents. It sits
between an agent and side-effectful tools, applies deterministic policy, gates
disruptive actions behind approvals, and executes allowed actions in a hardened
runner with audit and metrics.

## Who This Is For

- Teams running local or self-hosted agent workflows that need policy controls.
- Security-minded engineering organizations that want deterministic enforcement.
- Builders integrating MCP/OpenClaw-style tool calling with approval workflows.

## What Gatekeeper Gives You

- Deterministic decisions per action: `ALLOW`, `ASK`, `DENY`, `BLOCKED`.
- Approval to scoped-capability-token flow for disruptive actions.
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

2) Configure local secrets.

```bash
cp .env.example .env
./scripts/rotate_dev_secret.sh
```

3) Start Gatekeeper with host access.

```bash
docker compose -f docker-compose.yml -f docker-compose.host.yml up -d --build
```

4) Run the stack doctor.

```bash
scripts/gatekeeper_doctor.sh
```

5) Open the UI/API/MCP endpoints.

- UI: `http://localhost:3000`
- API: `http://localhost:8080`
- MCP: `http://localhost:8081/mcp`

For OpenClaw hardening fast path:

```bash
scripts/openclaw_first_run.sh --config "${HOME}/.openclaw/openclaw.json" --workspace-root "/path/to/your/project"
```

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

### OpenClaw (Local / Containerized)

- Local hardening and validation scripts:
  - `scripts/openclaw_first_run.sh`
  - `scripts/openclaw_harden_setup.sh`
  - `scripts/openclaw_harden_doctor.sh`
- Guide: `docs/OPENCLAW_INTEGRATION.md`

### MCP JSON-RPC

- Endpoint: `POST /mcp` at `http://localhost:8081/mcp`
- Methods: `tools/list`, `tools/call`, `approvals/wait`
- Integration examples and constraints: `docs/MCP_PROXY.md`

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
- Preview release policy:
  - Tag format: `preview/v*`
  - Build script: `scripts/release_preview.sh`
  - Process doc: `docs/RELEASE_PREVIEW.md`
- Branch protection strict-mode helpers:
  - Verify: `scripts/branch_protection_strict.sh --verify --repo posterity-ventures/Gatekeeper`
  - Apply: `scripts/branch_protection_strict.sh --apply --repo posterity-ventures/Gatekeeper`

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
scripts/test_gatekeeper_doctor.sh
scripts/test_openclaw_security.sh
```

## Contributing And Roadmap

- Current milestone status and rollout notes: `STATUS.md`
- Architecture details and constraints: `docs/ARCHITECTURE.md`
- Open issues and feature requests: `https://github.com/posterity-ventures/Gatekeeper/issues`
