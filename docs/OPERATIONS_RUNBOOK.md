# Operations Runbook

This runbook focuses on local/self-hosted Gatekeeper operations and first-line
triage.

## First-Time Bootstrap

Command:

```bash
scripts/gatekeeper_bootstrap.sh \
  --workspace-root "/path/to/project" \
  --openclaw-config "${HOME}/.openclaw/openclaw.json"
```

Expected output:

- `Bootstrap complete.`
- `Gatekeeper doctor status: HEALTHY ...`

Remediation if bootstrap fails:

- rerun with `--non-interactive` to remove prompt ambiguity
- rerun with `--dry-run` to inspect exact command sequence
- inspect compose logs: `docker compose -f docker-compose.yml -f docker-compose.host.yml logs --tail 200`

## Baseline Health Check

Text output:

```bash
scripts/gatekeeper_doctor.sh --openclaw-config openclaw-config/local.json
```

Machine-readable output:

```bash
scripts/gatekeeper_doctor.sh --openclaw-config openclaw-config/local.json --format json | jq
```

Exit codes:

- `0`: healthy
- `3`: dependency missing
- `10`: health checks failed

## Symptom Matrix

### Symptom: API health check fails

Command:

```bash
curl -fsS http://localhost:8080/healthz
```

Expected output:

- HTTP 200 response

Remediation:

- `docker compose -f docker-compose.yml -f docker-compose.host.yml up -d --build`
- verify `gatekeeper-api` and dependencies are running

### Symptom: MCP baseline tools missing (`fs.read`, `shell.exec`)

Command:

```bash
curl -fsS -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"session_id":"ops","agent_id":"ops"}}' \
  http://localhost:8081/mcp | jq
```

Expected output:

- `result.tools` includes `fs.read` and `shell.exec`

Remediation:

- verify `mcp-server` can reach `gatekeeper-api`
- run `scripts/test_mcp_integration.sh` to reproduce policy/MCP flow

### Symptom: OpenClaw hardening config drift

Command:

```bash
scripts/openclaw_harden_doctor.sh --config "${HOME}/.openclaw/openclaw.json" --require-mcp
```

Expected output:

- `Hardening status: HEALTHY`

Remediation:

- rerun `scripts/openclaw_harden_setup.sh ...`
- ensure plugin build artifact exists (`openclaw-plugin/dist/index.js`)

### Symptom: Network topology mismatch

Command:

```bash
scripts/gatekeeper_doctor.sh --format json | jq '.checks[] | select(.name | startswith("compose.") or startswith("runtime."))'
```

Expected output:

- `status` is `ok` for `gk_agent_net`, `gk_runner_net`, `gk_egress_net`

Remediation:

- restore expected compose network wiring in `docker-compose.yml`
- verify runtime network names via `docker network ls | grep gatekeeper_gk_`

### Symptom: Non-dev secret warning

Command:

```bash
scripts/gatekeeper_doctor.sh --format json | jq '.checks[] | select(.name=="compose.runner_secret")'
```

Expected output:

- no warning for secret hygiene when `GK_ENV != dev`

Remediation:

- set a non-default `GK_RUNNER_SHARED_SECRET` in `.env`
- restart stack and rerun doctor

### Symptom: Branch protection drift

Command:

```bash
scripts/branch_protection_profile.sh --verify --profile solo --repo posterity-ventures/Gatekeeper
```

Expected output:

- `Branch protection profile status (solo): COMPLIANT`

Remediation:

- restore expected profile:

```bash
scripts/branch_protection_profile.sh --apply --profile solo --repo posterity-ventures/Gatekeeper
```

### Symptom: Audit chain verification fails

Command:

```bash
scripts/verify_audit_chain.sh /var/log/gatekeeper/audit.jsonl
```

Expected output:

- JSON containing `entries`, `chain_id`, and `last_hash`

Remediation:

- treat failure as potential tamper/corruption until proven otherwise
- collect file copy and rerun verifier on copy
- inspect recent writes from Gatekeeper service logs

### Symptom: `net.fetch` approvals still fail with 503

Command:

```bash
scripts/test_egress_drift_failclosed.sh
```

Expected output:

- `egress drift fail-closed test complete.`

Remediation:

- align API policy allowlist and egress-proxy allowlist (`GK_EGRESS_ALLOWED_*`)
- restart stack after policy or env updates
- rerun `scripts/test_net_fetch_policy.sh`
