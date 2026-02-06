# Operations Runbook

This runbook focuses on local/self-hosted Gatekeeper operations and first-line
triage.

## Baseline Health Check

Command:

```bash
scripts/gatekeeper_doctor.sh --openclaw-config openclaw-config/local.json
```

Expected output:

- `Gatekeeper doctor status: HEALTHY (...)`
- `[OK]` checks for API health, MCP baseline tools, and topology checks

If failing:

- inspect service logs with `docker compose logs --tail 200 <service>`
- verify host endpoints `http://localhost:8080/healthz` and `http://localhost:8081/mcp`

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
scripts/gatekeeper_doctor.sh
```

Expected output:

- `[OK] Compose defines network gk_agent_net`
- `[OK] Compose defines network gk_runner_net`
- `[OK] Compose defines network gk_egress_net`

Remediation:

- restore expected compose network wiring in `docker-compose.yml`
- verify runtime network names via `docker network ls | grep gatekeeper_gk_`

### Symptom: Non-dev secret warning

Command:

```bash
scripts/gatekeeper_doctor.sh
```

Expected output:

- no warning for `runner_secret_invalid` risk when `GK_ENV != dev`

Remediation:

- set a non-default `GK_RUNNER_SHARED_SECRET` in `.env`
- restart stack and rerun doctor
