# Gatekeeper Security Posture (PR6)

## Runner Authentication Scope

- Runner `/v1/exec/*` endpoints require `X-Gatekeeper-Runner-Token`.
- Runner `/healthz` is intentionally unauthenticated on the runner network for liveness checks.

## Default Secret Enforcement

- `GK_ENV=dev`: default secret is allowed, but logs a warning.
- `GK_ENV!=dev`: services refuse to start if `GK_RUNNER_SHARED_SECRET` is missing or `dev-secret-change-me`.
- `GK_ENV!=dev`: services refuse to start if `GK_EGRESS_SHARED_SECRET` is missing or `dev-secret-change-me`.

## Approval Modes

- Scoped grants (`scoped_grant_only`) mint capability tokens and never execute actions on approval.
- One-shot approvals (`one_shot_run_now`) execute immediately and consume the token.
- `net.fetch` is disruptive and requires approval-compatible policy flow (`ASK` + token).

## Approval Artifact Signing And Replay Defense

- Gatekeeper now issues signed approval artifacts for `ASK` flows.
- Artifact claims include `jti`, `nonce`, `iat`, `exp`, and approval/action binding fields.
- Verification uses one-time `jti`/`nonce` replay tables with TTL.
- Reuse of the same artifact fails deterministically (`approval_artifact_replayed`).

## Monotone Capability Envelopes

- Scoped approvals are constrained to the action-derived envelope.
- Scope widening attempts are rejected with `capability_escalation`.
- This enforces non-escalation between approval intent and minted token capabilities.

## Tamper-Evident Audit Chain

- Audit records are hash-chained JSONL with:
  - `seq`
  - `chain_id`
  - `prev_hash`
  - `entry_hash`
- Local verification command:

```bash
scripts/verify_audit_chain.sh /var/log/gatekeeper/audit.jsonl
```

- Deterministic chain test:

```bash
scripts/test_verify_audit_chain.sh
```

## net.fetch Fail-Closed Egress Guard

- API and egress-proxy exchange a deterministic policy hash for `net.fetch`.
- Hash mismatch is treated as drift and fails closed (`egress_policy_drift`).
- Requests outside allowlisted domains/methods/CIDRs are denied (`egress_denied`).
- Private network destinations are blocked by default and require explicit policy CIDR allowance.
- Internal TLS endpoints can be trusted via `GK_EGRESS_CA_CERT_PATH` (custom root CA bundle).

## Trifecta Escalation Guard

- Gatekeeper tracks session legs for:
  - private data access (`fs.read` success)
  - untrusted content exposure (`net.fetch` success)
  - exfiltration vector presence (for example `net.fetch` with body/unsafe method, or network-capable `shell.exec`)
- When an exfiltration action arrives and all three legs are active, Gatekeeper escalates `ALLOW` to `ASK` with reason `trifecta_escalation`.
- Escalation is monotone and policy-safe:
  - it never weakens `DENY`/`BLOCKED`
  - tokens can only satisfy the resulting `ASK`, consistent with existing semantics.

## Rotate Dev Secret

Use the helper to generate a secure local secret:

```
scripts/rotate_dev_secret.sh
```

This writes `.env` (gitignored). Compose loads `.env` automatically.

## Request Limits

- `GK_MAX_REQUEST_BYTES` (default 256KB): max `/v1/actions/submit` body size.
- `GK_MAX_FS_WRITE_BYTES` (default 64KB): max decoded `fs.write` payload.

## Rate Limiting

- `GK_RL_RPS` (default 5): requests per second.
- `GK_RL_BURST` (default 20): burst capacity.
