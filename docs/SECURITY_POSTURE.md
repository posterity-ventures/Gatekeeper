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
