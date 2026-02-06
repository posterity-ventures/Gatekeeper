## Summary
- implement signed approval artifacts with replay defense (`jti`/`nonce`) and monotone scoped capability envelopes
- add tamper-evident audit chain (`seq`, `chain_id`, `prev_hash`, `entry_hash`) plus verifier tooling/scripts
- harden `net.fetch` with API+egress dual policy enforcement and fail-closed policy-drift behavior
- update CI script lanes, docs, and `STATUS.md` for milestones 15-17

## Key Changes
- approvals signing/verify:
  - `api/internal/approvals/signer.go`
  - `api/internal/approvals/verify.go`
- scope monotonicity + claims:
  - `api/internal/tokens/claims.go`
  - `api/cmd/gatekeeper/main.go`
- audit chain + verifier:
  - `api/internal/audit/audit.go`
  - `api/internal/audit/verify.go`
  - `scripts/verify_audit_chain.sh`
- egress drift fail-closed:
  - `api/internal/egress/client.go`
  - `egress-proxy/internal/fetch/fetch.go`
- tests/scripts:
  - `scripts/test_verify_audit_chain.sh`
  - `scripts/test_net_fetch_policy.sh`
  - `scripts/test_egress_drift_failclosed.sh`

## Validation
- `go test ./...`
- `scripts/redteam_runner.sh`
- `scripts/test_verify_audit_chain.sh`
- `scripts/test_net_fetch_policy.sh`
- `scripts/test_egress_drift_failclosed.sh`
- `scripts/test_mcp_integration.sh`
- `scripts/ci_fast.sh`
- `scripts/ci_e2e.sh`

## Notes
- Drift fail-closed is implemented as deterministic API↔egress policy-hash mismatch detection.
- Rulepack signatures were regenerated after policy changes.
