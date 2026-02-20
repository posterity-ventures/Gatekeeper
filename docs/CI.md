# CI Guide

Gatekeeper CI is split into two lanes:

- `ci-fast`: required for pull requests and main pushes.
- `ci-e2e`: required for deeper integration confidence.

All checks are executed through scripts in `scripts/`; workflow YAML must not
duplicate test logic.

## Required Checks

### Fast lane (`scripts/ci_fast.sh`)

1. `go test ./...`
2. `node --test sdk/js/index.test.js`
3. `scripts/test_sdk_js_packaging.sh`
4. `scripts/test_branch_protection_policy.sh`
5. `scripts/test_gatekeeper_bootstrap.sh`
6. `scripts/test_preview_sdk_install.sh`

Expected runtime:

- Typical: 4-10 minutes
- Upper bound target: < 15 minutes

### E2E lane (`scripts/ci_e2e.sh`)

1. `scripts/test_sdk_js_contract.sh`
2. `scripts/test_openclaw_first_run.sh`
3. `scripts/test_gatekeeper_doctor.sh`
4. `scripts/test_openclaw_security.sh`
5. `scripts/test_mcp_integration.sh`
6. `scripts/test_reference_agent_trifecta_e2e.sh`
7. `scripts/test_net_fetch_policy.sh`
8. `scripts/test_egress_drift_failclosed.sh`

Expected runtime:

- Typical: 15-35 minutes
- Upper bound target: < 55 minutes

Strict mode behavior:

- `ci-e2e` runs on pull requests in addition to `main` push/nightly.
- This allows `e2e-checks` to be configured as a required merge check.

## Compliance Lane

Workflow:

- `.github/workflows/compliance-branch-protection.yml`

Purpose:

- verify branch protection profile drift (`solo` or `strict`) on schedule and
  manual dispatch.

## Local Reproduction

Run the exact CI entrypoints locally:

```bash
scripts/ci_fast.sh
scripts/ci_e2e.sh
```

## Merge Protection Policy

- Pull requests must pass required check contexts configured in branch protection.
- Profile-based review policy is managed by `scripts/branch_protection_profile.sh`.
- Any failure blocks release tagging until green.

## Required Check Naming Convention

GitHub required checks must reference stable workflow/job contexts:

- `fast-checks`
- `e2e-checks`

Static payload regression test in fast lane:

- `scripts/test_branch_protection_policy.sh`

If workflow/job identifiers are renamed, update GitHub branch protection and:

- `docs/BRANCH_PROTECTION.md`
- this document
