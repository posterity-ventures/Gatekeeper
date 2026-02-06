# CI Guide

Gatekeeper CI is split into two lanes:

- `ci-fast`: required for pull requests and main pushes.
- `ci-e2e`: required for main/nightly confidence and manual dispatch.

All checks are executed through scripts in `scripts/`; workflow YAML must not
duplicate test logic.

## Required Checks

### Fast lane (`scripts/ci_fast.sh`)

1. `go test ./...`
2. `node --test sdk/js/index.test.js`
3. `scripts/test_sdk_js_packaging.sh`

Expected runtime:

- Typical: 2-5 minutes
- Upper bound target: < 10 minutes

### E2E lane (`scripts/ci_e2e.sh`)

1. `scripts/test_sdk_js_contract.sh`
2. `scripts/test_openclaw_first_run.sh`
3. `scripts/test_openclaw_security.sh`
4. `scripts/test_mcp_integration.sh`

Expected runtime:

- Typical: 10-25 minutes
- Upper bound target: < 45 minutes

Strict mode behavior:

- `ci-e2e` runs on pull requests in addition to `main` push/nightly.
- This allows `ci-e2e / e2e-checks` to be configured as a required merge check.

## Local Reproduction

Run the exact CI entrypoints locally:

```bash
scripts/ci_fast.sh
scripts/ci_e2e.sh
```

## Merge Protection Policy

- Pull requests must pass `ci-fast`.
- Main branch confidence is enforced by `ci-e2e` on pushes and nightly schedule.
- Any failure blocks release tagging until green.

## Required Check Naming Convention

GitHub required checks must reference stable workflow/job contexts:

- `ci-fast / fast-checks`
- `ci-e2e / e2e-checks` (strict mode)

Static policy payload test in fast lane:

- `scripts/test_branch_protection_policy.sh`

These names are derived from:

- workflow `name` in `.github/workflows/*.yml`
- job id in each workflow

If you rename workflow/job identifiers, update GitHub branch protection and:

- `docs/BRANCH_PROTECTION.md`
- this document
