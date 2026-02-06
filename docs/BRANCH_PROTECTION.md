# Branch Protection Baseline

This document defines the GitHub branch/ruleset baseline for Gatekeeper.

## Goals

- Protect `main` from unvalidated merges.
- Keep required check names stable and explicit.
- Restrict preview tag creation to trusted maintainers.

## Required Status Check Names

Use these exact status checks in GitHub branch protection:

- `ci-fast / fast-checks`
- `ci-e2e / e2e-checks` (recommended for strict mode)

If workflow/job names change, update:

- `.github/workflows/ci-fast.yml`
- `.github/workflows/ci-e2e.yml`
- `docs/CI.md`
- this document

## Main Branch Ruleset (Recommended)

Branch target:

- `main`

Enable:

- Require a pull request before merging.
- Require approvals (at least 1).
- Dismiss stale approvals on new commits.
- Require status checks to pass before merging.
- Require branches to be up to date before merging.
- Include administrators (recommended).
- Block force pushes.
- Block branch deletion.

Required checks:

- Minimum: `ci-fast / fast-checks`
- Strict: `ci-fast / fast-checks` + `ci-e2e / e2e-checks`

Strict mode prerequisite:

- `.github/workflows/ci-e2e.yml` must run on pull requests so
  `ci-e2e / e2e-checks` is produced before merge.

## Policy-as-Code Helper

Render strict policy payload:

```bash
scripts/branch_protection_strict.sh --render --repo posterity-ventures/Gatekeeper
```

Verify current settings:

```bash
scripts/branch_protection_strict.sh --verify --repo posterity-ventures/Gatekeeper
```

Apply strict settings (requires admin rights in GitHub):

```bash
scripts/branch_protection_strict.sh --apply --repo posterity-ventures/Gatekeeper
```

If apply fails with HTTP 403:

- GitHub may require repository visibility/plan support for this endpoint.
- Use `--render` to keep policy-as-code and apply equivalent settings manually in
  repository Settings -> Branches/Rulesets.

## Preview Tag Ruleset (Recommended)

Tag target:

- `preview/v*`

Enable:

- Restrict tag creation/update to maintainers/release managers.
- Disallow tag deletion for non-admins.

Release workflow dependency:

- `.github/workflows/release-preview.yml` triggers only on `preview/v*`.

## Operational Notes

- `ci-fast` is the merge gate for fast feedback.
- `ci-e2e` runs on `main` push, nightly schedule, and manual dispatch.
- Release preview artifacts are internal-only in this stage; no `npm publish`.
