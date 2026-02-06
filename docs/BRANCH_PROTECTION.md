# Branch Protection Baseline

This document defines the branch-protection profiles and compliance checks for
Gatekeeper.

## Goals

- Protect `main` from unvalidated merges.
- Keep required check names stable and explicit.
- Make branch-policy drift detectable and reversible.

## Required Status Check Names

GitHub required checks must use these exact contexts:

- `ci-fast / fast-checks`
- `ci-e2e / e2e-checks`

If workflow or job names change, update:

- `.github/workflows/ci-fast.yml`
- `.github/workflows/ci-e2e.yml`
- `docs/CI.md`
- this document

## Policy Profiles

Profile `solo`:

- required approvals: `0`
- strict required checks: enabled
- required check contexts: `ci-fast / fast-checks`, `ci-e2e / e2e-checks`

Profile `strict`:

- required approvals: `1`
- strict required checks: enabled
- required check contexts: `ci-fast / fast-checks`, `ci-e2e / e2e-checks`

Shared controls in both profiles:

- dismiss stale approvals
- enforce admins
- block force pushes/deletions
- require linear history
- require conversation resolution

## Policy-as-Code Commands

Render payload:

```bash
scripts/branch_protection_profile.sh --render --profile solo --repo posterity-ventures/Gatekeeper
```

Verify live settings:

```bash
scripts/branch_protection_profile.sh --verify --profile solo --repo posterity-ventures/Gatekeeper
scripts/branch_protection_profile.sh --verify --profile strict --repo posterity-ventures/Gatekeeper
```

Apply profile (requires repo admin rights):

```bash
scripts/branch_protection_profile.sh --apply --profile solo --repo posterity-ventures/Gatekeeper
scripts/branch_protection_profile.sh --apply --profile strict --repo posterity-ventures/Gatekeeper
```

Backward-compatible strict helper:

```bash
scripts/branch_protection_strict.sh --verify --repo posterity-ventures/Gatekeeper
```

## Compliance Workflow

Workflow:

- `.github/workflows/compliance-branch-protection.yml`

Triggers:

- `schedule`
- `workflow_dispatch`

Behavior:

- verifies live branch protection against selected profile
- fails on drift (missing checks, wrong approval count, relaxed controls)

## Rollback

If a temporary policy change is needed, restore baseline with:

```bash
scripts/branch_protection_profile.sh --apply --profile solo --repo posterity-ventures/Gatekeeper
```

For stricter gating after review capacity is available:

```bash
scripts/branch_protection_profile.sh --apply --profile strict --repo posterity-ventures/Gatekeeper
```

## Preview Tag Ruleset (Recommended)

Tag target:

- `preview/v*`

Enable:

- restrict tag creation/update to maintainers/release managers
- disallow tag deletion for non-admins

Release workflow dependency:

- `.github/workflows/release-preview.yml` triggers only on `preview/v*`
