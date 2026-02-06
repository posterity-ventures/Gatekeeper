# Release Preview Process

Gatekeeper preview releases produce internal, traceable artifacts without
publishing to npm.

## Trigger

- Git tag format: `preview/vX.Y.Z`
- Workflow: `.github/workflows/release-preview.yml`

## Outputs

For each preview tag, the pipeline creates:

- SDK tarball from `npm pack` (`sdk/js`)
- `SHA256SUMS` checksum file
- `release-preview.json` metadata manifest

`release-preview.json` includes machine-readable install fields:

- `package.name`
- `package.version`
- `files.tarball`
- `artifacts[].sha256`
- `install.verify_checksum_by_default`

Artifacts are uploaded to:

- GitHub Action artifacts
- GitHub prerelease assets for the tag

## Local Dry Run

```bash
scripts/release_preview.sh --tag preview/v0.1.0
```

Artifacts are placed under:

- `dist/release-preview/`

## Consume Preview Artifact (Internal)

Install from GitHub release assets:

```bash
scripts/install_preview_sdk.sh --tag preview/v0.1.0
```

Install from a local artifact directory (offline/internal testing):

```bash
scripts/install_preview_sdk.sh \
  --tag preview/v0.1.0 \
  --artifact-dir dist/release-preview/preview-v0.1.0
```

Run deterministic install + smoke test:

```bash
scripts/test_preview_sdk_install.sh
```

## Validation Gates

Before packaging, `scripts/release_preview.sh` executes:

- `scripts/test_sdk_js_packaging.sh`

This enforces package shape parity with CI expectations.

## Security/Policy Notes

- `npm publish` is intentionally not executed in preview flow.
- Tag namespace `preview/v*` distinguishes non-production artifacts.
- `scripts/install_preview_sdk.sh` verifies `SHA256SUMS` by default.

## Rollback

If a preview artifact is invalid:

1. Publish a corrected preview tag (for example `preview/v0.1.1`).
2. Reinstall via `scripts/install_preview_sdk.sh --tag preview/v0.1.1`.
3. Stop using the older preview tag in internal environments.
