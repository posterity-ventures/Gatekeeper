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
- `release-preview.json` metadata

Artifacts are uploaded to:

- GitHub Action artifacts
- GitHub prerelease assets for the tag

## Local Dry Run

```bash
scripts/release_preview.sh --tag preview/v0.1.0
```

Artifacts will be placed under:

- `dist/release-preview/`

## Validation Gates

Before packaging, `scripts/release_preview.sh` executes:

- `scripts/test_sdk_js_packaging.sh`

This enforces package shape parity with CI expectations.

## Security/Policy Notes

- `npm publish` is intentionally not executed in preview flow.
- Tag namespace `preview/v*` distinguishes non-production artifacts.
- Consumers should verify `SHA256SUMS` before use.
