# Contributing to Gatekeeper

Thanks for your interest in contributing. This document covers the essentials.

## Before You Start

- Check [open issues](https://github.com/posterity-ventures/Gatekeeper/issues) to avoid duplicate work.
- For significant changes, open a feature request issue first to align on scope.
- For security vulnerabilities, see [SECURITY.md](SECURITY.md) — do not open a public issue.

## Development Setup

**Prerequisites:** Go 1.24+, Docker, Node.js 20+.

```bash
# Clone and build
git clone https://github.com/posterity-ventures/Gatekeeper.git
cd Gatekeeper

# Generate dev keypair and sign the default rulepack
./scripts/gen-dev-keypair.sh
./scripts/sign-rulepack.sh

# Run fast checks
./scripts/ci_fast.sh

# Run full integration tests
./scripts/ci_e2e.sh
```

## Branching

- Branch from `main`.
- Use descriptive branch names: `fix/rulepack-signature-validation`, `feat/per-domain-egress`.
- PRs target `main`.

## Code Style

- Go: `gofmt`, `go vet`, standard idioms. No custom linter config — keep it simple.
- Tests: add unit tests for policy logic, integration tests for API endpoints.
- Commits: short imperative subject line (`Fix rulepack reload race`), body for context.

## CI Requirements

All PRs must pass:
- `ci-fast` — build, unit tests, static analysis.
- `ci-e2e` — full Docker-based integration test suite.

Squash merges only. Merge commits are not allowed.

## Policy and Rulepack Changes

If you modify `rulepacks/default/policy.yaml`, you must re-sign it:

```bash
./scripts/sign-rulepack.sh
```

Signature verification is enforced at server startup. Unsigned or incorrectly signed rulepacks will cause the server to refuse to start.

## Architecture Constraints

Read `docs/ARCHITECTURE.md` before changing core components. Key invariants:

- Policy is the source of truth. No bypass paths.
- Tokens only satisfy `ASK`; they never override `DENY` or `BLOCKED`.
- Runner sandbox defenses remain active after approval.

## Questions

Open a [Discussion](https://github.com/posterity-ventures/Gatekeeper/discussions) or file a [Pilot/Support request](https://github.com/posterity-ventures/Gatekeeper/issues/new?template=pilot_support.yml).
