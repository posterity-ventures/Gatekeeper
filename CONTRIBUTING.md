# Contributing to Gatekeeper

Thank you for your interest in contributing to Gatekeeper. This guide covers
everything you need to get started.

## Prerequisites

- **Go 1.22+** — [install](https://go.dev/dl/)
- **make** — available on macOS and most Linux distributions
- **Git** — configured with your name and email

## Getting Started

1. **Fork** the repository on GitHub.
2. **Clone** your fork locally:
   ```bash
   git clone https://github.com/<your-username>/Gatekeeper.git
   cd Gatekeeper
   ```
3. **Create a branch** from `main`:
   ```bash
   git checkout -b your-branch-name
   ```

## Development Workflow

### Code Style

- Run `go fmt ./...` before committing.
- Run `go vet ./...` to catch common issues.
- Follow existing patterns in the codebase — consistency matters more than
  personal preference.

### Running Tests

All tests must pass before submitting a PR:

```bash
go test ./... -count=1
```

For fast CI-equivalent checks:

```bash
scripts/ci_fast.sh
```

### Rulepack Changes

If your change modifies anything under `rulepacks/`, you **must** re-sign the
rulepack. Unsigned or incorrectly signed rulepacks will fail verification at
startup.

```bash
./scripts/gen-dev-keypair.sh   # one-time: generate a dev signing keypair
./scripts/sign-rulepack.sh     # re-sign after any rulepack modification
```

## Commit Messages

Follow the existing commit style:

- Use the **imperative mood** in the subject line ("Add feature" not "Added feature").
- Keep the subject line under 72 characters.
- Separate subject from body with a blank line.
- Reference relevant issues (e.g., `Fixes #42`).

If your contribution was AI-assisted, include:

```
Co-Authored-By: <tool-name> <noreply@example.com>
```

## DCO Sign-Off

All contributions must include a Developer Certificate of Origin sign-off line
in each commit message. This certifies that you have the right to submit the
work under the project's open-source license.

Add the sign-off automatically with the `-s` flag:

```bash
git commit -s -m "Add new policy rule for network actions"
```

This appends a line like:

```
Signed-off-by: Your Name <your.email@example.com>
```

By signing off, you agree to the [DCO](https://developercertificate.org/).

## Submitting a Pull Request

1. Push your branch to your fork.
2. Open a pull request against `main` in the upstream repository.
3. Fill out the PR template — describe what changed, why, and how to test it.
4. Ensure CI passes (all tests green, no lint errors).
5. Respond to review feedback.

### Before Opening Large PRs

For significant changes (new features, architectural modifications), please
**open a feature request issue first** to discuss the approach. This avoids
wasted effort if the direction needs adjustment.

## Reporting Issues

- **Bugs**: Use the [bug report template](https://github.com/k2-security/Gatekeeper/issues/new?template=bug_report.yml).
- **Feature requests**: Use the [feature request template](https://github.com/k2-security/Gatekeeper/issues/new?template=feature_request.yml).
- **Security vulnerabilities**: See [SECURITY.md](SECURITY.md) — do **not** open a public issue.

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md).
By participating, you agree to uphold its standards.

## License

By contributing, you agree that your contributions will be licensed under the
[Apache License 2.0](LICENSE).
