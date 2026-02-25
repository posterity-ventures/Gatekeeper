# Security Policy

## Supported Versions

Gatekeeper is currently in preview. Security fixes are applied to the latest release on `main`.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately via GitHub's security advisory feature:

1. Go to [Security Advisories](https://github.com/posterity-ventures/Gatekeeper/security/advisories/new)
2. Describe the issue, affected component, and steps to reproduce.
3. We will acknowledge within 48 hours and work with you on a fix timeline.

## Scope

In-scope:
- Policy engine bypass (actions being ALLOW'd when policy says DENY or ASK)
- Approval token forgery or replay
- Sandbox escape in the runner
- Audit log tampering or integrity bypass
- Injection via MCP tool inputs/outputs
- Authentication/authorization flaws in the REST API

Out-of-scope:
- Denial of service on local dev instances
- Issues requiring physical access to the host
- Issues in third-party agent software (Claude Code, Cline, etc.) — report those upstream

## Disclosure Policy

We follow coordinated disclosure. We ask for a reasonable embargo period (typically 90 days) while we prepare a fix and advisory.
