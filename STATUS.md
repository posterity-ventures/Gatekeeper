# STATUS

## Definition Of Done

- Milestone 1 complete: local OpenClaw hardening setup + doctor flows are implemented and tested.
- Milestone 2 complete: lightweight SDK skeleton exists with runnable automated tests.
- Milestone 3 complete: docs and README provide an end-to-end local hardening workflow and explicit validation commands.
- Milestone 4 complete: JS SDK has live MCP/API contract coverage with deterministic test script.
- Milestone 5 complete: one-command first-run onboarding exists and is validated end-to-end.
- Milestone 6 complete: SDK package metadata and dry-run packaging validation are in place.
- Milestone 7 complete: CI lanes are split into fast + e2e workflows and script entrypoints.
- Milestone 8 complete: preview-tag release automation produces internal artifacts + checksums.
- Milestone 9 complete: Gatekeeper doctor and operations runbook are implemented and validated.
- Milestone 10 complete: branch protection policy, CI check naming conventions, and README badges are wired.
- Milestone 11 complete: strict merge-gate enforcement artifacts are implemented and active on `posterity-ventures/Gatekeeper`.
- Milestone 12 complete: branch protection profile automation and compliance drift workflow are implemented.
- Milestone 13 complete: bootstrap onboarding and structured doctor diagnostics are implemented.
- Milestone 14 complete: preview SDK artifact install path and smoke validation are implemented.
- Milestone 15 complete: signed approval artifacts, replay defense, and monotone capability envelopes are implemented.
- Milestone 16 complete: tamper-evident audit chaining and verification tooling are implemented.
- Milestone 17 complete: fail-closed `net.fetch` egress drift enforcement and policy tests are implemented.
- Validation is green for all milestone test commands listed below.

## Milestones

1. Local hardening UX (`setup` + `doctor`)
2. Lightweight SDK skeleton (`sdk/js`)
3. Documentation + onboarding polish
4. SDK live contract testing
5. One-command local onboarding
6. SDK packaging readiness
7. CI gate segmentation
8. Preview release pipeline
9. Operator doctor + runbook hardening
10. Branch protection + badge wiring
11. Strict merge-gate enforcement
12. Branch protection profiles + drift automation
13. Bootstrap UX + structured doctor diagnostics
14. Internal preview install + consumer smoke path
15. Signed approval artifacts + monotone envelopes
16. Tamper-evident audit chain + verifier
17. Controlled `net.fetch` + fail-closed egress drift

## Risks

- OpenClaw config format drift across versions can break automation.
- Users may have partial or custom OpenClaw configs that require safe merge behavior.
- Local environments may miss optional tooling (`jq`, `npm`) and reduce setup reliability.
- SDK surface may drift from MCP behavior if not covered by contract tests.
- Docker Compose feature compatibility (`!reset`) must be available for workspace override behavior.
- Package publishing may require npm org ownership/auth outside this repository.
- GitHub-hosted runners may have transient Docker pull/build flakiness.
- Branch protection settings can drift from workflow/job naming if not kept in sync.
- GitHub branch-protection API availability may be restricted by repo plan/visibility.

## Non-trivial Decision 1 (Milestone 1)

Goal: choose implementation vehicle for local hardening setup/doctor.

Option 1: New Go CLI in Gatekeeper API binary  
Option 2: Shell scripts with `jq` (zero compile, easy local use)  
Option 3: Node CLI package

Chosen: Option 2.

Why:

- Fastest to deliver and easiest to run on machines already using OpenClaw tooling.
- Deterministic and transparent file mutations via `jq`.
- Keeps runtime dependency surface light and avoids introducing another compiled binary in this milestone.

## Milestone 1 Plan

- Add `scripts/openclaw_harden_setup.sh`
- Add `scripts/openclaw_harden_doctor.sh`
- Add deterministic `scripts/test_openclaw_hardening_local.sh`
- Validate by running:
  - `scripts/test_openclaw_hardening_local.sh`
  - `scripts/test_openclaw_security.sh`
  - `scripts/test_openclaw_docker.sh`

## Milestone 1 Result

### What Changed

- Added local hardening setup script:
  - `scripts/openclaw_harden_setup.sh`
- Added hardening doctor script:
  - `scripts/openclaw_harden_doctor.sh`
- Added deterministic local validation:
  - `scripts/test_openclaw_hardening_local.sh`
- Setup script now:
  - builds plugin artifact if missing
  - merges hardening config into OpenClaw config
  - enforces `group:openclaw` deny + `gk.*` allow surface
  - configures plugin entry `openclaw-plugin`

### How To Test

- `scripts/test_openclaw_hardening_local.sh`
- `scripts/test_openclaw_security.sh`
- `scripts/test_openclaw_docker.sh`

### Next Steps

- Milestone 2: add lightweight SDK skeleton with automated tests.

## Non-trivial Decision 2 (Milestone 2)

Goal: choose where/how to ship the first SDK slice.

Option 1: fold SDK helpers into `openclaw-plugin` only  
Option 2: standalone zero-dependency JS SDK under `sdk/js`  
Option 3: first-party Go SDK only

Chosen: Option 2.

Why:

- Lowest-friction for local OpenClaw users and other JS-based tools.
- Keeps API small and testable without coupling to plugin internals.
- No compile step required; easy to adopt incrementally.

## Milestone 2 Result

### What Changed

- Added standalone JS SDK skeleton:
  - `sdk/js/index.js`
  - `sdk/js/index.test.js`
  - `sdk/js/package.json`
  - `sdk/js/README.md`
- Implemented client primitives:
  - `listTools(...)`
  - `callTool(...)`
  - `waitForApproval(...)`
  - `callWithApproval(...)`
- Added SDK error types:
  - `GatekeeperError`
  - `ApprovalTimeoutError`

### How To Test

- `node --test sdk/js/index.test.js`
- `go test ./...`

### Next Steps

- Milestone 3: tighten onboarding docs around local hardening flow + validation commands.

## Non-trivial Decision 3 (Milestone 3)

Goal: choose documentation/onboarding shape for local OpenClaw hardening.

Option 1: place all onboarding details directly in `README.md`  
Option 2: keep `README.md` concise and link to `docs/OPENCLAW_INTEGRATION.md` as the full flow  
Option 3: add a new interactive onboarding script and keep docs minimal

Chosen: Option 2.

Why:

- Preserves a short primary README while still giving complete operator guidance.
- Keeps security-sensitive operational details centralized in one integration doc.
- Avoids shipping extra runtime code solely for documentation flow.

## Milestone 3 Plan

- Update `README.md` with hardening workflow entrypoint and validation commands.
- Update `docs/OPENCLAW_INTEGRATION.md` to make `openclaw_harden_setup.sh` + `openclaw_harden_doctor.sh` the recommended local path.
- Re-run milestone validation commands and record final status.

## Milestone 3 Result

### What Changed

- Updated `README.md` with:
  - local OpenClaw hardening runbook (`openclaw_harden_setup.sh` + `openclaw_harden_doctor.sh`)
  - explicit validation commands for hardening and container checks
  - JS SDK test entrypoint (`node --test sdk/js/index.test.js`)
- Updated `docs/OPENCLAW_INTEGRATION.md` so the recommended local flow is script-based hardening + doctor verification.
- Kept manual JSON editing as fallback only.

### How To Test

- `node --test sdk/js/index.test.js`
- `go test ./...`
- `scripts/test_openclaw_hardening_local.sh`
- `scripts/test_openclaw_security.sh`
- `scripts/test_openclaw_docker.sh`

### Validation Outcomes

- `node --test sdk/js/index.test.js`: PASS (`4/4`)
- `go test ./...`: PASS
- `scripts/test_openclaw_hardening_local.sh`: PASS
- `scripts/test_openclaw_security.sh`: PASS
- `scripts/test_openclaw_docker.sh`: PASS

### Next Steps

- Optional Milestone 4 proposal: publish SDK package metadata and add contract tests against a live MCP container.

## Non-trivial Decision 4 (Milestone 4)

Goal: choose how to validate the SDK against real MCP behavior.

Option 1: rely only on mocked unit tests  
Option 2: run Node integration tests against localhost MCP/API containers  
Option 3: reuse only shell-based integration scripts without SDK test coverage

Chosen: Option 2.

Why:

- Exercises the exact JS SDK surface (`listTools`, `callTool`, `waitForApproval`) against live services.
- Catches JSON-RPC/HTTP behavior drift that mocks cannot.
- Keeps results deterministic via one script that provisions the stack and runs tests.

## Milestone 4 Result

### What Changed

- Added live SDK integration test:
  - `sdk/js/integration.test.js`
- Added deterministic runner:
  - `scripts/test_sdk_js_contract.sh`
- Updated SDK docs:
  - `sdk/js/README.md`
- Updated root README with contract test command:
  - `README.md`

### How To Test

- `scripts/test_sdk_js_contract.sh`
- `node --test sdk/js/index.test.js`
- `go test ./...`

### Validation Outcomes

- `scripts/test_sdk_js_contract.sh`: PASS
- `node --test sdk/js/index.test.js`: PASS (`4/4`)
- `go test ./...`: PASS

### Next Steps

- Milestone 5: ship a one-command first-run workflow for local OpenClaw hardening.

## Non-trivial Decision 5 (Milestone 5)

Goal: choose the user-facing onboarding form for local hardening.

Option 1: docs-only onboarding (no automation)  
Option 2: first-run script that orchestrates stack start + hardening + doctor + smoke check  
Option 3: build a full dedicated CLI app

Chosen: Option 2.

Why:

- Lowest operational friction for first-time users.
- Reuses existing hardened setup/doctor scripts instead of duplicating logic.
- Delivers immediate pass/fail signal with actionable output.

## Milestone 5 Result

### What Changed

- Added one-command onboarding:
  - `scripts/openclaw_first_run.sh`
- Added deterministic onboarding test:
  - `scripts/test_openclaw_first_run.sh`
- Fixed workspace override mounting for local mode:
  - `docker-compose.workspace.yml` uses `tmpfs: !reset` to avoid `/workspace` mount conflicts.
- Updated docs and runbooks:
  - `README.md`
  - `docs/OPENCLAW_INTEGRATION.md`

### How To Test

- `scripts/test_openclaw_first_run.sh`
- `scripts/test_sdk_js_contract.sh`
- `node --test sdk/js/index.test.js`
- `go test ./...`

### Validation Outcomes

- `scripts/test_openclaw_first_run.sh`: PASS
- `scripts/test_sdk_js_contract.sh`: PASS
- `node --test sdk/js/index.test.js`: PASS (`4/4`)
- `go test ./...`: PASS

### Next Steps

- Optional Milestone 6: package and version the JS SDK for publish/upgrade workflows.

## Non-trivial Decision 6 (Milestone 6)

Goal: choose packaging strategy for the JS SDK.

Option 1: keep SDK private/internal only (no package workflow)  
Option 2: make package publish-ready with dry-run validation in-repo  
Option 3: publish immediately to npm from this run

Chosen: Option 2.

Why:

- Provides immediate confidence in package shape without requiring external credentials.
- Keeps release mechanics deterministic and testable inside the repo.
- Unblocks future publish automation while avoiding premature registry writes.

## Milestone 6 Result

### What Changed

- Updated SDK package metadata and scripts:
  - `sdk/js/package.json`
- Added changelog:
  - `sdk/js/CHANGELOG.md`
- Added deterministic packaging validation script:
  - `scripts/test_sdk_js_packaging.sh`
- Updated SDK and root docs with packaging command:
  - `sdk/js/README.md`
  - `README.md`

### How To Test

- `scripts/test_sdk_js_packaging.sh`
- `node --test sdk/js/index.test.js sdk/js/integration.test.js`
- `go test ./...`

### Validation Outcomes

- `scripts/test_sdk_js_packaging.sh`: PASS
- `node --test sdk/js/index.test.js sdk/js/integration.test.js`: PASS (`5/5`)
- `go test ./...`: PASS

### Next Steps

- Optional Milestone 7: add CI job to run `scripts/test_sdk_js_packaging.sh` and publish on tagged releases.

## Non-trivial Decision 7 (Milestone 7)

Goal: choose how to enforce merge confidence without slowing down all commits.

Option 1: single monolithic CI workflow for everything  
Option 2: split CI into `fast` (PR) and `e2e` (main/nightly) lanes  
Option 3: keep script-only checks with no CI workflows

Chosen: Option 2.

Why:

- Preserves fast PR feedback while keeping deeper coverage on protected branches.
- Keeps command ownership in scripts (YAML remains orchestration-only).
- Reduces operational risk from long running jobs on every PR push.

## Milestone 7 Result

### What Changed

- Added CI wrappers:
  - `scripts/ci_fast.sh`
  - `scripts/ci_e2e.sh`
- Added GitHub workflows:
  - `.github/workflows/ci-fast.yml`
  - `.github/workflows/ci-e2e.yml`
- Added CI policy doc:
  - `docs/CI.md`

### How To Test

- `scripts/ci_fast.sh`
- `scripts/ci_e2e.sh`

### Validation Outcomes

- `scripts/ci_fast.sh`: PASS
- `scripts/ci_e2e.sh`: PASS

### Next Steps

- Milestone 8: add preview-tag release automation with reproducible artifacts.

## Non-trivial Decision 8 (Milestone 8)

Goal: choose distribution strategy for near-term SDK releases.

Option 1: publish directly to public npm from CI  
Option 2: internal preview artifacts on `preview/v*` tags with checksums  
Option 3: keep only local/manual packaging

Chosen: Option 2.

Why:

- Produces traceable release artifacts without public registry blast radius.
- Keeps release process testable and auditable in-repo.
- Supports internal adoption while holding back public publish until policy is ready.

## Milestone 8 Result

### What Changed

- Added release orchestration script:
  - `scripts/release_preview.sh`
- Added release workflow:
  - `.github/workflows/release-preview.yml`
- Added release process docs:
  - `docs/RELEASE_PREVIEW.md`

### How To Test

- `scripts/release_preview.sh --tag preview/v0.1.0 --out-dir dist/release-preview/preview-v0.1.0`

### Validation Outcomes

- Preview artifact build: PASS
- Generated files:
  - `dist/release-preview/preview-v0.1.0/gatekeeper-sdk-js-0.1.0.tgz`
  - `dist/release-preview/preview-v0.1.0/SHA256SUMS`
  - `dist/release-preview/preview-v0.1.0/release-preview.json`

### Next Steps

- Milestone 9: add operator doctor checks and incident runbook.

## Non-trivial Decision 9 (Milestone 9)

Goal: choose operator guardrails implementation shape.

Option 1: docs-only runbook without active checks  
Option 2: executable `gatekeeper_doctor.sh` + deterministic test + runbook  
Option 3: build a new service/UI diagnostics panel first

Chosen: Option 2.

Why:

- Gives operators immediate pass/fail diagnostics with low implementation overhead.
- Keeps checks scriptable for CI and local triage.
- Aligns with existing hardened script workflow already used in this repo.

## Milestone 9 Result

### What Changed

- Added doctor command:
  - `scripts/gatekeeper_doctor.sh`
- Added deterministic doctor test:
  - `scripts/test_gatekeeper_doctor.sh`
- Added operator runbook:
  - `docs/OPERATIONS_RUNBOOK.md`
- Updated onboarding docs:
  - `README.md`
  - `docs/OPENCLAW_INTEGRATION.md`

### How To Test

- `scripts/test_gatekeeper_doctor.sh`
- `scripts/gatekeeper_doctor.sh --openclaw-config openclaw-config/local.json`

### Validation Outcomes

- `scripts/test_gatekeeper_doctor.sh`: PASS
- Doctor negative path checks (broken MCP URL, broken health URL): PASS (non-zero as expected)

### Next Steps

- Optional Milestone 10: add branch protection policy doc + badge wiring for required checks.

## Non-trivial Decision 10 (Milestone 10)

Goal: choose how to encode branch protection and CI visibility conventions.

Option 1: keep settings implicit in maintainer tribal knowledge  
Option 2: codify policy in docs + stable required-check names + README badges  
Option 3: build custom admin automation first

Chosen: Option 2.

Why:

- Makes merge/release governance auditable and reproducible.
- Reduces onboarding friction by surfacing CI health in README.
- Keeps implementation lightweight while aligning with GitHub-native controls.

## Milestone 10 Result

### What Changed

- Added branch protection baseline:
  - `docs/BRANCH_PROTECTION.md`
- Added CI naming convention section:
  - `docs/CI.md`
- Added workflow badges + branch protection doc link:
  - `README.md`

### How To Test

- `scripts/ci_fast.sh`
- verify required checks exist in GitHub settings with exact names:
  - `fast-checks`
  - `e2e-checks` (strict mode)

### Validation Outcomes

- `scripts/ci_fast.sh`: PASS
- README badge links resolve to configured workflow files:
  - `.github/workflows/ci-fast.yml`
  - `.github/workflows/ci-e2e.yml`
  - `.github/workflows/release-preview.yml`

### Next Steps

- Optional Milestone 11: enforce strict mode branch ruleset (`ci-e2e` required before merge) once runtime/cost budget is approved.

## Non-trivial Decision 11 (Milestone 11)

Goal: choose implementation approach for strict merge-gate enforcement.

Option 1: docs-only strict policy recommendation  
Option 2: policy-as-code helper script (`render/verify/apply`) + PR-triggered e2e check  
Option 3: defer strict mode until manual admin actions only

Chosen: Option 2.

Why:

- Makes strict policy testable and auditable in-repo.
- Produces enforceable required check contexts before merge (`ci-e2e` on PR).
- Preserves manual fallback if GitHub API apply is restricted.

## Milestone 11 Result

### What Changed

- Enabled e2e workflow on pull requests:
  - `.github/workflows/ci-e2e.yml`
- Added strict branch protection helper:
  - `scripts/branch_protection_strict.sh`
- Added deterministic strict payload test:
  - `scripts/test_branch_protection_policy.sh`
- Added strict policy test into fast CI lane:
  - `scripts/ci_fast.sh`
- Updated docs:
  - `docs/BRANCH_PROTECTION.md`
  - `docs/CI.md`
  - `README.md`

### How To Test

- `scripts/test_branch_protection_policy.sh`
- `scripts/ci_fast.sh`
- `scripts/branch_protection_strict.sh --verify --repo posterity-ventures/Gatekeeper`
- `scripts/branch_protection_strict.sh --apply --repo posterity-ventures/Gatekeeper`

### Validation Outcomes

- `scripts/test_branch_protection_policy.sh`: PASS
- `scripts/ci_fast.sh`: PASS
- Strict verify against live repo: COMPLIANT (`posterity-ventures/Gatekeeper`)
- Strict apply attempt: PASS (`posterity-ventures/Gatekeeper`)
- Repository transfer complete:
  - from `RedBull2001/Gatekeeper`
  - to `posterity-ventures/Gatekeeper`

### Next Steps

- Milestone 12: add profile-based branch protection policy and scheduled compliance verification.

## Non-trivial Decision 12 (Milestone 12)

Goal: choose how to support merge flexibility without losing deterministic branch controls.

Option 1: single strict branch policy only  
Option 2: profile-based policy (`solo`, `strict`) + drift verification workflow  
Option 3: manual GitHub settings only

Chosen: Option 2.

Why:

- Supports low-friction merges (`solo`) and stricter review posture (`strict`) with one policy engine.
- Keeps branch policy reproducible and testable in-repo.
- Adds scheduled verification to catch settings drift early.

## Milestone 12 Result

### What Changed

- Added profile-aware policy script:
  - `scripts/branch_protection_profile.sh`
- Kept strict helper aligned via compatibility wrapper:
  - `scripts/branch_protection_strict.sh`
- Added compliance workflow:
  - `.github/workflows/compliance-branch-protection.yml`
- Updated branch protection documentation:
  - `docs/BRANCH_PROTECTION.md`
  - `docs/CI.md`
- Updated deterministic payload tests:
  - `scripts/test_branch_protection_policy.sh`

### How To Test

- `scripts/branch_protection_profile.sh --verify --profile solo --repo posterity-ventures/Gatekeeper`
- `scripts/branch_protection_profile.sh --verify --profile strict --repo posterity-ventures/Gatekeeper`
- `scripts/test_branch_protection_policy.sh`
- `scripts/ci_fast.sh`

### Validation Outcomes

- Profile payload test: PASS
- Profile verify/apply flow: PASS for both `solo` and `strict` profiles
- Compliance workflow added for scheduled drift detection

### Next Steps

- Milestone 13: add one-command bootstrap and structured doctor output for operations tooling.

## Non-trivial Decision 13 (Milestone 13)

Goal: choose the fastest operator UX improvement with low implementation risk.

Option 1: keep current multi-script manual onboarding  
Option 2: add a unified bootstrap script plus machine-readable doctor output  
Option 3: build full UI onboarding first

Chosen: Option 2.

Why:

- Delivers immediate usability gains while preserving existing hardened scripts.
- Keeps diagnostics consumable by support tooling and CI.
- Avoids heavy dependencies or service-level changes.

## Milestone 13 Result

### What Changed

- Added one-command bootstrap flow:
  - `scripts/gatekeeper_bootstrap.sh`
- Enhanced doctor script with structured output and stable exit codes:
  - `scripts/gatekeeper_doctor.sh`
  - `--format text|json`
  - exit codes: `0`, `3`, `10`
- Added deterministic bootstrap test:
  - `scripts/test_gatekeeper_bootstrap.sh`
- Extended doctor tests for JSON contract:
  - `scripts/test_gatekeeper_doctor.sh`
- Updated docs:
  - `README.md`
  - `docs/OPERATIONS_RUNBOOK.md`
  - `docs/OPENCLAW_INTEGRATION.md`
  - `docs/CI.md`

### How To Test

- `scripts/test_gatekeeper_bootstrap.sh`
- `scripts/test_gatekeeper_doctor.sh`
- `scripts/test_openclaw_first_run.sh`
- `scripts/ci_e2e.sh`

### Validation Outcomes

- Bootstrap dry-run test: PASS
- Doctor text + JSON contract tests: PASS
- Doctor negative path JSON includes remediation details: PASS

### Next Steps

- Milestone 14: add internal preview artifact install helper and consumer smoke validation.

## Non-trivial Decision 14 (Milestone 14)

Goal: improve internal SDK adoption without public package publishing.

Option 1: keep artifact-only output with no install helper  
Option 2: add artifact install helper + deterministic smoke test  
Option 3: publish npm beta

Chosen: Option 2.

Why:

- Preserves internal-preview-only policy while making adoption materially easier.
- Adds repeatable validation that installed preview artifacts are usable.
- Avoids public registry blast radius.

## Milestone 14 Result

### What Changed

- Added preview artifact install helper:
  - `scripts/install_preview_sdk.sh`
- Added preview install smoke test:
  - `scripts/test_preview_sdk_install.sh`
- Extended preview release metadata contract:
  - `scripts/release_preview.sh`
  - additional fields in `release-preview.json` (`package`, `files`, `install`, `sha256`)
- Updated docs:
  - `docs/RELEASE_PREVIEW.md`
  - `README.md`
  - `docs/CI.md`

### How To Test

- `scripts/release_preview.sh --tag preview/v0.1.0 --out-dir dist/release-preview/preview-v0.1.0`
- `scripts/test_preview_sdk_install.sh`
- `scripts/test_sdk_js_packaging.sh`
- `scripts/ci_fast.sh`

### Validation Outcomes

- Preview artifact install helper: PASS (local artifact path)
- Preview consumer smoke call (`listTools`) after install: PASS
- Packaging parity test remains green: PASS

## Non-trivial Decision 15 (Milestone 15)

Goal: choose how to harden approval handoff semantics without introducing heavyweight identity infrastructure.

Option 1: keep opaque token IDs only  
Option 2: immediate full mTLS/SPIFFE rollout  
Option 3: signed approval artifacts + monotone scope checks + replay cache

Chosen: Option 3.

Why:

- Adds cryptographic binding and replay defense now with minimal infra cost.
- Preserves current shared-secret deployment model.
- Enforces non-escalating capability issuance with deterministic rejects.

## Milestone 15 Result

### What Changed

- Added signed approval artifact support:
  - `api/internal/approvals/signer.go`
  - `api/internal/approvals/verify.go`
- Added replay validation tests:
  - `api/internal/approvals/signer_test.go`
- Added token claims helpers and scope hashing:
  - `api/internal/tokens/claims.go`
  - `api/internal/tokens/claims_test.go`
- Extended token model with claim-like fields (`jti`, `nonce`, `parent_scope_hash`):
  - `api/internal/model/types.go`
  - `api/internal/tokens/store.go`
- Enforced monotone scoped approvals in API approve flow:
  - reject scope widening with `capability_escalation`
  - optional signed artifact verification in `approve` path
  - `api/cmd/gatekeeper/main.go`
  - `api/cmd/gatekeeper/main_test.go`

### How To Test

- `go test ./api/internal/approvals -run TestApprovalArtifactReplay -count=1`
- `go test ./api/internal/tokens -run TestScopeCannotEscalate -count=1`
- `go test ./api/cmd/gatekeeper -run TestHandleApproveRejectsCapabilityEscalation -count=1`

### Validation Outcomes

- Approval artifact replay test: PASS
- Scope escalation test: PASS
- API capability escalation reject path: PASS

## Non-trivial Decision 16 (Milestone 16)

Goal: choose audit integrity approach with low operational overhead.

Option 1: keep plain JSONL only  
Option 2: external ledger/database  
Option 3: hash-chained JSONL with local verifier

Chosen: Option 3.

Why:

- Keeps deployment simple and self-hosted-friendly.
- Makes tampering independently detectable.
- Adds deterministic CI/operator verification without extra services.

## Milestone 16 Result

### What Changed

- Reworked audit logger to emit chain metadata:
  - `seq`, `chain_id`, `prev_hash`, `entry_hash`
  - `api/internal/audit/audit.go`
- Added chain verifier and typed verification errors:
  - `api/internal/audit/verify.go`
- Added audit integrity tests:
  - `api/internal/audit/audit_test.go`
- Added verifier CLI + fixture helper:
  - `api/cmd/auditverify/main.go`
  - `api/cmd/auditfixture/main.go`
- Added operator scripts:
  - `scripts/verify_audit_chain.sh`
  - `scripts/test_verify_audit_chain.sh`
- Added `scripts/test_verify_audit_chain.sh` into fast CI lane:
  - `scripts/ci_fast.sh`

### How To Test

- `scripts/test_verify_audit_chain.sh`
- `go test ./api/internal/audit -count=1`
- `scripts/verify_audit_chain.sh /var/log/gatekeeper/audit.jsonl` (on running stack)

### Validation Outcomes

- Chain verification positive path: PASS
- Tamper detection path: PASS
- Fast CI lane includes verifier test and stays green: PASS

## Non-trivial Decision 17 (Milestone 17)

Goal: enable `net.fetch` with stronger runtime fail-closed guarantees.

Option 1: rely on API policy only  
Option 2: keep `net.fetch` denied  
Option 3: API+egress dual enforcement with drift hash checks

Chosen: Option 3.

Why:

- Preserves useful outbound functionality.
- Adds second-line runtime guard in egress-proxy.
- Fails closed when API and egress policy views drift.

## Milestone 17 Result

### What Changed

- Extended policy schema for optional net.fetch CIDRs:
  - `api/internal/policy/config.go`
  - `rulepacks/default/policy.yaml`
  - `rulepacks/demo-egress/policy.yaml`
- Added API egress guard transport fields and policy/scope intersections:
  - `api/internal/egress/client.go`
  - `api/cmd/gatekeeper/main.go`
- Added deterministic net.fetch policy hash calculation in API and egress-proxy:
  - `api/cmd/gatekeeper/main.go`
  - `egress-proxy/cmd/egressproxy/main.go`
- Added egress-proxy fail-closed checks:
  - policy drift -> `egress_policy_drift`
  - policy deny -> `egress_denied`
  - `egress-proxy/internal/fetch/fetch.go`
  - `egress-proxy/internal/fetch/fetch_test.go`
- Added compose egress allowlist wiring:
  - `docker-compose.yml`
- Added validation scripts:
  - `scripts/test_net_fetch_policy.sh`
  - `scripts/test_egress_drift_failclosed.sh`
- Added e2e lane coverage:
  - `scripts/ci_e2e.sh`

### How To Test

- `scripts/test_net_fetch_policy.sh`
- `scripts/test_egress_drift_failclosed.sh`
- `scripts/test_mcp_integration.sh`
- `scripts/redteam_runner.sh`
- `go test ./...`

### Validation Outcomes

- net.fetch policy integration: PASS
- egress drift fail-closed (`503`) integration: PASS
- MCP integration suite: PASS
- runner redteam harness: PASS
- full Go test suite: PASS
- fast CI lane: PASS

## Current State

- Milestone 1: `COMPLETED`
- Milestone 2: `COMPLETED`
- Milestone 3: `COMPLETED`
- Milestone 4: `COMPLETED`
- Milestone 5: `COMPLETED`
- Milestone 6: `COMPLETED`
- Milestone 7: `COMPLETED`
- Milestone 8: `COMPLETED`
- Milestone 9: `COMPLETED`
- Milestone 10: `COMPLETED`
- Milestone 11: `COMPLETED`
- Milestone 12: `COMPLETED`
- Milestone 13: `COMPLETED`
- Milestone 14: `COMPLETED`
- Milestone 15: `COMPLETED`
- Milestone 16: `COMPLETED`
- Milestone 17: `COMPLETED`
