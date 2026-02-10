# Capability Token Specification

**Status:** Living Standard
**Version:** 0.1.0
**Authors:** Gatekeeper Contributors
**Last Updated:** 2026-02-08

---

## Abstract

This document specifies the capability token system used by Gatekeeper, a policy
gateway for AI agents. Capability tokens replace binary approval prompts with
scoped, time-limited, cryptographically signed artifacts that bind human intent
to machine-enforceable constraints. The design draws on established patterns from
capability-based security, scoped OAuth tokens, and macaroon-style attenuation to
create a minimal yet rigorous authorization primitive for agent-mediated tool
execution.

---

## 1. Problem Statement

Today's human-in-the-loop approval flows for AI agents are fundamentally binary:
the human is presented with a yes/no prompt, and a "yes" grants the agent
unconstrained access to the approved capability until the session ends or the
permission is explicitly revoked.

This creates several concrete problems:

1. **No scope boundary.** An approval to write one file grants implicit authority
   to write any file. An approval to fetch one URL does not constrain the agent
   from fetching others.

2. **No temporal boundary.** Approvals persist indefinitely within a session. A
   permission granted at minute one remains active at hour ten, long after the
   context that justified it has passed.

3. **No usage boundary.** A single approval can be exercised an unlimited number
   of times. There is no mechanism to say "do this once" versus "do this
   repeatedly."

4. **No auditability of intent.** The approval record captures only the binary
   decision, not the scope the human believed they were granting. Post-incident
   analysis cannot distinguish intended use from escalation.

5. **Vulnerability window.** A compromised or malfunctioning agent that has
   received even one broad approval can exceed its intended permissions for the
   remainder of the session without any further human interaction.

Capability tokens solve these problems by transforming approvals into structured,
constrained, expiring artifacts that encode exactly what was authorized, for how
long, and how many times.

---

## 2. Prior Art

The capability token design draws on several established systems:

- **OAuth 2.0 Scoped Tokens.** OAuth introduced the pattern of issuing tokens
  with explicit scope strings that limit the bearer's authority to a subset of
  the resource server's capabilities. Gatekeeper adopts structured scope objects
  rather than flat strings, but the principle of least-privilege token issuance
  is the same.

- **Capability-Based Security (Capsicum, seL4).** In capability systems, access
  rights are represented as unforgeable tokens held by subjects. Authority is
  delegated by passing capabilities, and capabilities can only be attenuated
  (narrowed), never amplified. Gatekeeper enforces this monotonicity property:
  child tokens can only tighten scope from their parent approval envelope.

- **SPIFFE/SPIRE Workload Identity.** SPIFFE provides cryptographic identity to
  workloads via short-lived X.509 certificates (SVIDs). Gatekeeper borrows the
  concept of session-bound, time-limited identity attestation, binding tokens to
  a specific session_id and agent_id.

- **Macaroons (Google).** Macaroons are bearer credentials that support
  contextual attenuation through chained caveats. Gatekeeper's parent scope hash
  chaining serves a similar purpose: each derived token references the hash of
  its parent scope, creating a verifiable attenuation chain.

---

## 3. Token Lifecycle

The capability token lifecycle proceeds through six phases:

```
Agent requests action
        |
        v
Policy evaluates to ASK
        |
        v
Human approves with scope
        |
        v
Token minted (TTL, uses, scope)
        |
        v
Agent retries with token
        |
        v
Token consumed or expires
```

### 3.1 Detailed Flow

1. **Action submission.** The agent submits a tool call request (e.g.,
   `fs.write`, `shell.exec`, `net.fetch`) via the Gatekeeper API or MCP proxy.

2. **Policy evaluation.** The policy engine classifies the action by risk level
   (SAFE, SENSITIVE, DISRUPTIVE, BLOCKED) and produces a deterministic decision.
   Actions classified as ASK are enqueued for human review.

3. **Human approval.** The human reviewer sees the action details, risk
   classification, and matching policy rules. They approve with an explicit scope
   that constrains what the token will authorize.

4. **Token minting.** Gatekeeper mints a capability token encoding the approved
   scope, a TTL, a use count, session binding, and a signed approval artifact.
   The token is stored server-side and its identifier is returned to the agent.

5. **Token presentation.** The agent retries the original action, presenting the
   token identifier. Gatekeeper validates the token against the action: scope
   must cover the requested operation, TTL must not have elapsed, and uses must
   remain.

6. **Consumption or expiry.** On successful validation and execution, the token's
   use count is decremented. Tokens expire when their TTL elapses or their use
   count reaches zero.

### 3.2 Approval Modes

Gatekeeper supports two approval modes that govern how tokens are consumed:

- **`one_shot_run_now`**: The action is executed immediately upon approval. The
  token is minted with `uses_remaining: 1` and consumed in the same transaction.
  The agent does not need to retry; the result is returned directly. This mode is
  appropriate for singular, immediate operations.

- **`scoped_grant_only`**: The token is minted and returned to the agent without
  immediate execution. The agent may use the token for one or more subsequent
  requests that fall within the granted scope. This mode is appropriate for
  operations the agent may need to repeat (e.g., multiple writes within a
  directory).

---

## 4. Token Schema

### 4.1 Token Object

| Field              | Type     | Required | Description                                        |
|--------------------|----------|----------|----------------------------------------------------|
| `token_id`         | string   | yes      | Unique identifier for the token                    |
| `jti`              | string   | yes      | JWT ID for replay defense                          |
| `nonce`            | string   | yes      | One-time nonce for replay defense                  |
| `session_id`       | string   | yes      | Bound session identifier                           |
| `agent_id`         | string   | yes      | Bound agent identifier                             |
| `mode`             | string   | yes      | `one_shot_run_now` or `scoped_grant_only`          |
| `action_hash`      | string   | yes      | SHA-256 hash of the normalized action              |
| `scope`            | Scope    | yes      | Structured scope constraints (see 4.2)             |
| `parent_scope_hash`| string   | no       | SHA-256 hash of the parent approval scope          |
| `ttl_seconds`      | integer  | yes      | Time-to-live in seconds from issuance              |
| `uses_remaining`   | integer  | yes      | Number of permitted uses (decremented on each use) |
| `issued_at`        | datetime | yes      | UTC timestamp of token creation                    |
| `approval_id`      | string   | yes      | Reference to the originating approval record       |

### 4.2 Scope Object

| Field              | Type     | Applies To    | Description                                  |
|--------------------|----------|---------------|----------------------------------------------|
| `tool`             | string   | all           | Tool identifier (`shell.exec`, `fs.write`, `net.fetch`, etc.) |
| `paths`            | string[] | fs.*          | Allowed file paths (supports glob and `**` recursive wildcard) |
| `domains`          | string[] | net.fetch     | Allowed destination domains                  |
| `methods`          | string[] | net.fetch     | Allowed HTTP methods                         |
| `max_body_bytes`   | integer  | net.fetch     | Maximum request body size in bytes           |
| `max_response_bytes`| integer | net.fetch     | Maximum response size in bytes               |
| `cmd_allowlist`    | string[] | shell.exec    | Allowed command prefixes or exact commands    |

### 4.3 Action Hash

The action hash provides a stable, canonical binding between the approval and the
action it authorizes. It is computed as:

```
action_hash = "sha256:" + hex(SHA-256(JSON(NormalizeAction(action))))
```

Normalization trims whitespace, defaults `net.fetch` method to `GET`, and ensures
`argv` is never null. This ensures that semantically identical actions produce
identical hashes regardless of incidental formatting differences.

---

## 5. Scope Monotonicity

### 5.1 Principle

Capability tokens enforce a strict monotonicity invariant: a token's scope can
only be equal to or narrower than its parent approval envelope. Scope can never
be widened. This is the fundamental security property that prevents escalation
from a narrow approval to a broad capability.

### 5.2 Enforcement: ScopeWithinEnvelope

Before a token is minted, Gatekeeper verifies that the requested scope is a
subset of the approval envelope using the `ScopeWithinEnvelope` check:

- **Tool binding.** The scope's tool must match the envelope's tool exactly.

- **shell.exec.** Every command in the scope's `cmd_allowlist` must appear in the
  envelope's `cmd_allowlist`. An empty allowlist on either side fails the check.

- **fs.read / fs.write / fs.delete.** Every path in the scope must fall within
  at least one path in the envelope. Path containment supports exact match, glob
  patterns, and recursive `**` wildcards. Paths are cleaned before comparison.

- **net.fetch.** Every domain in the scope must appear in the envelope's domain
  list. Every method must appear in the envelope's method list. Byte limits in
  the scope must be less than or equal to the envelope's limits.

If any element of the requested scope exceeds the envelope, the token mint is
rejected with a `capability_escalation` error.

### 5.3 Parent Scope Hash Chaining

Each token records the SHA-256 hash of its parent scope in the
`parent_scope_hash` field. This creates a verifiable chain from any token back to
the original approval scope. The hash is computed as:

```
parent_scope_hash = "sha256:" + hex(SHA-256(JSON(parent_scope)))
```

This chain enables post-hoc audit verification: given the approval record and the
token, a verifier can confirm that the token's scope was indeed derived from the
stated parent by recomputing and comparing the hash.

---

## 6. Signed Approval Artifacts

### 6.1 Purpose

Signed approval artifacts provide cryptographic proof that a specific approval
decision was made, binding the approval to the action, scope, and session. They
defend against forgery, tampering, and replay.

### 6.2 Artifact Format

Artifacts use a compact two-part encoding:

```
base64url(claims_json) "." base64url(signature)
```

This is intentionally similar to (but not identical to) JWT compact serialization.
The claims are JSON-encoded and the signature covers the raw claims bytes.

### 6.3 Artifact Claims

| Field              | Type     | Description                                         |
|--------------------|----------|-----------------------------------------------------|
| `approval_id`      | string   | The approval this artifact attests                  |
| `action_hash`      | string   | SHA-256 hash of the approved action                 |
| `mode`             | string   | Approval mode (`one_shot_run_now` or `scoped_grant_only`) |
| `scope_hash`       | string   | SHA-256 hash of the approved scope                  |
| `session_id`       | string   | Bound session identifier                            |
| `agent_id`         | string   | Bound agent identifier                              |
| `jti`              | string   | Unique artifact identifier for replay defense       |
| `nonce`            | string   | One-time nonce for replay defense                   |
| `iat`              | datetime | Issued-at timestamp (UTC)                           |
| `exp`              | datetime | Expiration timestamp (UTC)                          |
| `parent_scope_hash`| string   | Parent scope hash for attenuation chain verification|

### 6.4 Signature Scheme

Artifacts are signed using HMAC-SHA256 with a server-side shared secret:

```
signature = HMAC-SHA256(secret, claims_json_bytes)
```

The secret is configured via `GK_RUNNER_SHARED_SECRET` and must not be the
default value in non-development environments. Gatekeeper refuses to start if
the secret is missing or set to the default placeholder when `GK_ENV != dev`.

### 6.5 Replay Defense

Artifacts include both a `jti` (JWT ID) and a `nonce`, each of which is a
128-bit cryptographically random hex string. On verification, Gatekeeper tracks
seen JTIs and nonces in an in-memory replay table with TTL-based expiry:

1. Decode and verify the HMAC signature.
2. Check that `exp` has not passed.
3. Check that `jti` has not been seen in the replay table.
4. Check that `nonce` has not been seen in the replay table.
5. Record both `jti` and `nonce` in the replay table with expiry set to the
   artifact's `exp` timestamp.

If any check fails, the artifact is rejected with a specific reason code:
`approval_artifact_invalid`, `approval_artifact_expired`, or
`approval_artifact_replayed`.

Expired entries are garbage-collected from the replay table on each verification
call, preventing unbounded memory growth.

---

## 7. Threat Model

### 7.1 Threats Defended Against

| Threat                  | Defense Mechanism                                    |
|-------------------------|------------------------------------------------------|
| **Replay attacks**      | JTI and nonce tracking with TTL-bounded replay tables. Each artifact can be consumed exactly once. Re-presentation of a consumed artifact fails deterministically with `approval_artifact_replayed`. |
| **Scope escalation**    | Monotonic scope tightening enforced by `ScopeWithinEnvelope`. Tokens cannot grant broader access than their parent approval. Attempts produce `capability_escalation` errors. |
| **Token persistence**   | TTL-based expiry and use counting. Tokens become invalid after their time window closes or their use count reaches zero, whichever comes first. There is no mechanism to extend or refresh a token; a new approval is required. |
| **Cross-session theft** | Tokens are bound to a specific `session_id` and `agent_id`. Presenting a token from a different session fails validation. This prevents a compromised agent in one session from leveraging approvals granted in another. |
| **Policy drift**        | The `net.fetch` egress guard exchanges a deterministic policy hash between the API and egress proxy. Hash mismatches are treated as drift and fail closed with `egress_policy_drift`, ensuring that stale or tampered policy state cannot authorize network access. |
| **Action substitution** | The `action_hash` in the approval artifact binds the approval to a specific normalized action. Presenting a token for a different action than the one approved fails hash verification. |
| **Artifact forgery**    | HMAC-SHA256 signatures over artifact claims prevent construction of valid artifacts without knowledge of the server secret. |

### 7.2 Threats Not Defended Against

This specification explicitly does not claim defense against the following:

- **Compromised approver.** If the human reviewer approves a malicious action
  with a broad scope, the system will faithfully mint a token for it. Gatekeeper
  enforces the approver's stated intent but cannot substitute for the approver's
  judgment. Organizational controls (approval policies, training, dual-approval
  requirements) must address this risk.

- **Side-channel attacks.** The system does not defend against timing attacks on
  HMAC verification, memory inspection of token stores, or other side-channel
  vectors. The threat model assumes the Gatekeeper process runs in a trusted
  environment on infrastructure the operator controls.

- **Physical access.** An attacker with physical access to the host running
  Gatekeeper can extract secrets, modify the binary, or bypass all controls.
  Physical security is out of scope.

- **Container breakout.** Gatekeeper's sandbox relies on container isolation. It
  does not claim defense against kernel exploits, container runtime
  vulnerabilities, or hypervisor escapes. Future work may adopt microVM isolation
  (Firecracker, gVisor) for stronger boundaries.

- **Supply-chain compromise.** Beyond rulepack signature verification, Gatekeeper
  does not defend against compromised dependencies or build toolchain attacks.

---

## 8. Implementation Notes

### 8.1 Token Storage

Tokens are stored server-side in the Gatekeeper API process. The agent receives
only the `token_id` and presents it on subsequent requests. This avoids bearer
token risks: possession of the token identifier alone is insufficient without
the server-side state that validates session binding, scope, TTL, and use count.

### 8.2 Default TTL and Use Limits

- `one_shot_run_now` tokens default to `uses_remaining: 1` and a TTL of 60
  seconds.
- `scoped_grant_only` tokens default to a TTL of 600 seconds (10 minutes).
  Use limits are set by the approver.

### 8.3 Artifact Expiry

Signed approval artifacts default to a 10-minute expiry window from issuance.
This is independent of the token TTL and governs only the validity window for
presenting the artifact during the approval flow.

### 8.4 Secret Rotation

The HMAC signing secret can be rotated by updating `GK_RUNNER_SHARED_SECRET` and
restarting the Gatekeeper API. In-flight tokens signed with the old secret will
fail verification after restart. This is by design: rotation is a hard cut that
invalidates all outstanding artifacts.

---

## 9. Future Work

- **Asymmetric signing.** Replace HMAC-SHA256 with Ed25519 signatures to enable
  offline verification without sharing the signing secret.
- **Delegated attenuation.** Allow agents to further attenuate tokens they hold,
  creating sub-tokens with narrower scope for sub-tasks, following the macaroon
  pattern more closely.
- **Multi-party approval.** Require multiple approvers for high-risk scopes,
  with threshold signatures.
- **Scope templates.** Pre-defined scope profiles (e.g., "read-only workspace,"
  "CI build," "network fetch from registry") to reduce approver cognitive load.
- **Hardware-backed secrets.** Store signing keys in HSM or platform keychain
  rather than environment variables.

---

## References

- [OAuth 2.0 Authorization Framework (RFC 6749)](https://tools.ietf.org/html/rfc6749)
- [Capsicum: Practical Capabilities for UNIX](https://www.cl.cam.ac.uk/research/security/capsicum/)
- [seL4 Capability-Based Access Control](https://sel4.systems/)
- [SPIFFE: Secure Production Identity Framework for Everyone](https://spiffe.io/)
- [Macaroons: Cookies with Contextual Caveats (Google Research)](https://research.google/pubs/pub41892/)
- [JSON Web Token (RFC 7519)](https://tools.ietf.org/html/rfc7519)
