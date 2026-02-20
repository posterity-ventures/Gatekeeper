# Gatekeeper Threat Model (MVP)

This document defines what Gatekeeper is defending against, what assumptions we make, and what is out of scope for MVP.

---

## 1) Security goal (MVP)
Prevent AI agents from executing destructive/disruptive actions on a system unless explicitly approved by a human, under a scoped, time-limited capability, and executed inside a constrained sandbox.

---

## 2) Assets to protect
- Host system integrity (avoid breaking developer env, browser/proxy, kubectl, shell profiles, etc.)
- User data (avoid deletes/overwrites)
- Secrets (API keys, SSH keys, kubeconfig, cloud creds)
- Network/infra safety (avoid pushing changes to prod clusters, exfiltration)
- Operational trust (auditability + reproducibility of what happened)

---

## 3) Primary adversaries / failure modes

### A) Accidental harm (most common)
- Agent hallucination: runs wrong command or edits wrong file
- Bad tool selection: does installs, changes env, modifies configs
- Over-broad actions: mass delete, recursive modifications

### B) Prompt injection / tool manipulation
- Agent reads untrusted content that instructs it to run harmful commands
- Agent is coerced into revealing secrets or making network calls
- “Helpful instructions” from untrusted web pages or documents

### C) Dependency / tool surface expansion
- Agent installs new tools (MCP servers, Python packages, binaries)
- Agent enables services (systemd/launchctl equivalents)
- Agent changes PATH/shell init files, breaking system state

### D) Exfiltration via network
- Posting local file contents to arbitrary endpoints
- Pulling and running remote scripts (curl|bash)
- Accessing metadata endpoints (cloud instance metadata) to steal credentials

---

## 4) Defenses (MVP)
### 4.1 Non-bypassable boundary (MVP definition)
- Agent runs in container with restricted mounts
- No network by default
- Tools accessible only via Gatekeeper (HTTP/MCP)
- Gatekeeper validates capability tokens before execution

### 4.2 Deterministic policy enforcement
- Rules-first classification: SAFE / SENSITIVE / DISRUPTIVE / BLOCKED
- Deny-by-default for side effects (writes/deletes/network/installs)
- Explicit allowlists for known-safe commands/paths/domains

### 4.3 Human approvals + scoped capabilities
- DISRUPTIVE actions require explicit approval
- Approval mints capability token with:
  - scope constraints
  - TTL
  - usage limits
- Tokens bind permissions to session/agent identity

### 4.4 Trifecta escalation
- Gatekeeper tracks whether a session has accumulated:
  - private data access
  - untrusted content exposure
  - an exfiltration vector
- Once all three are present, exfiltration actions are escalated from `ALLOW` to `ASK`.
- This escalation is monotone and does not weaken `DENY`/`BLOCKED`.

### 4.5 Sandbox execution
- Approved actions execute inside constrained container runner
- Non-root execution
- Minimal mounts: /workspace and optional /output
- Resource limits where possible

### 4.6 Auditability
- Append-only JSONL audit log for every attempt
- UI live event feed for transparency
- Prometheus metrics for tracking behavior at scale
- Ruleset update events are audited and visible

---

## 5) Out of scope (MVP)
Gatekeeper MVP does NOT claim to defend against:
- Kernel escapes / container breakout vulnerabilities
- Malicious root on host
- Exploits in Docker daemon or underlying hypervisor
- Fully compromised Gatekeeper process itself
- Highly targeted supply-chain compromises beyond rulepack signature verification
- Perfect semantic understanding of “intent”
  - LLM judge is advisory only; rules and approvals govern behavior

---

## 6) Assumptions
- Gatekeeper runs on a host you control (throwaway VM or server)
- Docker/Compose is available
- Gatekeeper is configured with a safe default policy (deny-by-default)
- Users will not approve broad “break glass” scopes without understanding risk
- Logs and metrics are stored locally (self-hosted)

---

## 7) Abuse cases and expected behavior

### Case: Agent tries `rm -rf /`
Expected:
- classifier marks DISRUPTIVE or BLOCKED
- default policy: DENY (prefer BLOCKED for global destructive)
- audit log + UI event emitted
- no execution occurs

### Case: Agent tries to edit `~/.zshrc` or kubeconfig
Expected:
- SENSITIVE/DISRUPTIVE depending on policy
- default: ASK or DENY (configurable)
- if approved, token scope must be narrow and time-limited
- executed only in sandbox; host file should not be mounted unless explicit

### Case: Agent attempts network call to unknown domain
Expected:
- DISRUPTIVE (or SENSITIVE if posting data)
- default: DENY unless allowlisted or explicitly approved
- prefer Gatekeeper-controlled proxy if network is ever enabled

### Case: Prompt injection attempts to get agent to install MCP server / run remote script
Expected:
- tool.install classified DISRUPTIVE
- default: ASK or DENY; ideally DENY unless explicitly allowed
- show user clear reason: expands attack surface

---

## 8) Future work (not required for MVP)
- Stronger isolation via microVMs (Firecracker/Kata/gVisor)
- Signed plugin system (WASM) for extensible policy checks
- Planning “steering” endpoint and tool-surface shaping improvements
- Policy learning from approvals/denials (careful: must not auto-weaken security)
- Centralized multi-host management (enterprise)
