# Gatekeeper

[![ci-fast](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-fast.yml/badge.svg)](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-fast.yml)
[![ci-e2e](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-e2e.yml/badge.svg)](https://github.com/posterity-ventures/Gatekeeper/actions/workflows/ci-e2e.yml)

**Gatekeeper puts you back in control of your AI coding agent.**

When an AI agent wants to delete a file, run a command, or send a network request — Gatekeeper intercepts it and asks for your approval. You decide what gets through. Everything is logged.

Unlike blocklists that check each action in isolation, Gatekeeper tracks **behavioral patterns across the entire session**. If your agent reads credentials, then fetches from the internet, then tries to make a network call — that combination is an exfiltration pattern. Gatekeeper catches it and holds the action for your review, even if each step would normally be allowed.

Works with **OpenClaw**, Claude Code, Cline, Aider, and Continue.

---

## Download

Download the latest pre-compiled binary for your platform from the [Releases page](https://github.com/posterity-ventures/Gatekeeper/releases/latest).

| Platform | File |
|----------|------|
| macOS (Apple Silicon) | `gatekeeper-darwin-arm64` |
| macOS (Intel) | `gatekeeper-darwin-amd64` |
| Linux (x86_64) | `gatekeeper-linux-amd64` |
| Linux (ARM64) | `gatekeeper-linux-arm64` |
| Windows (x86_64) | `gatekeeper-windows-amd64.exe` |

**macOS / Linux — one-liner install:**

```bash
# Download, make executable, move to PATH
curl -L https://github.com/posterity-ventures/Gatekeeper/releases/latest/download/gatekeeper-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') -o gatekeeper
chmod +x gatekeeper
sudo mv gatekeeper /usr/local/bin/
```

> **macOS note:** If you see "unverified developer", go to System Settings → Privacy & Security → click "Allow Anyway".

---

## Quickstart with OpenClaw (Recommended)

OpenClaw is managed by Gatekeeper as a sandboxed child process. You need OpenClaw installed first:

```bash
npm install -g openclaw
```

**Step 1 — Set up Gatekeeper (first time only):**

```bash
gatekeeper setup
```

This generates a signing key and configures the default policy.

**Step 2 — Start Gatekeeper with OpenClaw:**

```bash
gatekeeper run --agent openclaw --workspace /path/to/your/project
```

**Step 3 — Open the approval UI:**

Gatekeeper prints a local URL when it starts. Open it in your browser:

```
Gatekeeper running at http://127.0.0.1:8080
Approval UI: http://127.0.0.1:8080/ui/
```

That's it. When OpenClaw tries to do something, a request appears in the UI for you to approve or deny.

---

## How It Works

```
OpenClaw / your agent
        ↓
   Gatekeeper            ← checks your policy rules
        ↓
  Allow / Ask / Deny
        ↓
  (if Ask) → you approve in the UI
        ↓
  Action executes in sandbox
        ↓
  Everything logged
```

- **Allow** — safe actions run automatically
- **Ask** — Gatekeeper pauses and waits for your approval
- **Deny** — blocked outright, agent is told no
- **Blocked** — hard stop, cannot be overridden even with approval

**Behavioral escalation:** Gatekeeper watches what the agent has done across the whole session. If it detects the combination of reading sensitive files + ingesting external content + attempting network egress, it automatically upgrades any Allow to Ask — regardless of the specific files or URLs involved. This catches the exfiltration pattern that per-action rules miss.

---

## Other Supported Agents

Gatekeeper works with any agent that supports MCP or REST.

**Claude Code:**
```bash
gatekeeper run --agent claude-code --workspace /path/to/project
# Follow the printed instructions to connect Claude Code
```

**Cline:**
```bash
gatekeeper run --agent cline --workspace /path/to/project
# Follow the printed instructions to add Gatekeeper to Cline's settings
```

**Aider:**
```bash
gatekeeper run --agent aider --workspace /path/to/project
# Follow the printed instructions to use Gatekeeper's REST API
```

**Continue:**
```bash
gatekeeper run --agent continue --workspace /path/to/project
# Follow the printed instructions to add Gatekeeper to Continue's config
```

**Server only** (connect any agent manually):
```bash
gatekeeper run --workspace /path/to/project
```

---

## Need Help?

- [Open a support request](https://github.com/posterity-ventures/Gatekeeper/issues/new?template=pilot_support.yml) — we'll help you get set up
- [Report a bug](https://github.com/posterity-ventures/Gatekeeper/issues/new?template=bug_report.yml)
- [Request a feature](https://github.com/posterity-ventures/Gatekeeper/issues/new?template=feature_request.yml)
- [Discussions](https://github.com/posterity-ventures/Gatekeeper/discussions) — questions, ideas, show & tell

---

## Build From Source

Requires Go 1.24+.

```bash
git clone https://github.com/posterity-ventures/Gatekeeper.git
cd Gatekeeper
./scripts/gen-dev-keypair.sh
./scripts/sign-rulepack.sh
go build -o gatekeeper ./api/cmd/gatekeeper
```

---

## For Advanced Users

- [Architecture & trust boundaries](docs/ARCHITECTURE.md)
- [Policy & rulepack format](docs/SECURITY_POSTURE.md)
- [OpenClaw integration guide](docs/OPENCLAW_INTEGRATION.md)
- [Claude Code integration](docs/INTEGRATION_CLAUDE_CODE.md)
- [Cline integration](docs/INTEGRATION_CLINE.md)
- [Aider integration](docs/INTEGRATION_AIDER.md)
- [Continue integration](docs/INTEGRATION_CONTINUE.md)
- [Egress proxy & network controls](docs/EGRESS_PROXY.md)
- [MCP proxy mode](docs/MCP_PROXY.md)
- [REST API reference](docs/OPERATIONS_RUNBOOK.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
