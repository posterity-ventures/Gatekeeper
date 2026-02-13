# Viral Adoption Features & Security Hardening

**Date:** 2026-02-13
**Status:** Implemented

## Problem

Gatekeeper is a capable AI agent security layer, but lacks discoverability. The target market — OpenClaw users (145K+ stars, 512 known CVEs, 21K exposed instances) — actively needs security tooling but has no frictionless way to find or try Gatekeeper.

**Goal:** Make Gatekeeper viral among AI agent developers, increasing exposure for Knowledge2.

## Design Principles

- Single binary, zero config for first use
- Scan is the hook — free, fast, shareable
- Shield is the conversion — one command to enforce
- Badge is the growth loop — users embed Gatekeeper branding in READMEs

## Part 1: Viral Adoption CLI Commands

### `gatekeeper scan [path]`

**File:** `api/cmd/gatekeeper-unified/scan.go`

A workspace security scanner that runs 10 checks and produces a scored report. Designed as the top-of-funnel: users run it once, see findings, share the results.

**Checks:**

| # | Check | Severity Range | What It Detects |
|---|-------|---------------|-----------------|
| 1 | Identity file permissions | CRITICAL-LOW | SOUL.md, .claude/*, .cursorrules writable by others |
| 2 | Secret exposure | HIGH | API keys (Anthropic, OpenAI, GitHub, AWS, Slack) and .env files |
| 3 | Prompt injection | HIGH-MEDIUM | Adversarial instructions in workspace files (reuses injection.Scanner) |
| 4 | Malicious patterns | CRITICAL | ToxicSkills indicators: curl-pipe-to-shell, reverse shells, credential access, data exfil |
| 5 | File permissions | HIGH-MEDIUM | SSH keys in workspace, world-readable agent configs |
| 6 | Network exposure | HIGH | Services listening on 0.0.0.0 on common agent ports |
| 7 | TMPDIR safety | MEDIUM | Shared /tmp usage enabling symlink attacks |
| 8 | Audit trail | MEDIUM | Missing audit.jsonl — no action logging |
| 9 | Agent configs | HIGH | OpenClaw running without Gatekeeper or ClawSec integration |

**Scoring:** 100 base, -25/CRITICAL, -15/HIGH, -5/MEDIUM, -2/LOW. Floor of 0. Grades A (90+) through F (<60).

**Output formats:**
- `--json` — machine-readable for CI pipelines
- `--markdown` — paste into GitHub issues or READMEs
- `--badge` — shields.io URL + markdown snippet for README badges
- Default: ANSI terminal with color-coded severity, score bar, and remediation hints

**Exit codes:** 2 for CRITICAL findings, 1 for HIGH, 0 otherwise. Enables CI gating.

**File walker:** Skips node_modules/.git/vendor/dist/build etc. Caps at 1MB per file. Only scans known-text extensions.

### `gatekeeper shield [path]`

**File:** `api/cmd/gatekeeper-unified/shield.go`

One-command agent hardening wrapper. Auto-detects the agent framework and delegates to `gatekeeper run` with appropriate flags.

**Detection logic:**
1. OpenClaw indicators: `openclaw.json`, `.openclaw/config.json`, `.openclaw/`, `SKILL.md`
2. Package.json containing "openclaw" or "moltbot" dependencies

**Flags:**
- `--agent <name>` — explicit override (currently: openclaw)
- `--profile <name>` — security profile (strict, read-only, develop, etc.)
- Extra args passed through to `runAgent`

**UX:** Displays a branded Knowledge2 banner before launching.

### Badge Generation

Part of `gatekeeper scan --badge`. Produces:
- A shields.io URL with color based on score (brightgreen/green/yellow/orange/red)
- Ready-to-paste markdown for READMEs: `[![Gatekeeper Score](URL)](repo-link)`
- A text badge line: `Secured by Knowledge2 Gatekeeper | Score: N/100`

## Part 2: Security Hardening (ClawSec-inspired)

Three features inspired by [prompt-security/clawsec](https://github.com/prompt-security/clawsec) that plug gaps in Gatekeeper's security model.

### File Integrity Watchdog

**File:** `api/internal/integrity/watchdog.go`

Polling-based file integrity monitor for agent identity files (SOUL.md, .claude/*, .cursorrules, CLAUDE.md, etc.). Detects out-of-band modifications by other processes — something policy enforcement alone cannot catch.

**Design:**
- SHA256 baselines computed at init, stored in memory with full-content snapshots
- Two modes (typed `Mode` constant with `ParseMode()` validation):
  - `ModeAlert` — fire drift callback only
  - `ModeRestore` — quarantine drifted version, restore from snapshot, fire callback
- `Check()` collects drift events under lock, fires callbacks *after* unlocking (prevents deadlock)
- `DriftEvent` includes `RestoreError` field for failed restore attempts
- `Start()` runs polling loop on configurable interval, stopped via context cancellation
- Reuses exported `policy.AgentIdentityPatterns` and `policy.AgentIdentityDirs`

**Config:** `GKU_INTEGRITY_MODE` (off/alert/restore), `GKU_INTEGRITY_INTERVAL` (seconds, default 30).

### Quarantine Store

**File:** `api/internal/quarantine/store.go`

Forensic capture of blocked write payloads and drifted files. Previously Gatekeeper discarded denied payloads — now they're preserved for analysis.

**Design:**
- Storage: `{dir}/{id}.json` (metadata) + `{dir}/{id}.dat` (raw payload)
- Path traversal prevention: `validateID()` rejects slashes, `..`, and verifies `filepath.Base(id) == id`. `Get()` additionally resolves absolute path and checks `HasPrefix` against store directory
- FIFO eviction when total size exceeds `maxSize` (default 10MB, configurable via `NewWithMaxSize`)
- Eviction accounts for both metadata and payload file sizes via `os.Stat`
- Opt-in: only active when `GKU_QUARANTINE_DIR` is set

**HTTP API:** `GET /v1/quarantine` returns entry list. `GET /v1/quarantine?id=X` returns raw payload with sanitized Content-Disposition header.

**Integration:** DENY decisions on `fs.write`/`fs.delete` tools trigger quarantine capture. Capture errors are logged via `server.emit("quarantine_error", ...)`.

### Secure Remote Advisory Feed

**File:** `api/internal/advisories/fetch.go`

Fetches advisory feeds from trusted remote sources. Previously Gatekeeper only loaded local JSONL files.

**Design:**
- HTTPS-only, domain allowlist enforced (default: `raw.githubusercontent.com`, `github.com`)
- Immutable defaults: `DefaultAllowedDomains()` returns a copy, preventing mutation
- TLS 1.2+ minimum
- SSRF-safe redirects: `makeRedirectChecker()` validates each redirect target against the allowlist and rejects non-HTTPS
- Injectable `Client *http.Client` field for testing
- Fail-closed: disallowed domain = hard error, not silent fallback

**Config:** `GKU_ADVISORY_FEED_URL`, `GKU_ADVISORY_ALLOWED_DOMAINS` (comma-separated).

## Integration Points

All three hardening features wire into the unified binary via `main.go`:

```
buildServer(cfg)
  ├── quarantine.New(dir)                    if GKU_QUARANTINE_DIR set
  ├── advisories.FetchAndLoad(store, cfg)    if GKU_ADVISORY_FEED_URL set
  ├── integrity.New(workspace, mode, cb)     if GKU_INTEGRITY_MODE != "off"
  │   └── watchdog.Start(ctx, interval)      in background goroutine
  └── server.stopIntegrity = cancel          stored for clean shutdown
```

Drift events flow through `server.emit("integrity_drift", evt)` into the existing audit log and webhook pipeline.

## Exported Policy Constants

`api/internal/policy/policy.go` now exports:
- `AgentIdentityPatterns` — file names that constitute agent identity
- `AgentIdentityDirs` — directory prefixes that constitute agent identity

Used by both the integrity watchdog and the scan command.

## Test Coverage

35 tests covering all new functionality:

**Scan/Shield (13 tests):**
- Clean workspace, exposed identity files, secrets, prompt injection, malicious patterns
- Missing audit trail, OpenClaw without security, JSON output format, scoring math
- Agent type detection (openclaw.json, SKILL.md, package.json, empty workspace)

**Hardening review fixes (9 tests):**
- Quarantine FIFO eviction, path traversal blocking, get-by-ID retrieval
- Quarantine capture on fs.delete
- Integrity watchdog empty workspace, polling loop, parse mode validation, restore errors
- Advisory fetch redirect blocking

**Original hardening (13 tests):**
- Quarantine capture on DENY, quarantine list
- Integrity watchdog alert/restore modes
- Advisory fetch domain blocking, success, default domain immutability

## Verification

```bash
go test ./api/... -count=1     # 22 packages, all pass
go build -o gk ./api/cmd/gatekeeper-unified  # single binary
```

Manual test:
```bash
# Scan a workspace
./gk scan ./workspace

# JSON for CI
./gk scan --json . | jq .score

# README badge
./gk scan --badge .

# Shield an OpenClaw agent
./gk shield ./my-openclaw-project

# Full hardening stack
GKU_QUARANTINE_DIR=/tmp/gk-quarantine \
GKU_INTEGRITY_MODE=alert \
GKU_UNSAFE_DEV_MODE=1 \
./gk
```
