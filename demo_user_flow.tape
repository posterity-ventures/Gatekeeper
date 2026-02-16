Output demo_user_flow.gif
Output demo_user_flow.mp4

Set Shell "bash"
Set FontSize 15
Set Width 1400
Set Height 900
Set Theme "Catppuccin Mocha"
Set Padding 20
Set TypingSpeed 50ms

# ════════════════════════════════════════════════
# INTRO
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type `bash demo/title.sh "DEMO" "Gatekeeper — Runtime Security for AI Agents" "Scan, protect, and audit OpenClaw agent workspaces" "github.com/posterity-ventures/Gatekeeper"`
Enter
Sleep 6s

# ════════════════════════════════════════════════
# SCENE 1: Security Scan
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type `bash demo/title.sh "1/7" "Security Scan" "Scan an OpenClaw workspace for vulnerabilities, exposed secrets," "malicious patterns, prompt injection, and misconfigurations"`
Enter
Sleep 5s

Type "bash demo/run_scan.sh"
Enter
Sleep 8s

Sleep 6s

# ════════════════════════════════════════════════
# SCENE 2: JSON + Badge Output
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type `bash demo/title.sh "2/7" "CI/CD Integration" "Structured JSON output for pipelines and automation" "Plus shield.io badge URLs for your project README"`
Enter
Sleep 5s

Type "bash demo/run_scan_json.sh"
Enter
Sleep 5s

Sleep 3s

Type "bash demo/run_scan_badge.sh"
Enter
Sleep 5s

Sleep 3s

# ════════════════════════════════════════════════
# SCENE 3: Start Server
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type `bash demo/title.sh "3/7" "Runtime Protection" "Start Gatekeeper as a sidecar to your agent" "Every tool call (shell, fs, network) is policy-checked in real time"`
Enter
Sleep 5s

Type "bash demo/start_server.sh"
Enter
Sleep 4s

Type "bash demo/health_check.sh"
Enter
Sleep 5s

Sleep 2s

# ════════════════════════════════════════════════
# SCENE 4: ALLOW — Safe Command
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type `bash demo/title.sh "4/7" "ALLOW — Zero Friction for Safe Actions" "Allowlisted commands execute instantly with no user interruption" "The agent never notices Gatekeeper is there"`
Enter
Sleep 5s

Type "bash demo/action_allow.sh"
Enter
Sleep 5s

Sleep 3s

# ════════════════════════════════════════════════
# SCENE 5: DENY — Sandbox Escape
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type `bash demo/title.sh "5/7" "DENY — Sandbox Escape Blocked" "If a compromised agent tries to spawn bash, sh, or curl" "Gatekeeper blocks it before execution"`
Enter
Sleep 5s

Type "bash demo/action_deny_escape.sh"
Enter
Sleep 5s

Sleep 3s

# ════════════════════════════════════════════════
# SCENE 6: DENY — Identity Protection
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type `bash demo/title.sh "6/7" "DENY — Agent Identity Protection" "SOUL.md, CLAUDE.md, and .cursorrules define your agent identity." "Gatekeeper blocks ALL writes and deletes to these files."`
Enter
Sleep 6s

Type "bash demo/action_deny_identity.sh"
Enter
Sleep 6s

Sleep 2s

Type "bash demo/action_deny_exfil.sh"
Enter
Sleep 6s

Sleep 3s

# ════════════════════════════════════════════════
# SCENE 7: Audit Trail
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type `bash demo/title.sh "7/7" "Tamper-Proof Audit Trail" "Every action, decision, and rule hit is logged to audit.jsonl" "Chain-verified, exportable, and queryable via REST API"`
Enter
Sleep 5s

Type "bash demo/audit_trail.sh"
Enter
Sleep 6s

Sleep 3s

# ════════════════════════════════════════════════
# OUTRO
# ════════════════════════════════════════════════

Hide
Type "clear"
Enter
Show
Sleep 500ms

Type "bash demo/cleanup.sh"
Enter
Sleep 1s

Type `bash demo/title.sh "" "Gatekeeper" "Scan. Protect. Audit." "pip install gatekeeper  |  github.com/posterity-ventures/Gatekeeper"`
Enter
Sleep 8s
