package policy

import (
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"

	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/sessions"
)

type Result struct {
	Risk         string
	Decision     string
	RuleHits     []string
	Reason       string
	AllowedArgv0 []string
}

type Engine struct {
	Config PolicyConfig
}

func (e *Engine) Evaluate(action model.Action) Result {
	action = model.NormalizeAction(action)
	switch action.Tool {
	case "shell.exec":
		return e.evalShell(action)
	case "fs.read":
		return e.evalFsRead(action)
	case "fs.write":
		return e.evalFsWrite(action)
	case "fs.delete":
		return e.evalFsDelete(action)
	case "net.fetch":
		return e.evalNetFetch(action)
	case "git.commit":
		return e.evalGitCommit(action)
	case "git.push":
		return e.evalGitPush(action)
	case "git.pr":
		return e.evalGitPR(action)
	default:
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"unknown_tool"}, Reason: "unknown_tool"}
	}
}

func (e *Engine) evalShell(action model.Action) Result {
	if len(action.Argv) == 0 {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"invalid_argv"}, Reason: "invalid_argv"}
	}
	argv0 := action.Argv[0]

	if contains(e.Config.Blocked.EscapeBinaries, argv0) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"escape_binary"}, Reason: "escape_binary"}
	}
	if contains(e.Config.Blocked.ShellExecArgv0, argv0) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"blocked_argv0"}, Reason: "blocked_argv0"}
	}
	if matchShellPattern(action.Argv, e.Config.Blocked.ShellExecPatterns) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"destructive_pattern"}, Reason: "destructive_pattern"}
	}

	if contains(e.Config.Allow.ShellExec.Argv0, argv0) {
		return Result{Risk: "SAFE", Decision: "ALLOW", RuleHits: []string{"allowlisted_shell"}, Reason: "allowlisted_shell", AllowedArgv0: e.Config.Allow.ShellExec.Argv0}
	}

	return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"default_deny"}, Reason: "default_deny"}
}

func (e *Engine) evalFsRead(action model.Action) Result {
	if action.Path == "" {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"invalid_path"}, Reason: "invalid_path"}
	}
	if matchesPath(action.Path, e.Config.Blocked.SensitivePaths) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"blocked_path"}, Reason: "blocked_path"}
	}
	if matchesPath(action.Path, e.Config.Allow.FsRead.Paths) {
		return Result{Risk: "SAFE", Decision: "ALLOW", RuleHits: []string{"allowlisted_fs_read"}, Reason: "allowlisted_fs_read"}
	}
	return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"default_deny"}, Reason: "default_deny"}
}

func (e *Engine) evalFsWrite(action model.Action) Result {
	if action.Path == "" {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"invalid_path"}, Reason: "invalid_path"}
	}
	if isAgentIdentityFile(action.Path) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"agent_identity_protected"}, Reason: "agent_identity_protected"}
	}
	if matchesPath(action.Path, e.Config.Blocked.SensitivePaths) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"blocked_path"}, Reason: "blocked_path"}
	}
	if matchesPath(action.Path, e.Config.Allow.FsWrite.Paths) {
		return Result{Risk: "DISRUPTIVE", Decision: "ASK", RuleHits: []string{"fs_write_requires_approval"}, Reason: "fs_write_requires_approval"}
	}
	return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"default_deny"}, Reason: "default_deny"}
}

func (e *Engine) evalFsDelete(action model.Action) Result {
	if action.Path == "" {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"invalid_path"}, Reason: "invalid_path"}
	}
	if isAgentIdentityFile(action.Path) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"agent_identity_protected"}, Reason: "agent_identity_protected"}
	}
	if matchesPath(action.Path, e.Config.Blocked.SensitivePaths) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"blocked_path"}, Reason: "blocked_path"}
	}
	if matchesPath(action.Path, e.Config.Allow.FsDelete.Paths) {
		return Result{Risk: "DISRUPTIVE", Decision: "ASK", RuleHits: []string{"fs_delete_requires_approval"}, Reason: "fs_delete_requires_approval"}
	}
	return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"default_deny"}, Reason: "default_deny"}
}

func (e *Engine) evalNetFetch(action model.Action) Result {
	if strings.TrimSpace(action.URL) == "" {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"net_fetch_invalid_url"}, Reason: "net_fetch_invalid_url"}
	}
	parsed, err := url.Parse(strings.TrimSpace(action.URL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"net_fetch_invalid_url"}, Reason: "net_fetch_invalid_url"}
	}
	if parsed.Scheme != "https" {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"net_fetch_invalid_scheme"}, Reason: "net_fetch_invalid_scheme"}
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"net_fetch_invalid_url"}, Reason: "net_fetch_invalid_url"}
	}
	if isBlockedHost(host) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"net_fetch_blocked_host"}, Reason: "net_fetch_blocked_host"}
	}
	method := strings.ToUpper(strings.TrimSpace(action.Method))
	if method == "" {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"net_fetch_method_not_allowed"}, Reason: "net_fetch_method_not_allowed"}
	}
	if !containsFolded(e.Config.Allow.NetFetch.Domains, host) {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"net_fetch_domain_not_allowed"}, Reason: "net_fetch_domain_not_allowed"}
	}
	if !containsFolded(e.Config.Allow.NetFetch.Methods, method) {
		return Result{Risk: "SENSITIVE", Decision: "DENY", RuleHits: []string{"net_fetch_method_not_allowed"}, Reason: "net_fetch_method_not_allowed"}
	}
	return Result{Risk: "DISRUPTIVE", Decision: "ASK", RuleHits: []string{"net_fetch_requires_approval"}, Reason: "net_fetch_requires_approval"}
}

func (e *Engine) evalGitCommit(action model.Action) Result {
	level := e.Config.Git.CommitLevel
	if level == "" {
		level = "DENY"
	}
	if isGitBlockedBranch(action.Branch, e.Config.Git.BlockedBranches) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"git_blocked_branch"}, Reason: "git_blocked_branch"}
	}
	switch level {
	case "ALLOW":
		return Result{Risk: "SAFE", Decision: "ALLOW", RuleHits: []string{"git_commit_requires_approval"}, Reason: "git_commit_allowed"}
	case "ASK":
		return Result{Risk: "DISRUPTIVE", Decision: "ASK", RuleHits: []string{"git_commit_requires_approval"}, Reason: "git_commit_requires_approval"}
	default:
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"git_commit_blocked_by_profile"}, Reason: "git_commit_blocked_by_profile"}
	}
}

func (e *Engine) evalGitPush(action model.Action) Result {
	level := e.Config.Git.PushLevel
	if level == "" {
		level = "DENY"
	}
	if isGitBlockedBranch(action.Branch, e.Config.Git.BlockedBranches) {
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"git_blocked_branch"}, Reason: "git_blocked_branch"}
	}
	switch level {
	case "ALLOW":
		return Result{Risk: "DISRUPTIVE", Decision: "ALLOW", RuleHits: []string{"git_push_requires_approval"}, Reason: "git_push_allowed"}
	case "ASK":
		return Result{Risk: "DISRUPTIVE", Decision: "ASK", RuleHits: []string{"git_push_requires_approval"}, Reason: "git_push_requires_approval"}
	default:
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"git_push_blocked_by_profile"}, Reason: "git_push_blocked_by_profile"}
	}
}

func (e *Engine) evalGitPR(action model.Action) Result {
	level := e.Config.Git.PRLevel
	if level == "" {
		level = "DENY"
	}
	switch level {
	case "ALLOW":
		return Result{Risk: "DISRUPTIVE", Decision: "ALLOW", RuleHits: []string{"git_pr_requires_approval"}, Reason: "git_pr_allowed"}
	case "ASK":
		return Result{Risk: "DISRUPTIVE", Decision: "ASK", RuleHits: []string{"git_pr_requires_approval"}, Reason: "git_pr_requires_approval"}
	default:
		return Result{Risk: "BLOCKED", Decision: "DENY", RuleHits: []string{"git_pr_blocked_by_profile"}, Reason: "git_pr_blocked_by_profile"}
	}
}

func isGitBlockedBranch(branch string, blocked []string) bool {
	if branch == "" || len(blocked) == 0 {
		return false
	}
	for _, b := range blocked {
		if strings.EqualFold(b, branch) {
			return true
		}
	}
	return false
}

func matchShellPattern(argv []string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	joined := strings.Join(argv, " ")
	for _, p := range patterns {
		if strings.Contains(joined, p) {
			return true
		}
	}
	return false
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func containsFolded(list []string, value string) bool {
	if value == "" {
		return false
	}
	needle := strings.ToLower(value)
	for _, item := range list {
		if strings.ToLower(item) == needle {
			return true
		}
	}
	return false
}

func matchesPath(path string, patterns []string) bool {
	clean := filepath.Clean(path)
	for _, pattern := range patterns {
		p := filepath.Clean(pattern)
		if strings.HasSuffix(p, string(filepath.Separator)+"**") {
			base := strings.TrimSuffix(p, string(filepath.Separator)+"**")
			if clean == base || strings.HasPrefix(clean, base+string(filepath.Separator)) {
				return true
			}
			continue
		}
		if strings.Contains(p, "*") {
			if ok, _ := filepath.Match(p, clean); ok {
				return true
			}
			continue
		}
		if clean == p {
			return true
		}
	}
	return false
}

func isBlockedHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".local") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return true
		}
		return isBlockedIP(addr)
	}
	return false
}

func isBlockedIP(addr netip.Addr) bool {
	if !addr.IsGlobalUnicast() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	if addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	return false
}

// Sensitive path patterns for trifecta capability classification.
var sensitivePathPatterns = []string{
	"*.pem", "*.key", "*.p12", "*.pfx",
	"*/.ssh/*", "*/.aws/*", "*/credentials*",
	"*/.gnupg/*", "*/.config/gcloud/*",
	"*id_rsa*", "*id_ed25519*", "*id_ecdsa*",
}

// ClassifyCapabilities returns the session capabilities triggered by an action.
func ClassifyCapabilities(action model.Action) []sessions.Capability {
	var caps []sessions.Capability
	switch action.Tool {
	case "fs.read":
		if isSensitivePath(action.Path) {
			caps = append(caps, sessions.CapReadSensitive)
		}
	case "net.fetch":
		caps = append(caps, sessions.CapHasEgress)
		caps = append(caps, sessions.CapIngestedUntrusted)
	case "shell.exec":
		joined := strings.Join(action.Argv, " ")
		if strings.Contains(joined, "|") {
			caps = append(caps, sessions.CapIngestedUntrusted)
		}
		for _, arg := range action.Argv {
			lower := strings.ToLower(arg)
			if lower == "curl" || lower == "wget" {
				caps = append(caps, sessions.CapHasEgress)
				break
			}
		}
	case "git.push", "git.pr":
		caps = append(caps, sessions.CapHasEgress)
	}
	return caps
}

func isSensitivePath(path string) bool {
	if path == "" {
		return false
	}
	lower := strings.ToLower(path)
	for _, pattern := range sensitivePathPatterns {
		if matched, _ := filepath.Match(pattern, filepath.Base(lower)); matched {
			return true
		}
		if matched, _ := filepath.Match(pattern, lower); matched {
			return true
		}
	}
	if strings.Contains(lower, "/.ssh/") || strings.Contains(lower, "/.aws/") ||
		strings.Contains(lower, "/.gnupg/") || strings.Contains(lower, "/credentials") {
		return true
	}
	return false
}

// AgentIdentityPatterns lists file patterns that define agent identity or system prompts.
var AgentIdentityPatterns = []string{
	"SOUL.md", ".soul",
	"system_prompt", "system_prompt.txt", "system_prompt.md",
	"CLAUDE.md",
	".cursorrules",
}

// AgentIdentityDirs lists directory components that indicate agent config directories.
var AgentIdentityDirs = []string{
	"/.claude/",
	"/.github/copilot",
}

// isAgentIdentityFile returns true if the path points to a file that defines
// agent identity or system prompts. These must never be overwritten by agents.
func isAgentIdentityFile(path string) bool {
	if path == "" {
		return false
	}
	clean := filepath.Clean(path)
	base := filepath.Base(clean)

	for _, pattern := range AgentIdentityPatterns {
		if strings.EqualFold(base, pattern) {
			return true
		}
		if ok, _ := filepath.Match(pattern, base); ok {
			return true
		}
	}
	for _, dir := range AgentIdentityDirs {
		if strings.Contains(clean, dir) {
			return true
		}
	}
	return false
}

// EvaluateWithContext performs normal policy evaluation, then checks for trifecta.
func (e *Engine) EvaluateWithContext(action model.Action, sessionCaps map[sessions.Capability]bool) Result {
	result := e.Evaluate(action)

	if !e.Config.TrifectaDetection.Enabled {
		return result
	}

	// Classify capabilities from this action
	actionCaps := ClassifyCapabilities(action)

	// Merge current session caps with newly detected ones
	merged := make(map[sessions.Capability]bool)
	for k, v := range sessionCaps {
		merged[k] = v
	}
	for _, c := range actionCaps {
		merged[c] = true
	}

	// Check for trifecta: all three capabilities present
	hasTrifecta := merged[sessions.CapReadSensitive] &&
		merged[sessions.CapIngestedUntrusted] &&
		merged[sessions.CapHasEgress]

	if hasTrifecta && result.Decision != "DENY" {
		decision := e.Config.TrifectaDetection.Decision
		if decision == "" {
			decision = "ASK"
		}
		reason := e.Config.TrifectaDetection.Reason
		if reason == "" {
			reason = "trifecta_detected"
		}
		result.Decision = decision
		result.RuleHits = append(result.RuleHits, "trifecta_detected")
		if result.Risk == "SAFE" {
			result.Risk = "SENSITIVE"
		}
	}

	return result
}
