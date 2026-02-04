package policy

import (
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"

	"gatekeeper/api/internal/model"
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
