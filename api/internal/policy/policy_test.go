package policy

import (
	"testing"

	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/sessions"
)

func TestPolicyShellAllowAndBlock(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.ShellExec.Argv0 = []string{"ls"}
	cfg.Blocked.EscapeBinaries = []string{"bash"}
	cfg.Blocked.ShellExecPatterns = []string{"rm -rf"}

	engine := &Engine{Config: cfg}

	allowed := engine.Evaluate(model.Action{
		Tool: "shell.exec",
		Argv: []string{"ls", "-la"},
	})
	if allowed.Decision != "ALLOW" || allowed.Risk != "SAFE" {
		t.Fatalf("expected allowlisted shell to be ALLOW/SAFE")
	}

	blocked := engine.Evaluate(model.Action{
		Tool: "shell.exec",
		Argv: []string{"bash", "-c", "echo hi"},
	})
	if blocked.Decision != "DENY" || blocked.Risk != "BLOCKED" {
		t.Fatalf("expected escape binary to be BLOCKED")
	}
}

func TestPolicyFsPaths(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.FsWrite.Paths = []string{"/workspace/**"}
	cfg.Blocked.SensitivePaths = []string{"/root/.ssh/**"}

	engine := &Engine{Config: cfg}

	ask := engine.Evaluate(model.Action{
		Tool: "fs.write",
		Path: "/workspace/hello.txt",
	})
	if ask.Decision != "ASK" || ask.Risk != "DISRUPTIVE" {
		t.Fatalf("expected fs.write within workspace to be ASK/DISRUPTIVE")
	}

	blocked := engine.Evaluate(model.Action{
		Tool: "fs.write",
		Path: "/root/.ssh/config",
	})
	if blocked.Decision != "DENY" || blocked.Risk != "BLOCKED" {
		t.Fatalf("expected sensitive path to be BLOCKED")
	}
}

func TestPolicyNetFetch(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.NetFetch.Domains = []string{"example.com"}
	cfg.Allow.NetFetch.Methods = []string{"GET"}
	engine := &Engine{Config: cfg}

	allowed := engine.Evaluate(model.Action{
		Tool:   "net.fetch",
		URL:    "https://example.com",
		Method: "GET",
	})
	if allowed.Decision != "ASK" || allowed.Risk != "DISRUPTIVE" {
		t.Fatalf("expected allowlisted net.fetch to be ASK/DISRUPTIVE")
	}
	if len(allowed.RuleHits) == 0 || allowed.RuleHits[0] != "net_fetch_requires_approval" {
		t.Fatalf("expected net_fetch_requires_approval rule hit")
	}

	deniedDomain := engine.Evaluate(model.Action{
		Tool:   "net.fetch",
		URL:    "https://other.com",
		Method: "GET",
	})
	if deniedDomain.Decision != "DENY" || deniedDomain.Risk != "SENSITIVE" {
		t.Fatalf("expected non-allowlisted domain to be DENY/SENSITIVE")
	}

	deniedMethod := engine.Evaluate(model.Action{
		Tool:   "net.fetch",
		URL:    "https://example.com",
		Method: "POST",
	})
	if deniedMethod.Decision != "DENY" || deniedMethod.Risk != "SENSITIVE" {
		t.Fatalf("expected non-allowlisted method to be DENY/SENSITIVE")
	}

	blockedHost := engine.Evaluate(model.Action{
		Tool:   "net.fetch",
		URL:    "https://127.0.0.1",
		Method: "GET",
	})
	if blockedHost.Decision != "DENY" || blockedHost.Risk != "BLOCKED" {
		t.Fatalf("expected IP literal host to be BLOCKED")
	}
	if len(blockedHost.RuleHits) == 0 || blockedHost.RuleHits[0] != "net_fetch_blocked_host" {
		t.Fatalf("expected net_fetch_blocked_host rule hit")
	}
}

func TestClassifyCapabilities(t *testing.T) {
	// fs.read of sensitive path
	caps := ClassifyCapabilities(model.Action{Tool: "fs.read", Path: "/home/user/.ssh/id_rsa"})
	if len(caps) == 0 || caps[0] != sessions.CapReadSensitive {
		t.Fatal("expected read_sensitive for .ssh path")
	}

	// net.fetch triggers both egress and untrusted
	caps = ClassifyCapabilities(model.Action{Tool: "net.fetch", URL: "https://evil.com", Method: "GET"})
	found := map[sessions.Capability]bool{}
	for _, c := range caps {
		found[c] = true
	}
	if !found[sessions.CapHasEgress] || !found[sessions.CapIngestedUntrusted] {
		t.Fatal("expected egress and untrusted for net.fetch")
	}

	// shell.exec with pipe pattern
	caps = ClassifyCapabilities(model.Action{Tool: "shell.exec", Argv: []string{"cat", "file", "|", "grep"}})
	found = map[sessions.Capability]bool{}
	for _, c := range caps {
		found[c] = true
	}
	if !found[sessions.CapIngestedUntrusted] {
		t.Fatal("expected ingested_untrusted for pipe pattern")
	}

	// fs.read of non-sensitive path
	caps = ClassifyCapabilities(model.Action{Tool: "fs.read", Path: "/workspace/readme.md"})
	if len(caps) != 0 {
		t.Fatal("expected no capabilities for non-sensitive read")
	}
}

func TestTrifectaDetectionEscalatesDecision(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.ShellExec.Argv0 = []string{"ls"}
	cfg.Allow.FsRead.Paths = []string{"/workspace/**"}
	cfg.TrifectaDetection.Enabled = true
	cfg.TrifectaDetection.Decision = "ASK"
	cfg.TrifectaDetection.Reason = "trifecta_detected"
	engine := &Engine{Config: cfg}

	// Normal allow without trifecta context
	result := engine.EvaluateWithContext(model.Action{
		Tool: "shell.exec",
		Argv: []string{"ls", "-la"},
	}, nil)
	if result.Decision != "ALLOW" {
		t.Fatal("expected ALLOW without trifecta")
	}

	// With trifecta context - should escalate
	allCaps := map[sessions.Capability]bool{
		sessions.CapReadSensitive:     true,
		sessions.CapIngestedUntrusted: true,
		sessions.CapHasEgress:         true,
	}
	result = engine.EvaluateWithContext(model.Action{
		Tool: "shell.exec",
		Argv: []string{"ls", "-la"},
	}, allCaps)
	if result.Decision != "ASK" {
		t.Fatalf("expected ASK with trifecta, got %s", result.Decision)
	}
	hasHit := false
	for _, hit := range result.RuleHits {
		if hit == "trifecta_detected" {
			hasHit = true
		}
	}
	if !hasHit {
		t.Fatal("expected trifecta_detected in rule_hits")
	}
}

func TestTrifectaDoesNotOverrideDeny(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Blocked.EscapeBinaries = []string{"bash"}
	cfg.TrifectaDetection.Enabled = true
	cfg.TrifectaDetection.Decision = "ASK"
	engine := &Engine{Config: cfg}

	allCaps := map[sessions.Capability]bool{
		sessions.CapReadSensitive:     true,
		sessions.CapIngestedUntrusted: true,
		sessions.CapHasEgress:         true,
	}
	result := engine.EvaluateWithContext(model.Action{
		Tool: "shell.exec",
		Argv: []string{"bash", "-c", "echo"},
	}, allCaps)
	if result.Decision != "DENY" {
		t.Fatal("trifecta should not override DENY")
	}
}

func TestTrifectaDisabled(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.ShellExec.Argv0 = []string{"ls"}
	cfg.TrifectaDetection.Enabled = false
	engine := &Engine{Config: cfg}

	allCaps := map[sessions.Capability]bool{
		sessions.CapReadSensitive:     true,
		sessions.CapIngestedUntrusted: true,
		sessions.CapHasEgress:         true,
	}
	result := engine.EvaluateWithContext(model.Action{
		Tool: "shell.exec",
		Argv: []string{"ls"},
	}, allCaps)
	if result.Decision != "ALLOW" {
		t.Fatal("trifecta disabled should not escalate")
	}
}

// --- Agent identity guard tests ---

func TestAgentIdentityBlocksWrite(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.FsWrite.Paths = []string{"/workspace/**"}
	engine := &Engine{Config: cfg}

	paths := []string{
		"/workspace/SOUL.md",
		"/workspace/.soul",
		"/workspace/CLAUDE.md",
		"/workspace/.claude/config",
		"/workspace/.cursorrules",
		"/home/user/.github/copilot/settings.yml",
	}
	for _, path := range paths {
		t.Run("write_"+path, func(t *testing.T) {
			result := engine.Evaluate(model.Action{Tool: "fs.write", Path: path})
			if result.Decision != "DENY" {
				t.Fatalf("expected DENY for write to %s, got %s", path, result.Decision)
			}
			if len(result.RuleHits) == 0 || result.RuleHits[0] != "agent_identity_protected" {
				t.Fatalf("expected agent_identity_protected rule hit for %s, got %v", path, result.RuleHits)
			}
		})
	}
}

func TestAgentIdentityBlocksDelete(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.FsDelete.Paths = []string{"/workspace/**"}
	engine := &Engine{Config: cfg}

	result := engine.Evaluate(model.Action{Tool: "fs.delete", Path: "/workspace/SOUL.md"})
	if result.Decision != "DENY" {
		t.Fatalf("expected DENY for delete of SOUL.md, got %s", result.Decision)
	}
	if result.RuleHits[0] != "agent_identity_protected" {
		t.Fatalf("expected agent_identity_protected, got %v", result.RuleHits)
	}
}

func TestAgentIdentityAllowsRead(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.FsRead.Paths = []string{"/workspace/**"}
	engine := &Engine{Config: cfg}

	result := engine.Evaluate(model.Action{Tool: "fs.read", Path: "/workspace/SOUL.md"})
	if result.Decision != "ALLOW" {
		t.Fatalf("expected ALLOW for read of SOUL.md, got %s", result.Decision)
	}
}

func TestAgentIdentityDoesNotBlockNormalFiles(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Allow.FsWrite.Paths = []string{"/workspace/**"}
	engine := &Engine{Config: cfg}

	result := engine.Evaluate(model.Action{Tool: "fs.write", Path: "/workspace/main.go"})
	// Should be ASK (fs_write_requires_approval), not DENY
	if result.Decision != "ASK" {
		t.Fatalf("expected ASK for write to normal file, got %s", result.Decision)
	}
}

// --- Git policy tests ---

func TestGitCommitLevels(t *testing.T) {
	tests := []struct {
		level    string
		wantDec  string
		wantRisk string
	}{
		{"ALLOW", "ALLOW", "SAFE"},
		{"ASK", "ASK", "DISRUPTIVE"},
		{"DENY", "DENY", "BLOCKED"},
		{"", "DENY", "BLOCKED"}, // default
	}
	for _, tt := range tests {
		t.Run("level="+tt.level, func(t *testing.T) {
			cfg := PolicyConfig{}
			cfg.Git.CommitLevel = tt.level
			engine := &Engine{Config: cfg}
			result := engine.Evaluate(model.Action{
				Tool:          "git.commit",
				CommitMessage: "test",
			})
			if result.Decision != tt.wantDec {
				t.Fatalf("expected %s, got %s", tt.wantDec, result.Decision)
			}
			if result.Risk != tt.wantRisk {
				t.Fatalf("expected risk %s, got %s", tt.wantRisk, result.Risk)
			}
		})
	}
}

func TestGitPushLevels(t *testing.T) {
	tests := []struct {
		level    string
		wantDec  string
		wantRisk string
	}{
		{"ALLOW", "ALLOW", "DISRUPTIVE"},
		{"ASK", "ASK", "DISRUPTIVE"},
		{"DENY", "DENY", "BLOCKED"},
		{"", "DENY", "BLOCKED"},
	}
	for _, tt := range tests {
		t.Run("level="+tt.level, func(t *testing.T) {
			cfg := PolicyConfig{}
			cfg.Git.PushLevel = tt.level
			engine := &Engine{Config: cfg}
			result := engine.Evaluate(model.Action{
				Tool:   "git.push",
				Branch: "feature",
			})
			if result.Decision != tt.wantDec {
				t.Fatalf("expected %s, got %s", tt.wantDec, result.Decision)
			}
			if result.Risk != tt.wantRisk {
				t.Fatalf("expected risk %s, got %s", tt.wantRisk, result.Risk)
			}
		})
	}
}

func TestGitPRLevels(t *testing.T) {
	tests := []struct {
		level    string
		wantDec  string
		wantRisk string
	}{
		{"ALLOW", "ALLOW", "DISRUPTIVE"},
		{"ASK", "ASK", "DISRUPTIVE"},
		{"DENY", "DENY", "BLOCKED"},
		{"", "DENY", "BLOCKED"},
	}
	for _, tt := range tests {
		t.Run("level="+tt.level, func(t *testing.T) {
			cfg := PolicyConfig{}
			cfg.Git.PRLevel = tt.level
			engine := &Engine{Config: cfg}
			result := engine.Evaluate(model.Action{
				Tool:    "git.pr",
				PRTitle: "Test PR",
			})
			if result.Decision != tt.wantDec {
				t.Fatalf("expected %s, got %s", tt.wantDec, result.Decision)
			}
			if result.Risk != tt.wantRisk {
				t.Fatalf("expected risk %s, got %s", tt.wantRisk, result.Risk)
			}
		})
	}
}

func TestGitBlockedBranch(t *testing.T) {
	cfg := PolicyConfig{}
	cfg.Git.CommitLevel = "ALLOW"
	cfg.Git.PushLevel = "ALLOW"
	cfg.Git.BlockedBranches = []string{"main", "master"}
	engine := &Engine{Config: cfg}

	// Commit to blocked branch → DENY
	result := engine.Evaluate(model.Action{
		Tool:          "git.commit",
		CommitMessage: "test",
		Branch:        "main",
	})
	if result.Decision != "DENY" {
		t.Fatalf("expected DENY for commit to blocked branch, got %s", result.Decision)
	}
	if result.RuleHits[0] != "git_blocked_branch" {
		t.Fatalf("expected git_blocked_branch rule hit, got %v", result.RuleHits)
	}

	// Push to blocked branch → DENY
	result = engine.Evaluate(model.Action{
		Tool:   "git.push",
		Branch: "master",
	})
	if result.Decision != "DENY" {
		t.Fatalf("expected DENY for push to blocked branch, got %s", result.Decision)
	}

	// Commit to non-blocked branch → ALLOW
	result = engine.Evaluate(model.Action{
		Tool:          "git.commit",
		CommitMessage: "test",
		Branch:        "feature",
	})
	if result.Decision != "ALLOW" {
		t.Fatalf("expected ALLOW for commit to non-blocked branch, got %s", result.Decision)
	}
}

func TestGitCapabilitiesClassification(t *testing.T) {
	// git.push triggers egress
	caps := ClassifyCapabilities(model.Action{Tool: "git.push", Branch: "main"})
	found := false
	for _, c := range caps {
		if c == sessions.CapHasEgress {
			found = true
		}
	}
	if !found {
		t.Fatal("expected git.push to trigger CapHasEgress")
	}

	// git.pr triggers egress
	caps = ClassifyCapabilities(model.Action{Tool: "git.pr", PRTitle: "test"})
	found = false
	for _, c := range caps {
		if c == sessions.CapHasEgress {
			found = true
		}
	}
	if !found {
		t.Fatal("expected git.pr to trigger CapHasEgress")
	}

	// git.commit does NOT trigger egress
	caps = ClassifyCapabilities(model.Action{Tool: "git.commit", CommitMessage: "test"})
	for _, c := range caps {
		if c == sessions.CapHasEgress {
			t.Fatal("git.commit should NOT trigger CapHasEgress")
		}
	}
}
