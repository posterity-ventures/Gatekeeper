package policy

import (
	"testing"

	"gatekeeper/api/internal/model"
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
