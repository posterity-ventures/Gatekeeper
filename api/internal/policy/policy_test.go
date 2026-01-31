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
