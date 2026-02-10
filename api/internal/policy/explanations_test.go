package policy

import "testing"

// TestEveryRuleHitHasExplanation verifies that all rule hits used by the policy
// engine have entries in the explanations registry.
func TestEveryRuleHitHasExplanation(t *testing.T) {
	// These are all rule_hits that the policy engine can produce.
	requiredHits := []string{
		"blocked_argv0",
		"escape_binary",
		"destructive_pattern",
		"blocked_path",
		"net_fetch_requires_approval",
		"net_fetch_invalid_url",
		"net_fetch_invalid_scheme",
		"net_fetch_blocked_host",
		"net_fetch_domain_not_allowed",
		"net_fetch_method_not_allowed",
		"trifecta_detected",
		"fs_write_requires_approval",
		"fs_delete_requires_approval",
		"git_commit_requires_approval",
		"git_push_requires_approval",
		"git_push_blocked_by_profile",
		"git_pr_requires_approval",
		"git_pr_blocked_by_profile",
		"git_commit_blocked_by_profile",
		"git_blocked_branch",
		"budget_exhausted",
		"default_deny",
		"unknown_tool",
		"invalid_argv",
		"invalid_path",
		"allowlisted_shell",
		"allowlisted_fs_read",
	}

	for _, hit := range requiredHits {
		e := Explain(hit)
		if e.Short == hit {
			// If Short equals the raw hit, it means it fell through to the default
			t.Errorf("rule_hit %q has no explanation entry", hit)
		}
		if e.Long == "" {
			t.Errorf("rule_hit %q has empty Long text", hit)
		}
		if e.Severity == "" {
			t.Errorf("rule_hit %q has empty Severity", hit)
		}
		validSeverity := e.Severity == "info" || e.Severity == "warning" || e.Severity == "danger"
		if !validSeverity {
			t.Errorf("rule_hit %q has invalid severity %q", hit, e.Severity)
		}
	}
}

func TestExplainUnknownHit(t *testing.T) {
	e := Explain("totally_unknown_rule")
	if e.Short != "totally_unknown_rule" {
		t.Fatalf("expected Short to be the raw rule hit, got %q", e.Short)
	}
	if e.Severity != "info" {
		t.Fatalf("expected info severity for unknown rule, got %q", e.Severity)
	}
}

func TestExplainAll(t *testing.T) {
	hits := []string{"blocked_argv0", "trifecta_detected"}
	results := ExplainAll(hits)
	if len(results) != 2 {
		t.Fatalf("expected 2 explanations, got %d", len(results))
	}
	if results[0].Short != "Blocked command" {
		t.Fatalf("expected 'Blocked command', got %q", results[0].Short)
	}
	if results[1].Short != "Triple threat detected" {
		t.Fatalf("expected 'Triple threat detected', got %q", results[1].Short)
	}
}

func TestExplainWithArgs(t *testing.T) {
	e := ExplainWithArgs("blocked_argv0", "rm")
	if e.Long != "Command 'rm' is blocked because it can permanently delete files or modify system state." {
		t.Fatalf("unexpected Long: %q", e.Long)
	}
}

func TestAllRuleHits(t *testing.T) {
	hits := AllRuleHits()
	if len(hits) < 20 {
		t.Fatalf("expected at least 20 rule hits, got %d", len(hits))
	}
}
