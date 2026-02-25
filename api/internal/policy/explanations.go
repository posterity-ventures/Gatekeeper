package policy

import "fmt"

// Explanation provides human-readable context for a policy decision.
type Explanation struct {
	Short    string `json:"short"`    // Badge text: "Blocked command"
	Long     string `json:"long"`     // Expanded: "This command is on the blocklist because..."
	Severity string `json:"severity"` // "info" | "warning" | "danger"
}

var explanations = map[string]Explanation{
	"blocked_argv0": {
		Short:    "Blocked command",
		Long:     "Command '%s' is blocked because it can permanently delete files or modify system state.",
		Severity: "danger",
	},
	"escape_binary": {
		Short:    "Escape risk",
		Long:     "Program '%s' can execute arbitrary code, bypassing the sandbox.",
		Severity: "danger",
	},
	"destructive_pattern": {
		Short:    "Destructive pattern",
		Long:     "This matches a known destructive pattern like 'rm -rf' or piping downloads to a shell.",
		Severity: "danger",
	},
	"blocked_path": {
		Short:    "Protected file",
		Long:     "This file is in a sensitive location (SSH keys, credentials, system config). Access is blocked.",
		Severity: "danger",
	},
	"net_fetch_requires_approval": {
		Short:    "Network request",
		Long:     "The agent wants to make an HTTP request. This needs approval because responses could contain untrusted data.",
		Severity: "warning",
	},
	"net_fetch_invalid_url": {
		Short:    "Invalid URL",
		Long:     "The requested URL is invalid or missing required components.",
		Severity: "danger",
	},
	"net_fetch_invalid_scheme": {
		Short:    "Insecure protocol",
		Long:     "Only HTTPS requests are allowed. HTTP is blocked to prevent data interception.",
		Severity: "danger",
	},
	"net_fetch_blocked_host": {
		Short:    "Blocked host",
		Long:     "Requests to localhost, private IPs, and link-local addresses are blocked to prevent SSRF attacks.",
		Severity: "danger",
	},
	"net_fetch_domain_not_allowed": {
		Short:    "Domain not allowed",
		Long:     "This domain is not in the allowlist. Only pre-approved domains can be contacted.",
		Severity: "danger",
	},
	"net_fetch_method_not_allowed": {
		Short:    "HTTP method not allowed",
		Long:     "This HTTP method is not in the allowlist for network requests.",
		Severity: "danger",
	},
	"trifecta_detected": {
		Short:    "Triple threat detected",
		Long:     "This session read sensitive data + fetched untrusted content + has network access. All actions now require approval.",
		Severity: "danger",
	},
	"fs_write_requires_approval": {
		Short:    "File write",
		Long:     "The agent wants to modify a file. Review the target path and content before approving.",
		Severity: "warning",
	},
	"fs_delete_requires_approval": {
		Short:    "File delete",
		Long:     "The agent wants to delete a file. This action cannot be undone.",
		Severity: "warning",
	},
	"git_commit_requires_approval": {
		Short:    "Git commit",
		Long:     "Creating a commit records changes in version history. Review the message and files.",
		Severity: "warning",
	},
	"git_push_requires_approval": {
		Short:    "Git push",
		Long:     "Pushing shares changes with others. This is irreversible.",
		Severity: "warning",
	},
	"git_push_blocked_by_profile": {
		Short:    "Git push blocked",
		Long:     "The current profile does not allow pushing to remote repositories.",
		Severity: "danger",
	},
	"git_pr_requires_approval": {
		Short:    "Pull request",
		Long:     "Creating a pull request makes changes visible to the team for review.",
		Severity: "warning",
	},
	"git_pr_blocked_by_profile": {
		Short:    "Pull request blocked",
		Long:     "The current profile does not allow creating pull requests.",
		Severity: "danger",
	},
	"git_commit_blocked_by_profile": {
		Short:    "Git commit blocked",
		Long:     "The current profile does not allow creating commits.",
		Severity: "danger",
	},
	"git_blocked_branch": {
		Short:    "Protected branch",
		Long:     "Operations on this branch are blocked by the profile configuration.",
		Severity: "danger",
	},
	"budget_exhausted": {
		Short:    "Budget exceeded",
		Long:     "This session has reached its spending limit. No further actions will run.",
		Severity: "danger",
	},
	"agent_identity_protected": {
		Short:    "Agent identity protected",
		Long:     "This file defines the agent's identity or system prompt. Modifying it could allow the agent to bypass its safety instructions.",
		Severity: "danger",
	},
	"default_deny": {
		Short:    "Not permitted",
		Long:     "This action is not explicitly allowed by the current policy. Actions are denied by default.",
		Severity: "info",
	},
	"unknown_tool": {
		Short:    "Unknown tool",
		Long:     "This tool is not recognized by the policy engine.",
		Severity: "danger",
	},
	"invalid_argv": {
		Short:    "Invalid command",
		Long:     "The command is missing or malformed.",
		Severity: "danger",
	},
	"invalid_path": {
		Short:    "Invalid path",
		Long:     "The file path is missing or malformed.",
		Severity: "danger",
	},
	"allowlisted_shell": {
		Short:    "Allowed command",
		Long:     "This command is on the allowlist and will be executed.",
		Severity: "info",
	},
	"allowlisted_fs_read": {
		Short:    "Allowed read",
		Long:     "Reading from this path is allowed by policy.",
		Severity: "info",
	},
}

// Explain returns the explanation for a rule hit. If the rule hit
// is not found, a generic explanation is returned.
func Explain(ruleHit string) Explanation {
	if e, ok := explanations[ruleHit]; ok {
		return e
	}
	return Explanation{
		Short:    ruleHit,
		Long:     fmt.Sprintf("Policy rule '%s' was triggered.", ruleHit),
		Severity: "info",
	}
}

// ExplainAll returns explanations for all rule hits in order.
func ExplainAll(ruleHits []string) []Explanation {
	result := make([]Explanation, 0, len(ruleHits))
	for _, hit := range ruleHits {
		result = append(result, Explain(hit))
	}
	return result
}

// ExplainWithArgs returns an explanation with format args substituted into the Long field.
func ExplainWithArgs(ruleHit string, args ...any) Explanation {
	e := Explain(ruleHit)
	if len(args) > 0 {
		e.Long = fmt.Sprintf(e.Long, args...)
	}
	return e
}

// AllRuleHits returns all known rule hit keys.
func AllRuleHits() []string {
	keys := make([]string, 0, len(explanations))
	for k := range explanations {
		keys = append(keys, k)
	}
	return keys
}
