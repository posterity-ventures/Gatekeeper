package profiles

// PermissionLevel represents the three-tier permission model.
type PermissionLevel int

const (
	Never      PermissionLevel = 0 // DENY — hard block
	Restricted PermissionLevel = 1 // ASK — requires human approval
	Approved   PermissionLevel = 2 // ALLOW — auto-approved with audit
)

// Profile defines a named permission profile.
type Profile struct {
	Name            string                    `yaml:"name"`
	Description     string                    `yaml:"description"`
	Tools           map[string]ToolPermission `yaml:"tools"`
	Git             GitPermission             `yaml:"git"`
	Budget          BudgetLimits              `yaml:"budget,omitempty"`
	Trifecta        bool                      `yaml:"trifecta_detection"`
	BlockedArgv0    []string                  `yaml:"blocked_argv0,omitempty"`
	EscapeBinaries  []string                  `yaml:"escape_binaries,omitempty"`
	BlockedPatterns []string                  `yaml:"blocked_patterns,omitempty"`
	SensitivePaths  []string                  `yaml:"sensitive_paths,omitempty"`
}

// ToolPermission maps a tool to its permission level and optional constraints.
type ToolPermission struct {
	Level       PermissionLevel `yaml:"level"`
	Constraints ToolConstraints `yaml:"constraints,omitempty"`
}

// ToolConstraints restricts what a tool can do within its permission level.
type ToolConstraints struct {
	AllowedArgv0 []string `yaml:"allowed_argv0,omitempty"`
	AllowedPaths []string `yaml:"allowed_paths,omitempty"`
	Domains      []string `yaml:"domains,omitempty"`
	Methods      []string `yaml:"methods,omitempty"`
}

// GitPermission configures permission levels for git operations.
type GitPermission struct {
	Commit          PermissionLevel `yaml:"commit"`
	Push            PermissionLevel `yaml:"push"`
	PR              PermissionLevel `yaml:"pr"`
	AllowedBranches []string        `yaml:"allowed_branches,omitempty"`
	BlockedBranches []string        `yaml:"blocked_branches,omitempty"`
}

// BudgetLimits configures per-session spending limits.
type BudgetLimits struct {
	MaxCostUSD      float64 `yaml:"max_cost_usd,omitempty"`
	MaxInputTokens  int64   `yaml:"max_input_tokens,omitempty"`
	MaxOutputTokens int64   `yaml:"max_output_tokens,omitempty"`
}

// String returns the human-readable name for a PermissionLevel.
func (p PermissionLevel) String() string {
	switch p {
	case Never:
		return "Never"
	case Restricted:
		return "Restricted"
	case Approved:
		return "Approved"
	default:
		return "Unknown"
	}
}
