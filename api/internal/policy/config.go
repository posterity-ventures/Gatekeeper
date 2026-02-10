package policy

type PolicyConfig struct {
	Version int `yaml:"version"`
	Allow   struct {
		ShellExec struct {
			Argv0 []string `yaml:"argv0"`
		} `yaml:"shell_exec"`
		FsRead struct {
			Paths []string `yaml:"paths"`
		} `yaml:"fs_read"`
		FsWrite struct {
			Paths []string `yaml:"paths"`
		} `yaml:"fs_write"`
		FsDelete struct {
			Paths []string `yaml:"paths"`
		} `yaml:"fs_delete"`
		NetFetch struct {
			Domains []string `yaml:"domains"`
			Methods []string `yaml:"methods"`
			CIDRs   []string `yaml:"cidrs"`
		} `yaml:"net_fetch"`
	} `yaml:"allow"`
	Blocked struct {
		SensitivePaths    []string `yaml:"sensitive_paths"`
		ShellExecArgv0    []string `yaml:"shell_exec_argv0"`
		ShellExecPatterns []string `yaml:"shell_exec_patterns"`
		EscapeBinaries    []string `yaml:"escape_binaries"`
	} `yaml:"blocked"`
	TrifectaDetection TrifectaDetection `yaml:"trifecta_detection"`
	Git               GitConfig         `yaml:"git"`
}

// GitConfig controls permission levels for git operations.
type GitConfig struct {
	CommitLevel     string   `yaml:"commit_level"`
	PushLevel       string   `yaml:"push_level"`
	PRLevel         string   `yaml:"pr_level"`
	AllowedBranches []string `yaml:"allowed_branches,omitempty"`
	BlockedBranches []string `yaml:"blocked_branches,omitempty"`
}

type TrifectaDetection struct {
	Enabled  bool   `yaml:"enabled"`
	Decision string `yaml:"decision"`
	Reason   string `yaml:"reason"`
}

type RulepackMetadata struct {
	Version              string `json:"version"`
	Channel              string `json:"channel"`
	CreatedAt            string `json:"created_at"`
	MinGatekeeperVersion string `json:"min_gatekeeper_version"`
}
