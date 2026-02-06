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
}

type RulepackMetadata struct {
	Version              string `json:"version"`
	Channel              string `json:"channel"`
	CreatedAt            string `json:"created_at"`
	MinGatekeeperVersion string `json:"min_gatekeeper_version"`
}
