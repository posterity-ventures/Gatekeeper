package profiles

import "gatekeeper/api/internal/policy"

// ProfileToPolicyConfig converts a Profile into a PolicyConfig for the existing policy engine.
func ProfileToPolicyConfig(p Profile) policy.PolicyConfig {
	var cfg policy.PolicyConfig
	cfg.Version = 1

	// Shell exec
	if tp, ok := p.Tools["shell.exec"]; ok {
		switch tp.Level {
		case Approved:
			if len(tp.Constraints.AllowedArgv0) > 0 {
				cfg.Allow.ShellExec.Argv0 = tp.Constraints.AllowedArgv0
			}
		case Restricted:
			// For Restricted, we set up a broad allowlist so that the policy engine
			// returns ASK (via the trifecta / profile override). We use a sentinel
			// so the engine doesn't default-deny, and the server can convert ASK.
			// Actually, for shell.exec Restricted, we set the allowlist to a broad
			// set and rely on the server to convert ALLOW→ASK before responding.
			// We put a placeholder; the server checks the profile level separately.
			cfg.Allow.ShellExec.Argv0 = []string{}
		}
	}

	// FS read
	if tp, ok := p.Tools["fs.read"]; ok && tp.Level >= Restricted {
		cfg.Allow.FsRead.Paths = []string{"/**"}
		if len(tp.Constraints.AllowedPaths) > 0 {
			cfg.Allow.FsRead.Paths = tp.Constraints.AllowedPaths
		}
	}

	// FS write
	if tp, ok := p.Tools["fs.write"]; ok && tp.Level >= Restricted {
		cfg.Allow.FsWrite.Paths = []string{"/**"}
		if len(tp.Constraints.AllowedPaths) > 0 {
			cfg.Allow.FsWrite.Paths = tp.Constraints.AllowedPaths
		}
	}

	// FS delete
	if tp, ok := p.Tools["fs.delete"]; ok && tp.Level >= Restricted {
		cfg.Allow.FsDelete.Paths = []string{"/**"}
		if len(tp.Constraints.AllowedPaths) > 0 {
			cfg.Allow.FsDelete.Paths = tp.Constraints.AllowedPaths
		}
	}

	// Net fetch
	if tp, ok := p.Tools["net.fetch"]; ok && tp.Level >= Restricted {
		cfg.Allow.NetFetch.Domains = []string{"*"}
		cfg.Allow.NetFetch.Methods = []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"}
		if len(tp.Constraints.Domains) > 0 {
			cfg.Allow.NetFetch.Domains = tp.Constraints.Domains
		}
		if len(tp.Constraints.Methods) > 0 {
			cfg.Allow.NetFetch.Methods = tp.Constraints.Methods
		}
	}

	// Blocked lists
	if len(p.BlockedArgv0) > 0 {
		cfg.Blocked.ShellExecArgv0 = p.BlockedArgv0
	}
	if len(p.EscapeBinaries) > 0 {
		cfg.Blocked.EscapeBinaries = p.EscapeBinaries
	}
	if len(p.BlockedPatterns) > 0 {
		cfg.Blocked.ShellExecPatterns = p.BlockedPatterns
	}
	if len(p.SensitivePaths) > 0 {
		cfg.Blocked.SensitivePaths = p.SensitivePaths
	}

	// Trifecta
	if p.Trifecta {
		cfg.TrifectaDetection.Enabled = true
		cfg.TrifectaDetection.Decision = "ASK"
		cfg.TrifectaDetection.Reason = "trifecta_detected"
	}

	// Git config
	cfg.Git.CommitLevel = LevelToDecision(p.Git.Commit)
	cfg.Git.PushLevel = LevelToDecision(p.Git.Push)
	cfg.Git.PRLevel = LevelToDecision(p.Git.PR)
	cfg.Git.AllowedBranches = p.Git.AllowedBranches
	cfg.Git.BlockedBranches = p.Git.BlockedBranches

	return cfg
}

// ToolLevel returns the permission level for a given tool in the profile.
// Returns Never if the tool is not configured.
func ToolLevel(p Profile, tool string) PermissionLevel {
	if tp, ok := p.Tools[tool]; ok {
		return tp.Level
	}
	return Never
}
