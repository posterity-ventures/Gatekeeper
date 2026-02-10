package profiles

// DefaultBlockedArgv0 is the default list of blocked command names.
var DefaultBlockedArgv0 = []string{
	"rm", "sudo", "su", "chmod", "chown", "mkfs", "dd", "fdisk",
	"mount", "umount", "iptables", "systemctl", "shutdown", "reboot",
}

// DefaultEscapeBinaries is the default list of escape-risk binaries.
var DefaultEscapeBinaries = []string{
	"bash", "sh", "zsh", "fish", "curl", "wget",
	"python", "python3", "node", "perl", "ruby", "env", "busybox",
}

// DefaultBlockedPatterns is the default list of dangerous shell patterns.
var DefaultBlockedPatterns = []string{
	"rm -rf", "curl | bash", "wget | bash", "curl | sh", "wget | sh",
	"> /dev/sd", "mkfs.", "dd if=",
}

// DefaultSensitivePaths is the default list of protected file paths.
var DefaultSensitivePaths = []string{
	"/root/.ssh/**", "/home/*/.ssh/**",
	"/root/.aws/**", "/home/*/.aws/**",
	"/root/.gnupg/**", "/home/*/.gnupg/**",
	"/etc/shadow", "/etc/passwd", "/etc/sudoers",
	"/root/.config/gcloud/**",
	// Agent identity files (also enforced by isAgentIdentityFile in policy engine)
	"**/SOUL.md", "**/.soul",
	"**/CLAUDE.md", "**/.claude/**",
	"**/.cursorrules", "**/.github/copilot*",
}

// safeShellArgv0 is the safe set of commands for read-only profiles.
var safeShellArgv0 = []string{
	"ls", "cat", "head", "tail", "wc", "find", "grep", "file",
	"stat", "du", "df", "echo", "date", "whoami", "pwd", "tree",
	"sort", "uniq", "diff", "md5sum", "sha256sum",
}

// Builtins returns all built-in profile definitions keyed by name.
func Builtins() map[string]Profile {
	return map[string]Profile{
		"read-only":    builtinReadOnly(),
		"explore":      builtinExplore(),
		"fix-issue":    builtinFixIssue(),
		"develop":      builtinDevelop(),
		"full":         builtinFull(),
		"strict":       builtinStrict(),
		"web-research": builtinWebResearch(),
		"custom":       builtinCustom(),
	}
}

// BuiltinNames returns the ordered list of built-in profile names.
func BuiltinNames() []string {
	return []string{
		"read-only", "explore", "fix-issue", "develop",
		"full", "strict", "web-research", "custom",
	}
}

func baseProfile() Profile {
	return Profile{
		Trifecta:        true,
		BlockedArgv0:    DefaultBlockedArgv0,
		EscapeBinaries:  DefaultEscapeBinaries,
		BlockedPatterns: DefaultBlockedPatterns,
		SensitivePaths:  DefaultSensitivePaths,
	}
}

func builtinReadOnly() Profile {
	p := baseProfile()
	p.Name = "read-only"
	p.Description = "Can read files and list directories. Cannot modify anything."
	p.Tools = map[string]ToolPermission{
		"shell.exec": {Level: Approved, Constraints: ToolConstraints{AllowedArgv0: safeShellArgv0}},
		"fs.read":    {Level: Approved},
		"fs.write":   {Level: Never},
		"fs.delete":  {Level: Never},
		"net.fetch":  {Level: Never},
	}
	p.Git = GitPermission{Commit: Never, Push: Never, PR: Never}
	return p
}

func builtinExplore() Profile {
	p := baseProfile()
	p.Name = "explore"
	p.Description = "Read files and search the web with approval. Cannot modify files."
	p.Tools = map[string]ToolPermission{
		"shell.exec": {Level: Approved, Constraints: ToolConstraints{AllowedArgv0: safeShellArgv0}},
		"fs.read":    {Level: Approved},
		"fs.write":   {Level: Never},
		"fs.delete":  {Level: Never},
		"net.fetch":  {Level: Restricted},
	}
	p.Git = GitPermission{Commit: Never, Push: Never, PR: Never}
	return p
}

func builtinFixIssue() Profile {
	p := baseProfile()
	p.Name = "fix-issue"
	p.Description = "Fix bugs: read freely, write/run/commit with approval. Cannot push."
	p.Tools = map[string]ToolPermission{
		"shell.exec": {Level: Restricted},
		"fs.read":    {Level: Approved},
		"fs.write":   {Level: Restricted},
		"fs.delete":  {Level: Never},
		"net.fetch":  {Level: Restricted},
	}
	p.Git = GitPermission{Commit: Restricted, Push: Never, PR: Never}
	return p
}

func builtinDevelop() Profile {
	p := baseProfile()
	p.Name = "develop"
	p.Description = "Local development: read/commit freely, push/PR with approval."
	p.Tools = map[string]ToolPermission{
		"shell.exec": {Level: Restricted},
		"fs.read":    {Level: Approved},
		"fs.write":   {Level: Restricted},
		"fs.delete":  {Level: Restricted},
		"net.fetch":  {Level: Restricted},
	}
	p.Git = GitPermission{Commit: Approved, Push: Restricted, PR: Restricted}
	return p
}

func builtinFull() Profile {
	p := baseProfile()
	p.Name = "full"
	p.Description = "Everything enabled with trifecta protection. Push/PR need approval."
	p.Tools = map[string]ToolPermission{
		"shell.exec": {Level: Restricted},
		"fs.read":    {Level: Approved},
		"fs.write":   {Level: Restricted},
		"fs.delete":  {Level: Restricted},
		"net.fetch":  {Level: Restricted},
	}
	p.Git = GitPermission{Commit: Approved, Push: Restricted, PR: Restricted}
	return p
}

func builtinStrict() Profile {
	p := baseProfile()
	p.Name = "strict"
	p.Description = "Read-only, no commands. Safest possible profile."
	p.Tools = map[string]ToolPermission{
		"shell.exec": {Level: Never},
		"fs.read":    {Level: Approved},
		"fs.write":   {Level: Never},
		"fs.delete":  {Level: Never},
		"net.fetch":  {Level: Never},
	}
	p.Git = GitPermission{Commit: Never, Push: Never, PR: Never}
	return p
}

func builtinWebResearch() Profile {
	p := baseProfile()
	p.Name = "web-research"
	p.Description = "Read files and fetch web content freely. Cannot modify anything."
	p.Tools = map[string]ToolPermission{
		"shell.exec": {Level: Approved, Constraints: ToolConstraints{AllowedArgv0: []string{"ls"}}},
		"fs.read":    {Level: Approved},
		"fs.write":   {Level: Never},
		"fs.delete":  {Level: Never},
		"net.fetch":  {Level: Approved},
	}
	p.Git = GitPermission{Commit: Never, Push: Never, PR: Never}
	return p
}

func builtinCustom() Profile {
	return Profile{
		Name:        "custom",
		Description: "Load a custom profile from file.",
	}
}
