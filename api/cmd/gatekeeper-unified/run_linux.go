//go:build linux

package main

import (
	"os/exec"
)

// buildAgentSandboxCmd wraps the agent binary in Linux unshare isolation.
// Note: --net is NOT used because localhost loopback setup requires CAP_NET_ADMIN.
// Network egress is controlled by Gatekeeper policy instead.
func buildAgentSandboxCmd(binary, workspace, tmpDir string, gkPort int, args ...string) *exec.Cmd {
	if _, err := exec.LookPath("unshare"); err == nil {
		cmdArgs := append([]string{"--mount", "--pid", "--fork", binary}, args...)
		return exec.Command("unshare", cmdArgs...)
	}
	cmdArgs := append([]string{binary}, args...)
	return exec.Command(cmdArgs[0], cmdArgs[1:]...)
}
