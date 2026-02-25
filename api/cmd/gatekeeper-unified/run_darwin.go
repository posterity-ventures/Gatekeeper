//go:build darwin

package main

import (
	"fmt"
	"os/exec"
)

const agentSandboxProfile = `(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow sysctl-read)
(allow mach-lookup)
(allow file-read*)
(allow file-write* (subpath "%s"))
(allow file-write* (subpath "%s"))
(allow file-write* (subpath "/dev"))
(allow file-write* (subpath "/private/tmp"))
(allow network* (local udp "*:*"))
(allow network* (local tcp "localhost:*"))
(allow network* (remote tcp "localhost:%d"))
(allow network* (remote tcp "*:443"))
`

func buildAgentSandboxCmd(binary, workspace, tmpDir string, gkPort int, args ...string) *exec.Cmd {
	if _, err := exec.LookPath("sandbox-exec"); err == nil {
		profile := fmt.Sprintf(agentSandboxProfile, workspace, tmpDir, gkPort)
		cmdArgs := append([]string{"-p", profile, binary}, args...)
		return exec.Command("sandbox-exec", cmdArgs...)
	}
	cmdArgs := append([]string{binary}, args...)
	return exec.Command(cmdArgs[0], cmdArgs[1:]...)
}
