//go:build darwin

package main

import (
	"fmt"
	"os/exec"
)

const sandboxProfile = `(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow sysctl-read)
(allow mach-lookup)
(allow file-read*)
(allow file-write* (subpath "%s"))
(allow file-write* (subpath "/dev"))
(allow file-write* (subpath "/private/tmp"))
`

func detectPlatformSandbox() string {
	if _, err := exec.LookPath("sandbox-exec"); err == nil {
		return "sandbox-exec"
	}
	return "none"
}

func buildSandboxArgs(mode string, selfPath string, workspace string) []string {
	if mode == "sandbox-exec" {
		profile := fmt.Sprintf(sandboxProfile, workspace)
		return []string{
			"sandbox-exec", "-p", profile,
			selfPath, "--sandbox-child",
		}
	}
	return []string{selfPath, "--sandbox-child"}
}
