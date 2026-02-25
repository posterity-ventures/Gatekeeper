//go:build linux

package main

import (
	"os/exec"
)

func detectPlatformSandbox() string {
	if _, err := exec.LookPath("unshare"); err == nil {
		return "unshare"
	}
	return "none"
}

func buildSandboxArgs(mode string, selfPath string, _ string) []string {
	if mode == "unshare" {
		return []string{
			"unshare", "--mount", "--net", "--pid", "--fork",
			selfPath, "--sandbox-child",
		}
	}
	return []string{selfPath, "--sandbox-child"}
}
