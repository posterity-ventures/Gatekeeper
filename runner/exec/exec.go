// Package exec re-exports runner/internal/exec for use by the unified binary.
package exec

import "gatekeeper/runner/internal/exec"

type ShellRequest = exec.ShellRequest
type ShellResponse = exec.ShellResponse
type FsRequest = exec.FsRequest
type FsResponse = exec.FsResponse
type GitCommitRequest = exec.GitCommitRequest
type GitCommitResponse = exec.GitCommitResponse
type GitPushRequest = exec.GitPushRequest
type GitPushResponse = exec.GitPushResponse
type GitPRRequest = exec.GitPRRequest
type GitPRResponse = exec.GitPRResponse

var RunShell = exec.RunShell
var RunFs = exec.RunFs
var SetWorkspaceRoot = exec.SetWorkspaceRoot
var RunGitCommit = exec.RunGitCommit
var RunGitPush = exec.RunGitPush
var RunGitPR = exec.RunGitPR
