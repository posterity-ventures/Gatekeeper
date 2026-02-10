package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"time"

	runnerExec "gatekeeper/runner/exec"
)

type SandboxRequest struct {
	Op              string   `json:"op"`
	Workspace       string   `json:"workspace"`
	Argv            []string `json:"argv,omitempty"`
	AllowedArgv0    []string `json:"allowed_argv0,omitempty"`
	TimeoutSeconds  int      `json:"timeout_seconds,omitempty"`
	MaxOutputBytes  int      `json:"max_output_bytes,omitempty"`
	FsOp            string   `json:"fs_op,omitempty"`
	Path            string   `json:"path,omitempty"`
	DataB64         string   `json:"data_b64,omitempty"`
	GitFiles        []string `json:"git_files,omitempty"`
	GitMessage      string   `json:"git_message,omitempty"`
	GitBranch       string   `json:"git_branch,omitempty"`
	GitBlockedBranch []string `json:"git_blocked_branches,omitempty"`
	GitPRTitle      string   `json:"git_pr_title,omitempty"`
	GitPRBody       string   `json:"git_pr_body,omitempty"`
	GitPRBase       string   `json:"git_pr_base,omitempty"`
}

type SandboxResponse struct {
	Shell     *runnerExec.ShellResponse     `json:"shell,omitempty"`
	Fs        *runnerExec.FsResponse        `json:"fs,omitempty"`
	GitCommit *runnerExec.GitCommitResponse `json:"git_commit,omitempty"`
	GitPush   *runnerExec.GitPushResponse   `json:"git_push,omitempty"`
	GitPR     *runnerExec.GitPRResponse     `json:"git_pr,omitempty"`
	Error     string                        `json:"error,omitempty"`
}

func runInSandbox(mode string, req SandboxRequest) (*SandboxResponse, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("cannot find self executable: %w", err)
	}

	input, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal sandbox request: %w", err)
	}

	timeout := req.TimeoutSeconds
	if timeout <= 0 {
		timeout = 10
	}

	args := buildSandboxArgs(mode, self, req.Workspace)

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	done := make(chan error, 1)
	go func() {
		done <- cmd.Run()
	}()

	timer := time.NewTimer(time.Duration(timeout+5) * time.Second)
	defer timer.Stop()

	select {
	case err := <-done:
		if err != nil {
			if stderr.Len() > 0 {
				return nil, fmt.Errorf("sandbox child error: %s", stderr.String())
			}
			return nil, fmt.Errorf("sandbox child error: %w", err)
		}
	case <-timer.C:
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return nil, fmt.Errorf("sandbox child timed out")
	}

	var resp SandboxResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("decode sandbox response: %w (raw: %s)", err, stdout.String())
	}
	return &resp, nil
}
