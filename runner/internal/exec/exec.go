package exec

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTimeoutSeconds = 5
	defaultMaxOutputBytes = 64 * 1024
	defaultMaxWriteBytes  = 64 * 1024
)

var workspaceRoot = "/workspace"

func SetWorkspaceRoot(path string) { workspaceRoot = path }

const (
	reasonInvalidPath                   = "invalid_path"
	reasonOutsideWorkspace              = "outside_workspace"
	reasonSymlinkEscape                 = "symlink_escape"
	reasonSymlinkResolutionFailed       = "symlink_resolution_failed"
	reasonParentSymlinkResolutionFailed = "parent_symlink_resolution_failed"
	reasonFsWritePayloadTooLarge        = "fs_write_payload_too_large"
)

var escapeBinaries = map[string]struct{}{
	"sh":      {},
	"bash":    {},
	"zsh":     {},
	"fish":    {},
	"curl":    {},
	"wget":    {},
	"python":  {},
	"python3": {},
	"node":    {},
	"perl":    {},
	"ruby":    {},
	"env":     {},
	"busybox": {},
}

type ShellRequest struct {
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	MaxOutputBytes int      `json:"max_output_bytes"`
	AllowedArgv0   []string `json:"allowed_argv0"`
}

type ShellResponse struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	Truncated  bool   `json:"truncated"`
}

type FsRequest struct {
	Op      string `json:"op"`
	Path    string `json:"path"`
	DataB64 string `json:"data_b64"`
}

type FsResponse struct {
	DataB64 string `json:"data_b64,omitempty"`
	Bytes   int    `json:"bytes"`
}

func RunShell(req ShellRequest) (*ShellResponse, error) {
	if len(req.Argv) == 0 {
		return nil, errors.New("argv required")
	}
	if len(req.AllowedArgv0) == 0 {
		return nil, errors.New("allowed_argv0 required")
	}
	argv0 := req.Argv[0]
	if isEscapeBinary(argv0) {
		return nil, fmt.Errorf("argv0 %q blocked: escape binary", argv0)
	}
	if !contains(req.AllowedArgv0, argv0) {
		return nil, fmt.Errorf("argv0 %q not in allowed_argv0", argv0)
	}
	timeout := req.TimeoutSeconds
	if timeout <= 0 {
		timeout = defaultTimeoutSeconds
	}
	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultMaxOutputBytes
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, argv0, req.Argv[1:]...)
	cmd.Dir = workspaceRoot
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}

	stdoutBuf := newLimitedBuffer(maxOut)
	stderrBuf := newLimitedBuffer(maxOut)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else if errors.Is(err, context.DeadlineExceeded) {
			exitCode = -1
		} else {
			exitCode = -1
		}
	}

	return &ShellResponse{
		Stdout:     stdoutBuf.String(),
		Stderr:     stderrBuf.String(),
		ExitCode:   exitCode,
		DurationMs: time.Since(start).Milliseconds(),
		Truncated:  stdoutBuf.Truncated() || stderrBuf.Truncated(),
	}, nil
}

func RunFs(req FsRequest) (*FsResponse, error) {
	path, ok, reason := workspaceRealPath(req.Op, req.Path)
	if !ok {
		return nil, errors.New(reason)
	}
	switch req.Op {
	case "read":
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(data) > defaultMaxOutputBytes {
			data = data[:defaultMaxOutputBytes]
		}
		return &FsResponse{
			DataB64: base64.StdEncoding.EncodeToString(data),
			Bytes:   len(data),
		}, nil
	case "write":
		payload, err := decodeBase64Limited(req.DataB64, maxWriteBytes())
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, payload, 0644); err != nil {
			return nil, err
		}
		return &FsResponse{Bytes: len(payload)}, nil
	case "delete":
		if err := os.Remove(path); err != nil {
			return nil, err
		}
		return &FsResponse{Bytes: 0}, nil
	default:
		return nil, fmt.Errorf("unsupported fs op %q", req.Op)
	}
}

func workspaceRealPath(op, input string) (string, bool, string) {
	if strings.TrimSpace(input) == "" {
		return "", false, reasonInvalidPath
	}
	candidate := filepath.Clean(input)
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(workspaceRoot, candidate)
	}
	rootClean := filepath.Clean(workspaceRoot)
	rootReal := rootClean
	if resolvedRoot, err := filepath.EvalSymlinks(rootClean); err == nil {
		rootReal = resolvedRoot
	}
	if !pathWithinRoot(candidate, rootClean) {
		return "", false, reasonOutsideWorkspace
	}

	switch op {
	case "write":
		dir := filepath.Dir(candidate)
		base := filepath.Base(candidate)

		realDir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return "", false, reasonParentSymlinkResolutionFailed
		}
		realPath := filepath.Join(realDir, base)
		if !pathWithinRoot(realPath, rootReal) {
			return "", false, reasonSymlinkEscape
		}
		return realPath, true, ""
	case "read", "delete":
		realPath, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			dir := filepath.Dir(candidate)
			base := filepath.Base(candidate)
			realDir, err2 := filepath.EvalSymlinks(dir)
			if err2 != nil {
				return "", false, reasonSymlinkResolutionFailed
			}
			realPath = filepath.Join(realDir, base)
		}
		if !pathWithinRoot(realPath, rootReal) {
			return "", false, reasonSymlinkEscape
		}
		return realPath, true, ""
	default:
		return "", false, "unsupported_op"
	}
}

func pathWithinRoot(path, root string) bool {
	if path == root {
		return true
	}
	return strings.HasPrefix(path, root+string(filepath.Separator))
}

func maxWriteBytes() int {
	val := strings.TrimSpace(os.Getenv("GK_MAX_FS_WRITE_BYTES"))
	if val == "" {
		return defaultMaxWriteBytes
	}
	parsed, err := strconv.Atoi(val)
	if err != nil || parsed <= 0 {
		return defaultMaxWriteBytes
	}
	return parsed
}

func decodeBase64Limited(input string, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New(reasonFsWritePayloadTooLarge)
	}
	decoder := base64.NewDecoder(base64.StdEncoding, strings.NewReader(input))
	limited := io.LimitReader(decoder, int64(maxBytes)+1)
	payload, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(payload) > maxBytes {
		return nil, errors.New(reasonFsWritePayloadTooLarge)
	}
	return payload, nil
}

// GitCommitRequest describes a git commit operation.
type GitCommitRequest struct {
	Files   []string `json:"files"`
	Message string   `json:"message"`
}

// GitCommitResponse is the result of a git commit.
type GitCommitResponse struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
}

// GitPushRequest describes a git push operation.
type GitPushRequest struct {
	Branch          string   `json:"branch"`
	BlockedBranches []string `json:"blocked_branches,omitempty"`
}

// GitPushResponse is the result of a git push.
type GitPushResponse struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
}

// GitPRRequest describes a pull request creation.
type GitPRRequest struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	Base  string `json:"base"`
}

// GitPRResponse is the result of a PR creation.
type GitPRResponse struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	PRURL      string `json:"pr_url,omitempty"`
}

// RunGitCommit executes git add + git commit inside the workspace.
func RunGitCommit(req GitCommitRequest) (*GitCommitResponse, error) {
	if req.Message == "" {
		return nil, errors.New("commit message required")
	}
	start := time.Now()

	// Stage files
	if len(req.Files) > 0 {
		addArgs := append([]string{"add", "--"}, req.Files...)
		addCmd := exec.Command("git", addArgs...)
		addCmd.Dir = workspaceRoot
		if out, err := addCmd.CombinedOutput(); err != nil {
			return &GitCommitResponse{
				Stderr:     string(out),
				ExitCode:   exitCodeFrom(err),
				DurationMs: time.Since(start).Milliseconds(),
			}, nil
		}
	}

	// Commit
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	commitCmd := exec.CommandContext(ctx, "git", "commit", "-m", req.Message)
	commitCmd.Dir = workspaceRoot

	stdoutBuf := newLimitedBuffer(defaultMaxOutputBytes)
	stderrBuf := newLimitedBuffer(defaultMaxOutputBytes)
	commitCmd.Stdout = stdoutBuf
	commitCmd.Stderr = stderrBuf

	err := commitCmd.Run()
	exitCode := 0
	if err != nil {
		exitCode = exitCodeFrom(err)
	}

	return &GitCommitResponse{
		Stdout:     stdoutBuf.String(),
		Stderr:     stderrBuf.String(),
		ExitCode:   exitCode,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

// RunGitPush executes git push inside the workspace.
func RunGitPush(req GitPushRequest) (*GitPushResponse, error) {
	branch := req.Branch
	if branch == "" {
		branch = "HEAD"
	}
	for _, blocked := range req.BlockedBranches {
		if strings.EqualFold(blocked, branch) {
			return &GitPushResponse{
				Stderr:   fmt.Sprintf("branch %q is blocked", branch),
				ExitCode: 1,
			}, nil
		}
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	args := []string{"push", "origin"}
	if branch != "HEAD" {
		args = append(args, branch)
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = workspaceRoot

	stdoutBuf := newLimitedBuffer(defaultMaxOutputBytes)
	stderrBuf := newLimitedBuffer(defaultMaxOutputBytes)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		exitCode = exitCodeFrom(err)
	}

	return &GitPushResponse{
		Stdout:     stdoutBuf.String(),
		Stderr:     stderrBuf.String(),
		ExitCode:   exitCode,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

// RunGitPR creates a pull request using the gh CLI.
func RunGitPR(req GitPRRequest) (*GitPRResponse, error) {
	if req.Title == "" {
		return nil, errors.New("PR title required")
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	args := []string{"pr", "create", "--title", req.Title, "--body", req.Body}
	if req.Base != "" {
		args = append(args, "--base", req.Base)
	}
	cmd := exec.CommandContext(ctx, "gh", args...)
	cmd.Dir = workspaceRoot

	stdoutBuf := newLimitedBuffer(defaultMaxOutputBytes)
	stderrBuf := newLimitedBuffer(defaultMaxOutputBytes)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		exitCode = exitCodeFrom(err)
	}

	prURL := strings.TrimSpace(stdoutBuf.String())

	return &GitPRResponse{
		Stdout:     stdoutBuf.String(),
		Stderr:     stderrBuf.String(),
		ExitCode:   exitCode,
		DurationMs: time.Since(start).Milliseconds(),
		PRURL:      prURL,
	}, nil
}

func exitCodeFrom(err error) int {
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode()
	}
	return -1
}

func isEscapeBinary(argv0 string) bool {
	_, ok := escapeBinaries[argv0]
	return ok
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func newLimitedBuffer(max int) *limitedBuffer {
	return &limitedBuffer{max: max}
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() >= l.max {
		l.truncated = true
		return len(p), nil
	}
	remaining := l.max - l.buf.Len()
	if len(p) > remaining {
		l.truncated = true
		l.buf.Write(p[:remaining])
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func (l *limitedBuffer) Truncated() bool {
	return l.truncated
}
