package exec

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestRunShellRejectsEmptyAllowlist(t *testing.T) {
	_, err := RunShell(ShellRequest{
		Argv:         []string{"echo", "hi"},
		AllowedArgv0: []string{},
	})
	if err == nil {
		t.Fatalf("expected error for empty allowed_argv0")
	}
}

func TestRunShellRejectsNotAllowedArgv0(t *testing.T) {
	_, err := RunShell(ShellRequest{
		Argv:         []string{"echo", "hi"},
		AllowedArgv0: []string{"ls"},
	})
	if err == nil {
		t.Fatalf("expected error for argv0 not in allowed_argv0")
	}
}

func TestRunShellRejectsEscapeBinaryEvenIfAllowed(t *testing.T) {
	_, err := RunShell(ShellRequest{
		Argv:         []string{"bash", "-c", "echo hi"},
		AllowedArgv0: []string{"bash"},
	})
	if err == nil {
		t.Fatalf("expected error for escape binary")
	}
}

func TestWorkspaceRealPathTraversal(t *testing.T) {
	root := t.TempDir()
	old := workspaceRoot
	workspaceRoot = root
	defer func() { workspaceRoot = old }()

	_, ok, reason := workspaceRealPath("read", "../../etc/passwd")
	if ok {
		t.Fatalf("expected traversal to be rejected")
	}
	if reason != reasonOutsideWorkspace {
		t.Fatalf("expected reason %q, got %q", reasonOutsideWorkspace, reason)
	}
}

func TestWorkspaceRealPathSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	old := workspaceRoot
	workspaceRoot = root
	defer func() { workspaceRoot = old }()

	linkPath := filepath.Join(root, "out")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatalf("symlink setup failed: %v", err)
	}

	target := filepath.Join(linkPath, "pwned.txt")
	_, ok, reason := workspaceRealPath("write", target)
	if ok {
		t.Fatalf("expected symlink escape to be rejected")
	}
	if reason != reasonSymlinkEscape {
		t.Fatalf("expected reason %q, got %q", reasonSymlinkEscape, reason)
	}
}

func TestWorkspaceRealPathValidSymlink(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	old := workspaceRoot
	workspaceRoot = root
	defer func() { workspaceRoot = old }()

	linkPath := filepath.Join(root, "link")
	if err := os.Symlink(realDir, linkPath); err != nil {
		t.Fatalf("symlink setup failed: %v", err)
	}

	target := filepath.Join(linkPath, "ok.txt")
	_, ok, reason := workspaceRealPath("write", target)
	if !ok {
		t.Fatalf("expected valid symlink to be allowed, reason=%q", reason)
	}
}

func TestRunFsWriteOK(t *testing.T) {
	root := t.TempDir()
	old := workspaceRoot
	workspaceRoot = root
	defer func() { workspaceRoot = old }()

	payload := base64.StdEncoding.EncodeToString([]byte("hello"))
	path := filepath.Join(root, "ok.txt")
	resp, err := RunFs(FsRequest{
		Op:      "write",
		Path:    path,
		DataB64: payload,
	})
	if err != nil {
		t.Fatalf("expected write to succeed, got error: %v", err)
	}
	if resp.Bytes != 5 {
		t.Fatalf("expected 5 bytes written, got %d", resp.Bytes)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected file to exist: %v", err)
	}
}

func TestRunFsWritePayloadTooLarge(t *testing.T) {
	root := t.TempDir()
	oldRoot := workspaceRoot
	workspaceRoot = root
	defer func() { workspaceRoot = oldRoot }()

	oldEnv := os.Getenv("GK_MAX_FS_WRITE_BYTES")
	if err := os.Setenv("GK_MAX_FS_WRITE_BYTES", "4"); err != nil {
		t.Fatalf("setenv failed: %v", err)
	}
	defer func() {
		_ = os.Setenv("GK_MAX_FS_WRITE_BYTES", oldEnv)
	}()

	payload := base64.StdEncoding.EncodeToString([]byte("hello"))
	path := filepath.Join(root, "too-big.txt")
	_, err := RunFs(FsRequest{
		Op:      "write",
		Path:    path,
		DataB64: payload,
	})
	if err == nil {
		t.Fatalf("expected error for oversized payload")
	}
	if err.Error() != reasonFsWritePayloadTooLarge {
		t.Fatalf("expected reason %q, got %q", reasonFsWritePayloadTooLarge, err.Error())
	}
}
