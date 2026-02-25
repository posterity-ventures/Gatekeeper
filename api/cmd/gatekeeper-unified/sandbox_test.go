package main

import (
	"encoding/json"
	"testing"
)

func TestSandboxRequestMarshal(t *testing.T) {
	req := SandboxRequest{
		Op:             "shell",
		Workspace:      "/workspace",
		Argv:           []string{"ls", "-la"},
		AllowedArgv0:   []string{"ls"},
		TimeoutSeconds: 5,
		MaxOutputBytes: 64 * 1024,
	}
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SandboxRequest
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Op != "shell" {
		t.Fatalf("expected op=shell, got %s", decoded.Op)
	}
	if decoded.Workspace != "/workspace" {
		t.Fatalf("expected workspace=/workspace, got %s", decoded.Workspace)
	}
	if len(decoded.Argv) != 2 || decoded.Argv[0] != "ls" {
		t.Fatalf("unexpected argv: %v", decoded.Argv)
	}
}

func TestSandboxResponseMarshal(t *testing.T) {
	resp := SandboxResponse{
		Error: "test error",
	}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SandboxResponse
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Error != "test error" {
		t.Fatalf("expected error=test error, got %s", decoded.Error)
	}
}

func TestSandboxFsRequestMarshal(t *testing.T) {
	req := SandboxRequest{
		Op:        "fs",
		Workspace: "/workspace",
		FsOp:      "read",
		Path:      "/workspace/file.txt",
	}
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SandboxRequest
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.FsOp != "read" {
		t.Fatalf("expected fs_op=read, got %s", decoded.FsOp)
	}
}

func TestDetectSandboxMode(t *testing.T) {
	mode := detectSandboxMode("none")
	if mode != "none" {
		t.Fatalf("expected none, got %s", mode)
	}
}

func TestBuildSandboxArgsNone(t *testing.T) {
	args := buildSandboxArgs("none", "/bin/gatekeeper", "/workspace")
	if len(args) < 2 {
		t.Fatal("expected at least 2 args")
	}
	if args[0] != "/bin/gatekeeper" {
		t.Fatalf("expected self binary as first arg, got %s", args[0])
	}
	if args[1] != "--sandbox-child" {
		t.Fatalf("expected --sandbox-child, got %s", args[1])
	}
}
