package model

import "testing"

func TestActionHashStableWithNormalization(t *testing.T) {
	a1 := Action{
		Tool:      "shell.exec",
		Argv:      []string{"ls", "-la"},
		Path:      "/workspace",
		SessionID: "s1",
		AgentID:   "a1",
	}
	a2 := Action{
		Tool:      " shell.exec ",
		Argv:      []string{"ls", "-la"},
		Path:      " /workspace ",
		SessionID: "s1",
		AgentID:   "a1",
	}

	h1, err := ActionHash(a1)
	if err != nil {
		t.Fatalf("hash error: %v", err)
	}
	h2, err := ActionHash(a2)
	if err != nil {
		t.Fatalf("hash error: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("expected normalized hashes to match")
	}
}

func TestActionHashChangesOnData(t *testing.T) {
	a1 := Action{
		Tool:    "fs.write",
		Path:    "/workspace/hello.txt",
		DataB64: "aGVsbG8=",
	}
	a2 := a1
	a2.DataB64 = "d29ybGQ="

	h1, _ := ActionHash(a1)
	h2, _ := ActionHash(a2)
	if h1 == h2 {
		t.Fatalf("expected different hashes for different data")
	}
}
