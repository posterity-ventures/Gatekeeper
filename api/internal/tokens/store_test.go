package tokens

import (
	"testing"

	"gatekeeper/api/internal/model"
)

func TestOneShotTokenConsume(t *testing.T) {
	store := NewStore()
	action := model.Action{
		Tool:      "shell.exec",
		Argv:      []string{"ls", "-la"},
		SessionID: "s1",
		AgentID:   "a1",
	}
	hash, _ := model.ActionHash(action)

	token := model.Token{
		SessionID:     "s1",
		AgentID:       "a1",
		Mode:          "one_shot",
		ActionHash:    hash,
		TTLSeconds:    60,
		UsesRemaining: 1,
	}
	token = store.Issue(token)

	ok, _, reason := store.Validate(token.TokenID, action)
	if !ok {
		t.Fatalf("expected token to validate, reason=%s", reason)
	}

	ok, _, reason = store.ValidateAndConsume(token.TokenID, action)
	if !ok {
		t.Fatalf("expected token to consume, reason=%s", reason)
	}

	ok, _, _ = store.Validate(token.TokenID, action)
	if ok {
		t.Fatalf("expected token to be exhausted")
	}
}

func TestScopedTokenPaths(t *testing.T) {
	store := NewStore()
	token := model.Token{
		Mode:          "scoped",
		TTLSeconds:    60,
		UsesRemaining: 2,
		Scope: &model.Scope{
			Tool:  "fs.write",
			Paths: []string{"/workspace/**"},
		},
	}
	token = store.Issue(token)

	ok, _, _ := store.Validate(token.TokenID, model.Action{
		Tool: "fs.write",
		Path: "/workspace/hello.txt",
	})
	if !ok {
		t.Fatalf("expected workspace path to match scope")
	}

	ok, _, _ = store.Validate(token.TokenID, model.Action{
		Tool: "fs.write",
		Path: "/etc/passwd",
	})
	if ok {
		t.Fatalf("expected non-workspace path to fail scope")
	}
}
