package tokens

import (
	"encoding/base64"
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
		Mode:          model.ApprovalModeOneShotRunNow,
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
		Mode:          model.ApprovalModeScopedGrantOnly,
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

func TestListScopedBySession(t *testing.T) {
	store := NewStore()
	scoped1 := store.Issue(model.Token{
		SessionID:     "s1",
		Mode:          model.ApprovalModeScopedGrantOnly,
		TTLSeconds:    60,
		UsesRemaining: 1,
		Scope: &model.Scope{
			Tool:  "fs.write",
			Paths: []string{"/workspace/**"},
		},
	})
	_ = store.Issue(model.Token{
		SessionID:     "s2",
		Mode:          model.ApprovalModeScopedGrantOnly,
		TTLSeconds:    60,
		UsesRemaining: 1,
		Scope: &model.Scope{
			Tool:  "fs.write",
			Paths: []string{"/workspace/**"},
		},
	})
	_ = store.Issue(model.Token{
		SessionID:     "s1",
		Mode:          model.ApprovalModeOneShotRunNow,
		ActionHash:    "sha256:abc",
		TTLSeconds:    60,
		UsesRemaining: 1,
	})

	list := store.ListScopedBySession("s1")
	if len(list) != 1 {
		t.Fatalf("expected 1 scoped token for s1, got %d", len(list))
	}
	if list[0].TokenID != scoped1.TokenID {
		t.Fatalf("unexpected token_id in scoped list")
	}
	if list[0].Mode != model.ApprovalModeScopedGrantOnly {
		t.Fatalf("expected scoped token, got %s", list[0].Mode)
	}
}

func TestScopedTokenNetFetch(t *testing.T) {
	store := NewStore()
	token := model.Token{
		Mode:          model.ApprovalModeScopedGrantOnly,
		TTLSeconds:    60,
		UsesRemaining: 1,
		Scope: &model.Scope{
			Tool:         "net.fetch",
			Domains:      []string{"example.com"},
			Methods:      []string{"GET"},
			MaxBodyBytes: 4,
		},
	}
	token = store.Issue(token)

	ok, _, _ := store.Validate(token.TokenID, model.Action{
		Tool:   "net.fetch",
		URL:    "https://example.com",
		Method: "get",
	})
	if !ok {
		t.Fatalf("expected net.fetch to match scope")
	}

	tooLarge := base64.StdEncoding.EncodeToString([]byte("0123456789"))
	ok, _, _ = store.Validate(token.TokenID, model.Action{
		Tool:    "net.fetch",
		URL:     "https://example.com",
		Method:  "GET",
		BodyB64: tooLarge,
	})
	if ok {
		t.Fatalf("expected body size to fail scope")
	}

	ok, _, _ = store.Validate(token.TokenID, model.Action{
		Tool:   "net.fetch",
		URL:    "https://other.com",
		Method: "GET",
	})
	if ok {
		t.Fatalf("expected non-allowlisted domain to fail scope")
	}

	ok, _, _ = store.Validate(token.TokenID, model.Action{
		Tool:   "net.fetch",
		URL:    "https://example.com",
		Method: "POST",
	})
	if ok {
		t.Fatalf("expected non-allowlisted method to fail scope")
	}

	ok, _, _ = store.Validate(token.TokenID, model.Action{
		Tool:    "net.fetch",
		URL:     "https://example.com",
		Method:  "GET",
		BodyB64: "not-base64",
	})
	if ok {
		t.Fatalf("expected invalid base64 body to fail scope")
	}

	ok, _, _ = store.Validate(token.TokenID, model.Action{
		Tool:   "net.fetch",
		URL:    "https://EXAMPLE.com:443/path",
		Method: "get",
	})
	if !ok {
		t.Fatalf("expected case-insensitive host/method and explicit port to match scope")
	}
}
