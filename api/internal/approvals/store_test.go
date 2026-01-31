package approvals

import (
	"testing"

	"gatekeeper/api/internal/model"
)

func TestApprovalLifecycle(t *testing.T) {
	store := NewStore()
	action := model.Action{Tool: "fs.write", Path: "/workspace/hello.txt"}
	approval := store.Create(action, "sha256:abc", "DISRUPTIVE", "fs_write_requires_approval", []string{"fs_write_requires_approval"})

	pending := store.ListPending()
	if len(pending) != 1 {
		t.Fatalf("expected one pending approval")
	}
	if pending[0].ID != approval.ID {
		t.Fatalf("unexpected approval ID")
	}

	approved, ok := store.Approve(approval.ID, model.ApprovalModeOneShotRunNow, "token-1", true, true)
	if !ok || approved.Status != model.ApprovalApproved {
		t.Fatalf("expected approval to be approved")
	}
	if approved.ApprovalMode != model.ApprovalModeOneShotRunNow {
		t.Fatalf("expected approval_mode to be set")
	}
	if !approved.ExecutedOnApproval || !approved.TokenConsumed {
		t.Fatalf("expected executed_on_approval and token_consumed to be true")
	}

	approval2 := store.Create(action, "sha256:def", "DISRUPTIVE", "fs_write_requires_approval", []string{"fs_write_requires_approval"})
	if denied, ok := store.Deny(approval2.ID); !ok || denied.Status != model.ApprovalDenied {
		t.Fatalf("expected approval to be denied")
	}
}
