package approvals

import (
	"testing"
	"time"
)

func TestApprovalArtifactReplay(t *testing.T) {
	signer := NewSigner("test-secret")
	now := time.Now().UTC()
	token, err := signer.Sign(ArtifactClaims{
		ApprovalID: "appr_1",
		ActionHash: "sha256:test",
		SessionID:  "s1",
		AgentID:    "a1",
		IssuedAt:   now,
		ExpiresAt:  now.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}

	claims, reason, ok := signer.VerifyAndConsume(token, now.Add(1*time.Second))
	if !ok {
		t.Fatalf("expected artifact to verify, reason=%s", reason)
	}
	if claims.ApprovalID != "appr_1" {
		t.Fatalf("unexpected approval id: %s", claims.ApprovalID)
	}

	_, reason, ok = signer.VerifyAndConsume(token, now.Add(2*time.Second))
	if ok {
		t.Fatalf("expected replay to fail")
	}
	if reason != ReasonApprovalArtifactReplay {
		t.Fatalf("expected %s, got %s", ReasonApprovalArtifactReplay, reason)
	}
}
