package approvals

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"gatekeeper/api/internal/model"
)

type Store struct {
	mu        sync.Mutex
	approvals map[string]model.Approval
}

func NewStore() *Store {
	return &Store{approvals: make(map[string]model.Approval)}
}

func (s *Store) Create(action model.Action, actionHash string, risk string, reason string, ruleHits []string) model.Approval {
	return s.CreateWithOrigin(action, actionHash, risk, reason, ruleHits, "")
}

func (s *Store) CreateWithOrigin(action model.Action, actionHash string, risk string, reason string, ruleHits []string, origin string) model.Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := randomID()
	approval := model.Approval{
		ID:         id,
		Action:     action,
		ActionHash: actionHash,
		Origin:     origin,
		Risk:       risk,
		Reason:     reason,
		RuleHits:   ruleHits,
		Status:     model.ApprovalPending,
		AskedAt:    time.Now().UTC(),
	}
	s.approvals[id] = approval
	return approval
}

func (s *Store) ListPending() []model.Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []model.Approval{}
	for _, approval := range s.approvals {
		if approval.Status == model.ApprovalPending {
			list = append(list, approval)
		}
	}
	return list
}

func (s *Store) Get(id string) (model.Approval, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	approval, ok := s.approvals[id]
	return approval, ok
}

func (s *Store) Approve(id string, mode string, tokenID string, executedOnApproval bool, tokenConsumed bool) (model.Approval, bool) {
	return s.decide(id, "approved", mode, tokenID, executedOnApproval, tokenConsumed)
}

func (s *Store) Deny(id string) (model.Approval, bool) {
	return s.decide(id, "denied", "", "", false, false)
}

func (s *Store) decide(id string, decision string, mode string, tokenID string, executedOnApproval bool, tokenConsumed bool) (model.Approval, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	approval, ok := s.approvals[id]
	if !ok {
		return model.Approval{}, false
	}
	now := time.Now().UTC()
	if decision == "approved" {
		approval.Status = model.ApprovalApproved
	} else {
		approval.Status = model.ApprovalDenied
	}
	approval.Decision = decision
	approval.DecidedAt = &now
	approval.ApprovalMode = mode
	approval.ExecutedOnApproval = executedOnApproval
	approval.TokenConsumed = tokenConsumed
	approval.Mode = mode
	approval.TokenID = tokenID
	s.approvals[id] = approval
	return approval, true
}

func randomID() string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
