package approvals

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

const (
	ReasonApprovalArtifactInvalid = "approval_artifact_invalid"
	ReasonApprovalArtifactExpired = "approval_artifact_expired"
	ReasonApprovalArtifactReplay  = "approval_artifact_replayed"
)

type ArtifactClaims struct {
	ApprovalID      string    `json:"approval_id"`
	ActionHash      string    `json:"action_hash"`
	Mode            string    `json:"mode,omitempty"`
	ScopeHash       string    `json:"scope_hash,omitempty"`
	SessionID       string    `json:"session_id,omitempty"`
	AgentID         string    `json:"agent_id,omitempty"`
	JTI             string    `json:"jti"`
	Nonce           string    `json:"nonce"`
	IssuedAt        time.Time `json:"iat"`
	ExpiresAt       time.Time `json:"exp"`
	ParentScopeHash string    `json:"parent_scope_hash,omitempty"`
}

type Signer struct {
	secret    []byte
	mu        sync.Mutex
	seenJTI   map[string]time.Time
	seenNonce map[string]time.Time
}

func NewSigner(secret string) *Signer {
	return &Signer{
		secret:    []byte(secret),
		seenJTI:   make(map[string]time.Time),
		seenNonce: make(map[string]time.Time),
	}
}

func (s *Signer) Sign(claims ArtifactClaims) (string, error) {
	if claims.JTI == "" {
		claims.JTI = randomArtifactID()
	}
	if claims.Nonce == "" {
		claims.Nonce = randomArtifactID()
	}
	if claims.IssuedAt.IsZero() {
		claims.IssuedAt = time.Now().UTC()
	}
	if claims.ExpiresAt.IsZero() {
		claims.ExpiresAt = claims.IssuedAt.Add(10 * time.Minute)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	sig := s.sign(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (s *Signer) sign(payload []byte) []byte {
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

func randomArtifactID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func splitArtifact(token string) (string, string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}
