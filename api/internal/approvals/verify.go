package approvals

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"time"
)

func (s *Signer) Verify(token string, now time.Time) (ArtifactClaims, string, bool) {
	var claims ArtifactClaims
	payloadEnc, sigEnc, ok := splitArtifact(token)
	if !ok {
		return claims, ReasonApprovalArtifactInvalid, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadEnc)
	if err != nil {
		return claims, ReasonApprovalArtifactInvalid, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigEnc)
	if err != nil {
		return claims, ReasonApprovalArtifactInvalid, false
	}
	expected := s.sign(payload)
	if !hmac.Equal(sig, expected) {
		return claims, ReasonApprovalArtifactInvalid, false
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, ReasonApprovalArtifactInvalid, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if claims.ExpiresAt.IsZero() || now.After(claims.ExpiresAt) {
		return claims, ReasonApprovalArtifactExpired, false
	}
	return claims, "", true
}

func (s *Signer) VerifyAndConsume(token string, now time.Time) (ArtifactClaims, string, bool) {
	claims, reason, ok := s.Verify(token, now)
	if !ok {
		return claims, reason, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupReplayLocked(now)
	if seen, exists := s.seenJTI[claims.JTI]; claims.JTI != "" && exists && seen.After(now) {
		return claims, ReasonApprovalArtifactReplay, false
	}
	if seen, exists := s.seenNonce[claims.Nonce]; claims.Nonce != "" && exists && seen.After(now) {
		return claims, ReasonApprovalArtifactReplay, false
	}
	ttl := claims.ExpiresAt
	if ttl.Before(now) {
		ttl = now.Add(1 * time.Minute)
	}
	if claims.JTI != "" {
		s.seenJTI[claims.JTI] = ttl
	}
	if claims.Nonce != "" {
		s.seenNonce[claims.Nonce] = ttl
	}
	return claims, "", true
}

func (s *Signer) cleanupReplayLocked(now time.Time) {
	for key, expiry := range s.seenJTI {
		if !expiry.After(now) {
			delete(s.seenJTI, key)
		}
	}
	for key, expiry := range s.seenNonce {
		if !expiry.After(now) {
			delete(s.seenNonce, key)
		}
	}
}
