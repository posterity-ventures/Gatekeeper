package tokens

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gatekeeper/api/internal/model"
)

type Store struct {
	mu     sync.Mutex
	tokens map[string]model.Token
}

func NewStore() *Store {
	return &Store{tokens: make(map[string]model.Token)}
}

func (s *Store) Issue(token model.Token) model.Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token.TokenID == "" {
		token.TokenID = randomID()
	}
	if token.JTI == "" {
		token.JTI = randomID()
	}
	if token.Nonce == "" {
		token.Nonce = randomID()
	}
	token.IssuedAt = time.Now().UTC()
	token.ExpiresAt = token.IssuedAt.Add(time.Duration(token.TTLSeconds) * time.Second)
	if token.Scope != nil && token.ParentScopeHash == "" {
		token.ParentScopeHash = ScopeHash(*token.Scope)
	}
	s.tokens[token.TokenID] = token
	return token
}

func (s *Store) ValidateAndConsume(tokenID string, action model.Action) (bool, *model.Token, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.tokens[tokenID]
	if !ok {
		return false, nil, "token_not_found"
	}
	valid, reason := validateToken(token, action)
	if !valid {
		if reason == "token_expired" {
			delete(s.tokens, tokenID)
		}
		return false, nil, reason
	}
	if token.UsesRemaining <= 0 {
		delete(s.tokens, tokenID)
		return false, nil, "token_exhausted"
	}
	token.UsesRemaining--
	if token.UsesRemaining == 0 {
		delete(s.tokens, tokenID)
	} else {
		s.tokens[tokenID] = token
	}
	return true, &token, ""
}

func (s *Store) ListActive() []model.Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listActiveLocked(func(model.Token) bool { return true })
}

func (s *Store) ListScopedBySession(sessionID string) []model.Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listActiveLocked(func(token model.Token) bool {
		if !isScopedMode(token.Mode) {
			return false
		}
		if sessionID != "" && token.SessionID != sessionID {
			return false
		}
		return true
	})
}

func (s *Store) listActiveLocked(filter func(model.Token) bool) []model.Token {
	now := time.Now().UTC()
	list := make([]model.Token, 0, len(s.tokens))
	for id, token := range s.tokens {
		if now.After(token.ExpiresAt) || token.UsesRemaining <= 0 {
			delete(s.tokens, id)
			continue
		}
		ttl := int(token.ExpiresAt.Sub(now).Seconds())
		if ttl < 0 {
			ttl = 0
		}
		token.TTLSeconds = ttl
		if filter(token) {
			list = append(list, token)
		}
	}
	return list
}

func (s *Store) Validate(tokenID string, action model.Action) (bool, *model.Token, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.tokens[tokenID]
	if !ok {
		return false, nil, "token_not_found"
	}
	valid, reason := validateToken(token, action)
	if !valid {
		if reason == "token_expired" {
			delete(s.tokens, tokenID)
		}
		return false, nil, reason
	}
	return true, &token, ""
}

func randomID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func scopeMatches(scope model.Scope, action model.Action) bool {
	if scope.Tool != "" && scope.Tool != action.Tool {
		return false
	}
	switch action.Tool {
	case "shell.exec":
		if len(scope.CmdAllowlist) == 0 || len(action.Argv) == 0 {
			return false
		}
		return contains(scope.CmdAllowlist, action.Argv[0])
	case "fs.read", "fs.write", "fs.delete":
		if len(scope.Paths) == 0 {
			return false
		}
		return matchesPath(action.Path, scope.Paths)
	case "net.fetch":
		if len(scope.Domains) == 0 || len(scope.Methods) == 0 {
			return false
		}
		host := hostFromURL(action.URL)
		if host == "" {
			return false
		}
		if !containsFolded(scope.Domains, host) {
			return false
		}
		method := strings.ToUpper(strings.TrimSpace(action.Method))
		if !containsFolded(scope.Methods, method) {
			return false
		}
		if scope.MaxBodyBytes > 0 && action.BodyB64 != "" {
			data, err := base64.StdEncoding.DecodeString(action.BodyB64)
			if err != nil || len(data) > scope.MaxBodyBytes {
				return false
			}
		}
		return true
	}
	return false
}

func validateToken(token model.Token, action model.Action) (bool, string) {
	if time.Now().UTC().After(token.ExpiresAt) {
		return false, "token_expired"
	}
	if token.SessionID != "" && token.SessionID != action.SessionID {
		return false, "session_mismatch"
	}
	if token.AgentID != "" && token.AgentID != action.AgentID {
		return false, "agent_mismatch"
	}
	matches := false
	switch token.Mode {
	case model.ApprovalModeOneShotRunNow, "one_shot":
		hash, err := model.ActionHash(action)
		if err == nil && token.ActionHash == hash {
			matches = true
		}
	case model.ApprovalModeScopedGrantOnly, "scoped":
		if token.Scope != nil && scopeMatches(*token.Scope, action) {
			matches = true
		}
	}
	if !matches {
		return false, "scope_mismatch"
	}
	return true, ""
}

func isScopedMode(mode string) bool {
	return mode == model.ApprovalModeScopedGrantOnly || mode == "scoped"
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func matchesPath(path string, patterns []string) bool {
	clean := filepath.Clean(path)
	for _, pattern := range patterns {
		p := filepath.Clean(pattern)
		if strings.HasSuffix(p, string(filepath.Separator)+"**") {
			base := strings.TrimSuffix(p, string(filepath.Separator)+"**")
			if clean == base || strings.HasPrefix(clean, base+string(filepath.Separator)) {
				return true
			}
			continue
		}
		if strings.Contains(p, "*") {
			if ok, _ := filepath.Match(p, clean); ok {
				return true
			}
			continue
		}
		if clean == p {
			return true
		}
	}
	return false
}

func hostFromURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

func containsFolded(list []string, value string) bool {
	if value == "" {
		return false
	}
	needle := strings.ToLower(value)
	for _, item := range list {
		if strings.ToLower(item) == needle {
			return true
		}
	}
	return false
}
