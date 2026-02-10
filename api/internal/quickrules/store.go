package quickrules

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gatekeeper/api/internal/model"
)

// Rule is a temporary policy override that auto-approves matching actions.
type Rule struct {
	ID          string    `json:"id"`
	Label       string    `json:"label"`
	Tool        string    `json:"tool"`                  // "fs.write", "net.fetch", "*"
	PathPattern string    `json:"path_pattern,omitempty"` // "/workspace/**"
	Domain      string    `json:"domain,omitempty"`       // "example.com"
	SessionID   string    `json:"session_id,omitempty"`   // "" = all sessions
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
	UsedCount   int       `json:"used_count"`
}

// Store holds active quick rules in memory.
type Store struct {
	mu    sync.RWMutex
	rules map[string]*Rule
}

func NewStore() *Store {
	return &Store{rules: make(map[string]*Rule)}
}

func (s *Store) Add(r Rule) Rule {
	s.mu.Lock()
	defer s.mu.Unlock()

	if r.ID == "" {
		buf := make([]byte, 8)
		rand.Read(buf)
		r.ID = hex.EncodeToString(buf)
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	if r.ExpiresAt.IsZero() {
		r.ExpiresAt = r.CreatedAt.Add(1 * time.Hour)
	}
	s.rules[r.ID] = &r
	return r
}

func (s *Store) Remove(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.rules[id]
	delete(s.rules, id)
	return ok
}

// Match returns the first rule that matches the given action, or nil.
func (s *Store) Match(action model.Action) *Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now().UTC()
	for _, r := range s.rules {
		if now.After(r.ExpiresAt) {
			continue
		}
		if r.SessionID != "" && r.SessionID != action.SessionID {
			continue
		}
		if r.Tool != "*" && r.Tool != action.Tool {
			continue
		}
		// Path-based matching for fs tools
		if r.PathPattern != "" {
			actionPath := action.Path
			if actionPath == "" {
				continue
			}
			if !matchGlob(r.PathPattern, actionPath) {
				continue
			}
		}
		// Domain matching for net.fetch
		if r.Domain != "" {
			if !matchDomain(r.Domain, action.URL) {
				continue
			}
		}
		return r
	}
	return nil
}

// RecordUse increments the use count for a rule.
func (s *Store) RecordUse(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.rules[id]; ok {
		r.UsedCount++
	}
}

// List returns all non-expired rules.
func (s *Store) List() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now().UTC()
	var out []Rule
	for _, r := range s.rules {
		if now.Before(r.ExpiresAt) {
			out = append(out, *r)
		}
	}
	return out
}

// Cleanup removes expired rules.
func (s *Store) Cleanup() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	removed := 0
	for id, r := range s.rules {
		if now.After(r.ExpiresAt) {
			delete(s.rules, id)
			removed++
		}
	}
	return removed
}

func matchGlob(pattern, path string) bool {
	clean := filepath.Clean(path)
	p := filepath.Clean(pattern)
	if strings.HasSuffix(p, string(filepath.Separator)+"**") {
		base := strings.TrimSuffix(p, string(filepath.Separator)+"**")
		return clean == base || strings.HasPrefix(clean, base+string(filepath.Separator))
	}
	if strings.Contains(p, "*") {
		ok, _ := filepath.Match(p, clean)
		return ok
	}
	return clean == p
}

func matchDomain(domain, rawURL string) bool {
	if rawURL == "" {
		return false
	}
	// Extract host from URL
	idx := strings.Index(rawURL, "://")
	if idx < 0 {
		return false
	}
	rest := rawURL[idx+3:]
	slashIdx := strings.Index(rest, "/")
	host := rest
	if slashIdx >= 0 {
		host = rest[:slashIdx]
	}
	// Strip port
	if colonIdx := strings.LastIndex(host, ":"); colonIdx >= 0 {
		host = host[:colonIdx]
	}
	return strings.EqualFold(host, domain)
}
