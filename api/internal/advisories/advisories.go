package advisories

import (
	"bufio"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"gatekeeper/api/internal/model"
)

// Advisory represents a security advisory that can match against tool actions.
type Advisory struct {
	ID          string    `json:"id"`
	Severity    string    `json:"severity"`     // "critical" | "high" | "medium" | "low"
	ToolPattern string    `json:"tool_pattern"` // regex matching tool names
	ArgPattern  string    `json:"arg_pattern"`  // regex matching arguments (argv joined, path, url)
	Action      string    `json:"action"`       // "DENY" | "ASK" | "WARN"
	Description string    `json:"description"`
	Published   time.Time `json:"published"`
}

// Match result from checking an action against advisories.
type MatchResult struct {
	AdvisoryID  string `json:"advisory_id"`
	Action      string `json:"action"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
}

// Store holds active advisories and matches them against actions.
type Store struct {
	mu         sync.RWMutex
	advisories []Advisory
}

// NewStore creates an empty advisory store.
func NewStore() *Store {
	return &Store{}
}

// Load reads advisories from a JSONL file.
func (s *Store) Load(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	var loaded []Advisory
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var adv Advisory
		if err := json.Unmarshal([]byte(line), &adv); err != nil {
			continue
		}
		if adv.ID == "" || adv.ToolPattern == "" {
			continue
		}
		loaded = append(loaded, adv)
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	s.advisories = append(s.advisories, loaded...)
	s.mu.Unlock()
	return nil
}

// Add adds a single advisory to the store.
func (s *Store) Add(adv Advisory) {
	s.mu.Lock()
	s.advisories = append(s.advisories, adv)
	s.mu.Unlock()
}

// Count returns the number of active advisories.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.advisories)
}

// List returns all active advisories.
func (s *Store) List() []Advisory {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Advisory, len(s.advisories))
	copy(out, s.advisories)
	return out
}

// Match checks an action against all advisories and returns matching results.
func (s *Store) Match(action model.Action) []MatchResult {
	s.mu.RLock()
	advisories := s.advisories
	s.mu.RUnlock()

	var matches []MatchResult
	for _, adv := range advisories {
		if matchesAdvisory(adv, action) {
			matches = append(matches, MatchResult{
				AdvisoryID:  adv.ID,
				Action:      adv.Action,
				Description: adv.Description,
				Severity:    adv.Severity,
			})
		}
	}
	return matches
}

func matchesAdvisory(adv Advisory, action model.Action) bool {
	toolRe, err := regexp.Compile(adv.ToolPattern)
	if err != nil {
		return false
	}
	if !toolRe.MatchString(action.Tool) {
		return false
	}
	if adv.ArgPattern == "" {
		return true
	}
	argRe, err := regexp.Compile(adv.ArgPattern)
	if err != nil {
		return false
	}
	// Check various argument fields
	argStr := buildArgString(action)
	return argRe.MatchString(argStr)
}

func buildArgString(action model.Action) string {
	parts := []string{}
	if len(action.Argv) > 0 {
		parts = append(parts, strings.Join(action.Argv, " "))
	}
	if action.Path != "" {
		parts = append(parts, action.Path)
	}
	if action.URL != "" {
		parts = append(parts, action.URL)
	}
	if action.CommitMessage != "" {
		parts = append(parts, action.CommitMessage)
	}
	return strings.Join(parts, " ")
}
