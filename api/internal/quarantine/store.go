package quarantine

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Entry holds metadata for a quarantined payload.
type Entry struct {
	ID        string   `json:"id"`
	Time      time.Time `json:"time"`
	Tool      string   `json:"tool"`
	Path      string   `json:"path"`
	Reason    string   `json:"reason"`
	RuleHits  []string `json:"rule_hits"`
	Size      int      `json:"size"`
	SessionID string   `json:"session_id,omitempty"`
	AgentID   string   `json:"agent_id,omitempty"`
}

// Store persists quarantined payloads with FIFO eviction.
type Store struct {
	mu      sync.Mutex
	dir     string
	maxSize int64 // max total bytes (default 10MB)
}

const defaultMaxSize = 10 * 1024 * 1024 // 10MB

// New creates a quarantine store in the given directory with default max size.
func New(dir string) (*Store, error) {
	return NewWithMaxSize(dir, defaultMaxSize)
}

// NewWithMaxSize creates a quarantine store with a configurable max size in bytes.
func NewWithMaxSize(dir string, maxSize int64) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("quarantine: create dir: %w", err)
	}
	if maxSize <= 0 {
		maxSize = defaultMaxSize
	}
	return &Store{dir: dir, maxSize: maxSize}, nil
}

// validateID checks that the given ID is safe for use as a filename component.
func validateID(id string) error {
	if id == "" {
		return fmt.Errorf("quarantine: empty id")
	}
	if strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
		return fmt.Errorf("quarantine: invalid id %q", id)
	}
	if id != filepath.Base(id) {
		return fmt.Errorf("quarantine: invalid id %q", id)
	}
	return nil
}

// Capture persists an entry and its raw payload.
func (s *Store) Capture(entry Entry, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if entry.ID == "" {
		entry.ID = fmt.Sprintf("q-%d", time.Now().UnixNano())
	}
	if err := validateID(entry.ID); err != nil {
		return err
	}
	entry.Size = len(data)

	metaPath := filepath.Join(s.dir, entry.ID+".json")
	dataPath := filepath.Join(s.dir, entry.ID+".dat")

	metaBytes, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("quarantine: marshal meta: %w", err)
	}

	if err := os.WriteFile(metaPath, metaBytes, 0600); err != nil {
		return fmt.Errorf("quarantine: write meta: %w", err)
	}
	if err := os.WriteFile(dataPath, data, 0600); err != nil {
		os.Remove(metaPath)
		return fmt.Errorf("quarantine: write data: %w", err)
	}

	s.evict()
	return nil
}

// List returns metadata for all quarantined entries, sorted by time.
func (s *Store) List() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listLocked()
}

func (s *Store) listLocked() ([]Entry, error) {
	matches, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(matches))
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var e Entry
		if err := json.Unmarshal(data, &e); err != nil {
			continue
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Time.Before(entries[j].Time)
	})
	return entries, nil
}

// Get retrieves the raw payload for a quarantined entry.
func (s *Store) Get(id string) ([]byte, error) {
	if err := validateID(id); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dataPath := filepath.Join(s.dir, id+".dat")
	// Verify resolved path is within the store directory
	resolved, err := filepath.Abs(dataPath)
	if err != nil {
		return nil, fmt.Errorf("quarantine: resolve path: %w", err)
	}
	absDir, err := filepath.Abs(s.dir)
	if err != nil {
		return nil, fmt.Errorf("quarantine: resolve dir: %w", err)
	}
	if !strings.HasPrefix(resolved, absDir+string(filepath.Separator)) {
		return nil, fmt.Errorf("quarantine: path traversal blocked")
	}
	return os.ReadFile(resolved)
}

// Count returns the number of quarantined entries.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	matches, _ := filepath.Glob(filepath.Join(s.dir, "*.json"))
	return len(matches)
}

// evict removes oldest entries until total size is within maxSize.
// Accounts for both metadata and payload file sizes.
// Must be called with s.mu held.
func (s *Store) evict() {
	entries, err := s.listLocked()
	if err != nil || len(entries) == 0 {
		return
	}

	var totalSize int64
	for _, e := range entries {
		metaPath := filepath.Join(s.dir, e.ID+".json")
		if info, err := os.Stat(metaPath); err == nil {
			totalSize += info.Size()
		}
		totalSize += int64(e.Size)
	}

	for totalSize > s.maxSize && len(entries) > 0 {
		oldest := entries[0]
		entries = entries[1:]

		metaPath := filepath.Join(s.dir, oldest.ID+".json")
		if info, err := os.Stat(metaPath); err == nil {
			totalSize -= info.Size()
		}
		totalSize -= int64(oldest.Size)

		if err := os.Remove(metaPath); err != nil && !os.IsNotExist(err) {
			log.Printf("quarantine: evict: remove %s: %v", metaPath, err)
		}
		if err := os.Remove(filepath.Join(s.dir, oldest.ID+".dat")); err != nil && !os.IsNotExist(err) {
			log.Printf("quarantine: evict: remove %s.dat: %v", oldest.ID, err)
		}
	}
}
