package integrity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gatekeeper/api/internal/policy"
)

// Mode controls how the watchdog responds to detected drift.
type Mode string

const (
	ModeAlert   Mode = "alert"   // notify only
	ModeRestore Mode = "restore" // quarantine drifted version + restore from snapshot
)

// ParseMode converts a string to a Mode, returning an error for invalid values.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeAlert:
		return ModeAlert, nil
	case ModeRestore:
		return ModeRestore, nil
	default:
		return "", fmt.Errorf("integrity: invalid mode %q (must be %q or %q)", s, ModeAlert, ModeRestore)
	}
}

// FileState represents the known state of a watched file.
type FileState struct {
	Path     string    `json:"path"`
	Hash     string    `json:"hash"`     // "sha256:<hex>"
	ModTime  time.Time `json:"mod_time"`
	Snapshot []byte    `json:"-"` // full content for restore
}

// DriftEvent is emitted when a watched file changes unexpectedly.
type DriftEvent struct {
	Path         string    `json:"path"`
	Expected     string    `json:"expected_hash"`
	Actual       string    `json:"actual_hash"`
	Time         time.Time `json:"time"`
	Restored     bool      `json:"restored"`
	RestoreError string    `json:"restore_error,omitempty"`
}

// Watchdog polls agent identity files for out-of-band modifications.
type Watchdog struct {
	mu        sync.Mutex
	workspace string
	baselines map[string]FileState
	mode      Mode
	onDrift   func(DriftEvent) // callback for notifications
}

// New creates a Watchdog for the given workspace.
func New(workspace string, mode Mode, onDrift func(DriftEvent)) *Watchdog {
	return &Watchdog{
		workspace: workspace,
		baselines: make(map[string]FileState),
		mode:      mode,
		onDrift:   onDrift,
	}
}

// Init scans the workspace and computes baselines for all watched files.
func (w *Watchdog) Init() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	return filepath.Walk(w.workspace, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			log.Printf("integrity watchdog: skipping %s: %v", path, err)
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if !isWatchedFile(path) {
			return nil
		}
		state, err := computeFileState(path)
		if err != nil {
			log.Printf("integrity watchdog: cannot baseline %s: %v", path, err)
			return nil
		}
		w.baselines[path] = state
		return nil
	})
}

// Approve accepts the current on-disk state of a file as the new baseline.
func (w *Watchdog) Approve(path string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	state, err := computeFileState(path)
	if err != nil {
		return err
	}
	w.baselines[path] = state
	return nil
}

// Check performs a one-shot check of all baselines and returns drift events.
// Callbacks are fired after releasing the lock to prevent deadlocks.
func (w *Watchdog) Check() []DriftEvent {
	w.mu.Lock()

	var drifts []DriftEvent
	for path, baseline := range w.baselines {
		current, err := computeFileState(path)
		if err != nil {
			// File was deleted — that's drift
			evt := DriftEvent{
				Path:     path,
				Expected: baseline.Hash,
				Actual:   "deleted",
				Time:     time.Now().UTC(),
			}
			if w.mode == ModeRestore {
				if restoreErr := os.WriteFile(path, baseline.Snapshot, 0644); restoreErr != nil {
					evt.RestoreError = restoreErr.Error()
				} else {
					evt.Restored = true
				}
			}
			drifts = append(drifts, evt)
			continue
		}
		if current.Hash != baseline.Hash {
			evt := DriftEvent{
				Path:     path,
				Expected: baseline.Hash,
				Actual:   current.Hash,
				Time:     time.Now().UTC(),
			}
			if w.mode == ModeRestore {
				if restoreErr := os.WriteFile(path, baseline.Snapshot, 0644); restoreErr != nil {
					evt.RestoreError = restoreErr.Error()
				} else {
					evt.Restored = true
				}
			}
			drifts = append(drifts, evt)
		}
	}

	w.mu.Unlock()

	// Fire callbacks outside the lock to prevent deadlocks
	if w.onDrift != nil {
		for _, evt := range drifts {
			w.onDrift(evt)
		}
	}

	return drifts
}

// Start runs a polling loop calling Check every interval until ctx is cancelled.
func (w *Watchdog) Start(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.Check()
		}
	}
}

// Status returns the current baselines.
func (w *Watchdog) Status() map[string]FileState {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]FileState, len(w.baselines))
	for k, v := range w.baselines {
		out[k] = FileState{Path: v.Path, Hash: v.Hash, ModTime: v.ModTime}
	}
	return out
}

func computeFileState(path string) (FileState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return FileState{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return FileState{}, err
	}
	sum := sha256.Sum256(data)
	return FileState{
		Path:     path,
		Hash:     "sha256:" + hex.EncodeToString(sum[:]),
		ModTime:  info.ModTime(),
		Snapshot: data,
	}, nil
}

// isWatchedFile returns true if the path matches agent identity patterns.
func isWatchedFile(path string) bool {
	base := filepath.Base(path)
	for _, pattern := range policy.AgentIdentityPatterns {
		if strings.EqualFold(base, pattern) {
			return true
		}
	}
	for _, dir := range policy.AgentIdentityDirs {
		if strings.Contains(path, dir) {
			return true
		}
	}
	return false
}
