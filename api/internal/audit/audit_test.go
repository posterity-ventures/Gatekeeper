package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatekeeper/api/internal/events"
)

func TestVerifyFilePassesForChainedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := New(path)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	defer logger.Close()

	logger.Log(events.Event{
		Type: "action_submitted",
		Time: time.Now().UTC(),
		Data: map[string]any{"id": "a1"},
	})
	logger.Log(events.Event{
		Type: "decision_made",
		Time: time.Now().UTC(),
		Data: map[string]any{"id": "a1", "decision": "ASK"},
	})

	result, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if result.Entries != 2 {
		t.Fatalf("expected 2 entries, got %d", result.Entries)
	}
	if result.ChainID == "" || result.LastHash == "" {
		t.Fatalf("expected non-empty chain metadata")
	}
}

func TestVerifyFileDetectsTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := New(path)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	logger.Log(events.Event{
		Type: "action_submitted",
		Time: time.Now().UTC(),
		Data: map[string]any{"id": "a1"},
	})
	logger.Log(events.Event{
		Type: "decision_made",
		Time: time.Now().UTC(),
		Data: map[string]any{"id": "a1", "decision": "ASK"},
	})
	_ = logger.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected at least 2 lines")
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &entry); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	entry["type"] = "tampered_event"
	b, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	lines[1] = string(b)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("write tampered file: %v", err)
	}

	_, err = VerifyFile(path)
	if err == nil {
		t.Fatalf("expected verify error")
	}
	vErr, ok := err.(*VerifyError)
	if !ok {
		t.Fatalf("expected VerifyError, got %T", err)
	}
	if vErr.Reason != "entry_hash_mismatch" {
		t.Fatalf("expected entry_hash_mismatch, got %s", vErr.Reason)
	}
}
