package trifecta

import (
	"path/filepath"
	"strings"
	"sync"

	"gatekeeper/api/internal/model"
)

type Leg uint8

const (
	LegPrivateData Leg = 1 << iota
	LegUntrustedContent
	LegExfiltration
)

const trifectaMask = LegPrivateData | LegUntrustedContent | LegExfiltration

var exfiltrationBinaries = map[string]struct{}{
	"curl":  {},
	"wget":  {},
	"nc":    {},
	"ncat":  {},
	"socat": {},
	"ssh":   {},
	"scp":   {},
	"rsync": {},
	"git":   {},
}

type Tracker struct {
	mu       sync.RWMutex
	sessions map[string]Leg
}

func New() *Tracker {
	return &Tracker{
		sessions: make(map[string]Leg),
	}
}

func (t *Tracker) Record(sessionID string, leg Leg) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" || leg == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sessions[sessionID] = t.sessions[sessionID] | leg
}

func (t *Tracker) RecordFromAction(sessionID string, action model.Action) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return
	}
	action = model.NormalizeAction(action)
	switch action.Tool {
	case "fs.read":
		t.Record(sessionID, LegPrivateData)
	case "net.fetch":
		t.Record(sessionID, LegUntrustedContent)
		if t.IsExfiltrationAction(action) {
			t.Record(sessionID, LegExfiltration)
		}
	case "shell.exec":
		if t.IsExfiltrationAction(action) {
			t.Record(sessionID, LegExfiltration)
		}
	case "fs.write":
		if t.IsExfiltrationAction(action) {
			t.Record(sessionID, LegExfiltration)
		}
	}
}

func (t *Tracker) ActiveLegs(sessionID string) Leg {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.sessions[sessionID]
}

func (t *Tracker) IsTrifectaComplete(sessionID string) bool {
	return t.ActiveLegs(sessionID)&trifectaMask == trifectaMask
}

func (t *Tracker) ShouldEscalate(sessionID string, action model.Action) bool {
	if !t.IsExfiltrationAction(action) {
		return false
	}
	legs := t.ActiveLegs(sessionID) | LegExfiltration
	return legs&trifectaMask == trifectaMask
}

func (t *Tracker) IsExfiltrationAction(action model.Action) bool {
	action = model.NormalizeAction(action)
	switch action.Tool {
	case "net.fetch":
		method := strings.ToUpper(strings.TrimSpace(action.Method))
		if method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE" {
			return true
		}
		return strings.TrimSpace(action.BodyB64) != ""
	case "shell.exec":
		if len(action.Argv) == 0 {
			return false
		}
		argv0 := strings.ToLower(filepath.Base(strings.TrimSpace(action.Argv[0])))
		_, ok := exfiltrationBinaries[argv0]
		return ok
	case "fs.write":
		return isOutsideWorkspace(action.Path)
	default:
		return false
	}
}

func (t *Tracker) SessionsWithTrifecta() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	count := 0
	for _, legs := range t.sessions {
		if legs&trifectaMask == trifectaMask {
			count++
		}
	}
	return count
}

func LegsString(legs Leg) string {
	parts := []string{}
	if legs&LegPrivateData != 0 {
		parts = append(parts, "private_data")
	}
	if legs&LegUntrustedContent != 0 {
		parts = append(parts, "untrusted_content")
	}
	if legs&LegExfiltration != 0 {
		parts = append(parts, "exfiltration")
	}
	return strings.Join(parts, "|")
}

func isOutsideWorkspace(path string) bool {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" {
		return false
	}
	return clean != "/workspace" && !strings.HasPrefix(clean, "/workspace/")
}
