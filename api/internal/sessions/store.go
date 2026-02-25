package sessions

import (
	"sync"
	"time"
)

const maxEventsPerSession = 100

type Capability string

const (
	CapReadSensitive     Capability = "read_sensitive"
	CapIngestedUntrusted Capability = "ingested_untrusted"
	CapHasEgress         Capability = "has_egress"
)

type CapabilityEvent struct {
	Capability Capability `json:"capability"`
	Tool       string     `json:"tool"`
	Detail     string     `json:"detail"`
	Time       time.Time  `json:"time"`
}

type Session struct {
	Capabilities map[Capability]bool `json:"capabilities"`
	Events       []CapabilityEvent   `json:"events"`
	UpdatedAt    time.Time           `json:"updated_at"`
}

type Store struct {
	mu       sync.Mutex
	sessions map[string]*Session
}

func NewStore() *Store {
	return &Store{sessions: make(map[string]*Session)}
}

func (s *Store) Record(sessionID string, cap Capability, tool string, detail string) {
	if sessionID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		sess = &Session{
			Capabilities: make(map[Capability]bool),
			Events:       []CapabilityEvent{},
		}
		s.sessions[sessionID] = sess
	}
	sess.Capabilities[cap] = true
	sess.UpdatedAt = time.Now().UTC()
	if len(sess.Events) < maxEventsPerSession {
		sess.Events = append(sess.Events, CapabilityEvent{
			Capability: cap,
			Tool:       tool,
			Detail:     detail,
			Time:       sess.UpdatedAt,
		})
	}
}

func (s *Store) GetCapabilities(sessionID string) map[Capability]bool {
	if sessionID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}
	out := make(map[Capability]bool, len(sess.Capabilities))
	for k, v := range sess.Capabilities {
		out[k] = v
	}
	return out
}

func (s *Store) HasTrifecta(sessionID string) bool {
	caps := s.GetCapabilities(sessionID)
	if caps == nil {
		return false
	}
	return caps[CapReadSensitive] && caps[CapIngestedUntrusted] && caps[CapHasEgress]
}

// SessionSummary is a compact view of a session for the exposure API.
type SessionSummary struct {
	SessionID    string              `json:"session_id"`
	Capabilities map[Capability]bool `json:"capabilities"`
	Trifecta     bool                `json:"trifecta"`
	RiskLevel    string              `json:"risk_level"`
	EventCount   int                 `json:"event_count"`
}

// SessionExposure is the detailed exposure data for a single session.
type SessionExposure struct {
	SessionID             string              `json:"session_id"`
	Capabilities          map[Capability]bool `json:"capabilities"`
	Trifecta              bool                `json:"trifecta"`
	RiskLevel             string              `json:"risk_level"`
	Events                []CapabilityEvent   `json:"events"`
	SensitiveFilesAccessed []string           `json:"sensitive_files_accessed"`
	ExternalURLsContacted  []string           `json:"external_urls_contacted"`
	EgressAttempts         []string           `json:"egress_attempts"`
}

// ListSessions returns summaries of all active sessions.
func (s *Store) ListSessions() []SessionSummary {
	s.mu.Lock()
	defer s.mu.Unlock()

	result := make([]SessionSummary, 0, len(s.sessions))
	for id, sess := range s.sessions {
		capsCopy := make(map[Capability]bool, len(sess.Capabilities))
		for k, v := range sess.Capabilities {
			capsCopy[k] = v
		}
		trifecta := capsCopy[CapReadSensitive] && capsCopy[CapIngestedUntrusted] && capsCopy[CapHasEgress]
		result = append(result, SessionSummary{
			SessionID:    id,
			Capabilities: capsCopy,
			Trifecta:     trifecta,
			RiskLevel:    classifyRisk(capsCopy, trifecta),
			EventCount:   len(sess.Events),
		})
	}
	return result
}

// GetExposure returns detailed exposure data for a single session.
func (s *Store) GetExposure(sessionID string) *SessionExposure {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}

	capsCopy := make(map[Capability]bool, len(sess.Capabilities))
	for k, v := range sess.Capabilities {
		capsCopy[k] = v
	}
	trifecta := capsCopy[CapReadSensitive] && capsCopy[CapIngestedUntrusted] && capsCopy[CapHasEgress]

	eventsCopy := make([]CapabilityEvent, len(sess.Events))
	copy(eventsCopy, sess.Events)

	sensitiveFiles := []string{}
	externalURLs := []string{}
	egressAttempts := []string{}
	seenFiles := map[string]bool{}
	seenURLs := map[string]bool{}

	for _, evt := range sess.Events {
		switch evt.Capability {
		case CapReadSensitive:
			if evt.Detail != "" && !seenFiles[evt.Detail] {
				sensitiveFiles = append(sensitiveFiles, evt.Detail)
				seenFiles[evt.Detail] = true
			}
		case CapIngestedUntrusted:
			if evt.Detail != "" && !seenURLs[evt.Detail] {
				externalURLs = append(externalURLs, evt.Detail)
				seenURLs[evt.Detail] = true
			}
		case CapHasEgress:
			detail := evt.Tool
			if evt.Detail != "" {
				detail += " " + evt.Detail
			}
			egressAttempts = append(egressAttempts, detail)
		}
	}

	return &SessionExposure{
		SessionID:              sessionID,
		Capabilities:           capsCopy,
		Trifecta:               trifecta,
		RiskLevel:              classifyRisk(capsCopy, trifecta),
		Events:                 eventsCopy,
		SensitiveFilesAccessed: sensitiveFiles,
		ExternalURLsContacted:  externalURLs,
		EgressAttempts:         egressAttempts,
	}
}

func classifyRisk(caps map[Capability]bool, trifecta bool) string {
	if trifecta {
		return "critical"
	}
	count := 0
	for _, v := range caps {
		if v {
			count++
		}
	}
	switch {
	case count == 0:
		return "clean"
	case count <= 2:
		return "elevated"
	default:
		return "critical"
	}
}
