package sessions

import (
	"testing"
)

func TestRecordAndGetCapabilities(t *testing.T) {
	s := NewStore()
	s.Record("sess1", CapReadSensitive, "fs.read", "/root/.ssh/id_rsa")
	caps := s.GetCapabilities("sess1")
	if !caps[CapReadSensitive] {
		t.Fatal("expected read_sensitive")
	}
	if caps[CapHasEgress] {
		t.Fatal("unexpected has_egress")
	}
}

func TestHasTrifecta(t *testing.T) {
	s := NewStore()
	if s.HasTrifecta("sess1") {
		t.Fatal("unexpected trifecta before any events")
	}
	s.Record("sess1", CapReadSensitive, "fs.read", "/root/.ssh/id_rsa")
	if s.HasTrifecta("sess1") {
		t.Fatal("unexpected trifecta with 1 cap")
	}
	s.Record("sess1", CapIngestedUntrusted, "net.fetch", "evil.com")
	if s.HasTrifecta("sess1") {
		t.Fatal("unexpected trifecta with 2 caps")
	}
	s.Record("sess1", CapHasEgress, "net.fetch", "POST")
	if !s.HasTrifecta("sess1") {
		t.Fatal("expected trifecta with all 3 caps")
	}
}

func TestEmptySessionID(t *testing.T) {
	s := NewStore()
	s.Record("", CapReadSensitive, "fs.read", "/etc/passwd")
	caps := s.GetCapabilities("")
	if caps != nil {
		t.Fatal("expected nil caps for empty session")
	}
}

func TestEventsCapped(t *testing.T) {
	s := NewStore()
	for i := 0; i < maxEventsPerSession+10; i++ {
		s.Record("sess1", CapReadSensitive, "fs.read", "/some/path")
	}
	s.mu.Lock()
	sess := s.sessions["sess1"]
	count := len(sess.Events)
	s.mu.Unlock()
	if count > maxEventsPerSession {
		t.Fatalf("events not capped: got %d", count)
	}
}

func TestSeparateSessions(t *testing.T) {
	s := NewStore()
	s.Record("sess1", CapReadSensitive, "fs.read", "/secret")
	s.Record("sess2", CapHasEgress, "net.fetch", "example.com")
	if s.HasTrifecta("sess1") {
		t.Fatal("sess1 should not have trifecta")
	}
	if s.HasTrifecta("sess2") {
		t.Fatal("sess2 should not have trifecta")
	}
}
