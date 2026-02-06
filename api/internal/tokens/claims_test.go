package tokens

import (
	"testing"

	"gatekeeper/api/internal/model"
)

func TestScopeCannotEscalate(t *testing.T) {
	envelope := model.Scope{
		Tool:             "net.fetch",
		Domains:          []string{"example.com"},
		Methods:          []string{"GET"},
		MaxBodyBytes:     128,
		MaxResponseBytes: 1024,
	}

	allowed := model.Scope{
		Tool:             "net.fetch",
		Domains:          []string{"example.com"},
		Methods:          []string{"GET"},
		MaxBodyBytes:     64,
		MaxResponseBytes: 512,
	}
	if !ScopeWithinEnvelope(allowed, envelope) {
		t.Fatalf("expected narrowed scope to be accepted")
	}

	escalatedDomain := model.Scope{
		Tool:             "net.fetch",
		Domains:          []string{"example.com", "google.com"},
		Methods:          []string{"GET"},
		MaxBodyBytes:     64,
		MaxResponseBytes: 512,
	}
	if ScopeWithinEnvelope(escalatedDomain, envelope) {
		t.Fatalf("expected additional domain to be rejected")
	}

	escalatedMethod := model.Scope{
		Tool:             "net.fetch",
		Domains:          []string{"example.com"},
		Methods:          []string{"GET", "POST"},
		MaxBodyBytes:     64,
		MaxResponseBytes: 512,
	}
	if ScopeWithinEnvelope(escalatedMethod, envelope) {
		t.Fatalf("expected additional method to be rejected")
	}
}
