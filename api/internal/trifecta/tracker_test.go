package trifecta

import (
	"encoding/base64"
	"testing"

	"gatekeeper/api/internal/model"
)

func TestTrackerRecordAndCompletion(t *testing.T) {
	tracker := New()
	session := "s1"

	if tracker.IsTrifectaComplete(session) {
		t.Fatalf("expected empty session to be incomplete")
	}

	tracker.Record(session, LegPrivateData)
	if legs := tracker.ActiveLegs(session); legs != LegPrivateData {
		t.Fatalf("unexpected legs: %v", legs)
	}

	tracker.Record(session, LegUntrustedContent)
	if tracker.IsTrifectaComplete(session) {
		t.Fatalf("expected incomplete trifecta with two legs")
	}

	tracker.Record(session, LegExfiltration)
	if !tracker.IsTrifectaComplete(session) {
		t.Fatalf("expected trifecta completion")
	}
}

func TestTrackerShouldEscalate(t *testing.T) {
	tracker := New()
	session := "s-escalate"
	tracker.Record(session, LegPrivateData)
	tracker.Record(session, LegUntrustedContent)

	action := model.Action{
		Tool:      "net.fetch",
		URL:       "https://example.com/upload",
		Method:    "GET",
		BodyB64:   base64.StdEncoding.EncodeToString([]byte("payload")),
		SessionID: session,
	}
	if !tracker.ShouldEscalate(session, action) {
		t.Fatalf("expected exfiltration action to complete trifecta")
	}
}

func TestTrackerIsExfiltrationAction(t *testing.T) {
	tracker := New()
	tests := []struct {
		name   string
		action model.Action
		want   bool
	}{
		{
			name: "net fetch post",
			action: model.Action{
				Tool:   "net.fetch",
				URL:    "https://example.com",
				Method: "POST",
			},
			want: true,
		},
		{
			name: "net fetch get with body",
			action: model.Action{
				Tool:    "net.fetch",
				URL:     "https://example.com",
				Method:  "GET",
				BodyB64: base64.StdEncoding.EncodeToString([]byte("x")),
			},
			want: true,
		},
		{
			name: "shell curl",
			action: model.Action{
				Tool: "shell.exec",
				Argv: []string{"curl", "https://example.com"},
			},
			want: true,
		},
		{
			name: "shell ls",
			action: model.Action{
				Tool: "shell.exec",
				Argv: []string{"ls"},
			},
			want: false,
		},
		{
			name: "fs.write outside workspace",
			action: model.Action{
				Tool: "fs.write",
				Path: "/tmp/out.txt",
			},
			want: true,
		},
		{
			name: "fs.write inside workspace",
			action: model.Action{
				Tool: "fs.write",
				Path: "/workspace/out.txt",
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tracker.IsExfiltrationAction(tt.action); got != tt.want {
				t.Fatalf("expected %v, got %v", tt.want, got)
			}
		})
	}
}

func TestRecordFromActionAndSessionGauge(t *testing.T) {
	tracker := New()
	sessionA := "s-a"
	sessionB := "s-b"

	tracker.RecordFromAction(sessionA, model.Action{Tool: "fs.read", Path: "/workspace/a.txt", SessionID: sessionA})
	tracker.RecordFromAction(sessionA, model.Action{Tool: "net.fetch", URL: "https://example.com", Method: "GET", SessionID: sessionA})
	tracker.RecordFromAction(sessionA, model.Action{
		Tool:      "net.fetch",
		URL:       "https://example.com/upload",
		Method:    "GET",
		BodyB64:   base64.StdEncoding.EncodeToString([]byte("x")),
		SessionID: sessionA,
	})

	tracker.RecordFromAction(sessionB, model.Action{Tool: "fs.read", Path: "/workspace/b.txt", SessionID: sessionB})
	if got := tracker.SessionsWithTrifecta(); got != 1 {
		t.Fatalf("expected 1 complete session, got %d", got)
	}
}

func TestLegsString(t *testing.T) {
	legs := LegPrivateData | LegUntrustedContent | LegExfiltration
	if got := LegsString(legs); got != "private_data|untrusted_content|exfiltration" {
		t.Fatalf("unexpected legs string: %s", got)
	}
}
