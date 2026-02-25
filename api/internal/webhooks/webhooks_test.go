package webhooks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"gatekeeper/api/internal/events"
)

func TestDispatchSendsWebhook(t *testing.T) {
	var mu sync.Mutex
	var received []byte

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		received, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	d := New([]Config{{URL: ts.URL}})
	d.Dispatch(events.Event{
		Type: "test_event",
		Time: time.Now().UTC(),
		Data: map[string]any{"key": "value"},
	})

	// Wait for async dispatch
	time.Sleep(200 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if received == nil {
		t.Fatal("expected webhook to be received")
	}
	var payload map[string]any
	if err := json.Unmarshal(received, &payload); err != nil {
		t.Fatalf("invalid payload: %v", err)
	}
	if payload["type"] != "test_event" {
		t.Fatalf("expected type=test_event, got %v", payload["type"])
	}
}

func TestDispatchHMACSigning(t *testing.T) {
	secret := "test-webhook-secret"
	var mu sync.Mutex
	var sig string
	var body []byte

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		sig = r.Header.Get("X-Gatekeeper-Signature")
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	d := New([]Config{{URL: ts.URL, Secret: secret}})
	d.Dispatch(events.Event{
		Type: "signed_event",
		Time: time.Now().UTC(),
		Data: map[string]any{"msg": "hello"},
	})

	time.Sleep(200 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if sig == "" {
		t.Fatal("expected X-Gatekeeper-Signature header")
	}
	// Verify signature
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sig != expected {
		t.Fatalf("signature mismatch: got %s, want %s", sig, expected)
	}
}

func TestDispatchEventFilter(t *testing.T) {
	var mu sync.Mutex
	count := 0

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	d := New([]Config{{
		URL:    ts.URL,
		Events: []string{"approval_requested"},
	}})

	// Should match
	d.Dispatch(events.Event{Type: "approval_requested", Time: time.Now().UTC()})
	// Should not match
	d.Dispatch(events.Event{Type: "other_event", Time: time.Now().UTC()})

	time.Sleep(200 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		t.Fatalf("expected 1 webhook call (filtered), got %d", count)
	}
}

func TestDispatchNoConfigs(t *testing.T) {
	d := New(nil)
	// Should not panic
	d.Dispatch(events.Event{Type: "test", Time: time.Now().UTC()})
}
