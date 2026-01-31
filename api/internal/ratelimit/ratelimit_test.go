package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterAllowBurst(t *testing.T) {
	lim := New(1.0, 2)
	if !lim.Allow("a") {
		t.Fatalf("expected first request to pass")
	}
	if !lim.Allow("a") {
		t.Fatalf("expected second request to pass")
	}
	if lim.Allow("a") {
		t.Fatalf("expected burst to be exhausted")
	}
}

func TestLimiterRefill(t *testing.T) {
	lim := New(10.0, 1)
	if !lim.Allow("a") {
		t.Fatalf("expected first request to pass")
	}
	if lim.Allow("a") {
		t.Fatalf("expected immediate second request to be limited")
	}
	time.Sleep(150 * time.Millisecond)
	if !lim.Allow("a") {
		t.Fatalf("expected token to refill")
	}
}
