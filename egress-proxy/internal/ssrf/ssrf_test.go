package ssrf

import (
	"context"
	"testing"
)

func TestResolveAndFilterBlocksLoopback(t *testing.T) {
	_, err := ResolveAndFilter(context.Background(), "127.0.0.1")
	if err == nil || !IsBlockedHostError(err) {
		t.Fatalf("expected blocked host error for loopback")
	}
}

func TestResolveAndFilterBlocksLocalhost(t *testing.T) {
	_, err := ResolveAndFilter(context.Background(), "localhost")
	if err == nil || !IsBlockedHostError(err) {
		t.Fatalf("expected blocked host error for localhost")
	}
}
