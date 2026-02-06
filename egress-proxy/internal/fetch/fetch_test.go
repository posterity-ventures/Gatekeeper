package fetch

import (
	"context"
	"net/http"
	"testing"

	"gatekeeper/egress-proxy/internal/types"
)

func TestDoFailsClosedOnPolicyDrift(t *testing.T) {
	_, err := Do(context.Background(), types.FetchRequest{
		URL:            "https://example.com",
		Method:         "GET",
		AllowedDomains: []string{"example.com"},
		AllowedMethods: []string{"GET"},
		PolicyHash:     "sha256:api",
	}, Config{
		ExpectedPolicyHash: "sha256:egress",
	})
	if err == nil {
		t.Fatalf("expected policy drift error")
	}
	ferr, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected fetch.Error, got %T", err)
	}
	if ferr.StatusCode != http.StatusServiceUnavailable || ferr.Reason != "egress_policy_drift" {
		t.Fatalf("unexpected error: %d %s", ferr.StatusCode, ferr.Reason)
	}
}

func TestDoRejectsDomainOutsideAllowedSet(t *testing.T) {
	_, err := Do(context.Background(), types.FetchRequest{
		URL:            "https://example.com",
		Method:         "GET",
		AllowedDomains: []string{"other.com"},
		AllowedMethods: []string{"GET"},
	}, Config{})
	if err == nil {
		t.Fatalf("expected egress_denied")
	}
	ferr, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected fetch.Error, got %T", err)
	}
	if ferr.StatusCode != http.StatusForbidden || ferr.Reason != "egress_denied" {
		t.Fatalf("unexpected error: %d %s", ferr.StatusCode, ferr.Reason)
	}
}
