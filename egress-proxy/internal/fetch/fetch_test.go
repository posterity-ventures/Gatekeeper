package fetch

import (
	"context"
	"net/http"
	"net/netip"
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

func TestValidateResolvedAddrs(t *testing.T) {
	privateAddr := netip.MustParseAddr("172.31.250.10")
	publicAddr := netip.MustParseAddr("93.184.216.34")

	tests := []struct {
		name    string
		addrs   []netip.Addr
		cidrs   []string
		wantOK  bool
		wantWhy string
	}{
		{
			name:    "empty",
			addrs:   nil,
			wantWhy: "dns_failed",
		},
		{
			name:    "private without cidr",
			addrs:   []netip.Addr{privateAddr},
			wantWhy: "blocked_host",
		},
		{
			name:    "private with matching cidr",
			addrs:   []netip.Addr{privateAddr},
			cidrs:   []string{"172.31.250.10/32"},
			wantOK:  true,
			wantWhy: "",
		},
		{
			name:    "private with non-matching cidr",
			addrs:   []netip.Addr{privateAddr},
			cidrs:   []string{"10.0.0.0/8"},
			wantWhy: "egress_denied",
		},
		{
			name:    "public with restrictive cidr mismatch",
			addrs:   []netip.Addr{publicAddr},
			cidrs:   []string{"10.0.0.0/8"},
			wantWhy: "egress_denied",
		},
		{
			name:    "public with no cidr",
			addrs:   []netip.Addr{publicAddr},
			wantOK:  true,
			wantWhy: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, reason := validateResolvedAddrs(tt.addrs, tt.cidrs)
			if ok != tt.wantOK {
				t.Fatalf("expected ok=%v got %v (reason=%s)", tt.wantOK, ok, reason)
			}
			if reason != tt.wantWhy {
				t.Fatalf("expected reason=%q got %q", tt.wantWhy, reason)
			}
		})
	}
}
