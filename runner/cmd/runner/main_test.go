package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequireRunnerAuthMissingHeader(t *testing.T) {
	handler := requireRunnerAuth("secret", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/exec/fs", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != runnerAuthFailureReason {
		t.Fatalf("expected body %q, got %q", runnerAuthFailureReason, got)
	}
}
