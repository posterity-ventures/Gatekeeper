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

func TestValidateRunnerSecretProdDefault(t *testing.T) {
	_, err := validateRunnerSecret("prod", defaultDevSecret)
	if err == nil {
		t.Fatalf("expected error for prod default secret")
	}
}

func TestValidateRunnerSecretProdMissing(t *testing.T) {
	_, err := validateRunnerSecret("prod", "")
	if err == nil {
		t.Fatalf("expected error for prod missing secret")
	}
}

func TestValidateRunnerSecretDevDefaultWarns(t *testing.T) {
	warn, err := validateRunnerSecret("dev", defaultDevSecret)
	if err != nil {
		t.Fatalf("unexpected error for dev default secret: %v", err)
	}
	if !warn {
		t.Fatalf("expected warning for dev default secret")
	}
}
