package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"gatekeeper/api/internal/approvals"
	"gatekeeper/api/internal/audit"
	"gatekeeper/api/internal/events"
	"gatekeeper/api/internal/metrics"
	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/policy"
	"gatekeeper/api/internal/ratelimit"
	"gatekeeper/api/internal/runner"
	"gatekeeper/api/internal/tokens"

	"github.com/prometheus/client_golang/prometheus"
)

func newTestServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLogger, err := audit.New(auditPath)
	if err != nil {
		t.Fatalf("audit logger error: %v", err)
	}
	t.Cleanup(func() {
		_ = auditLogger.Close()
	})
	reg := prometheus.NewRegistry()
	metrics := metrics.New(reg)
	engine := &policy.Engine{Config: policy.PolicyConfig{}}
	return &Server{
		cfg:         cfg,
		approvals:   approvals.NewStore(),
		tokens:      tokens.NewStore(),
		runner:      runner.NewClient("http://example", cfg.RunnerSecret),
		audit:       auditLogger,
		events:      events.NewHub(),
		metrics:     metrics,
		engine:      engine,
		meta:        policy.RulepackMetadata{Version: "test", Channel: "dev"},
		rateLimiter: ratelimit.New(cfg.RateLimitRPS, cfg.RateLimitBurst),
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

func TestHandleSubmitPayloadTooLarge(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 1,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	req := httptest.NewRequest(http.MethodPost, "/v1/actions/submit", strings.NewReader("{}"))
	rec := httptest.NewRecorder()
	s.handleSubmit(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
	var out map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode response error: %v", err)
	}
	if out["reason"] != reasonPayloadTooLarge {
		t.Fatalf("expected reason %q, got %q", reasonPayloadTooLarge, out["reason"])
	}
}

func TestHandleSubmitFsWritePayloadTooLarge(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 4,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	action := model.Action{
		Tool:      "fs.write",
		Path:      "/workspace/ok.txt",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hello")),
		SessionID: "s1",
		AgentID:   "a1",
	}
	body, _ := json.Marshal(action)
	req := httptest.NewRequest(http.MethodPost, "/v1/actions/submit", bytes.NewBuffer(body))
	rec := httptest.NewRecorder()
	s.handleSubmit(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
	var out map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode response error: %v", err)
	}
	if out["reason"] != reasonFsWritePayloadTooLarge {
		t.Fatalf("expected reason %q, got %q", reasonFsWritePayloadTooLarge, out["reason"])
	}
}

func TestHandleSubmitRateLimited(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    0,
		RateLimitBurst:  0,
	}
	s := newTestServer(t, cfg)
	action := model.Action{
		Tool:      "shell.exec",
		Argv:      []string{"ls"},
		SessionID: "rate-test",
		AgentID:   "agent",
	}
	body, _ := json.Marshal(action)
	req := httptest.NewRequest(http.MethodPost, "/v1/actions/submit", bytes.NewBuffer(body))
	rec := httptest.NewRecorder()
	s.handleSubmit(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
	var out map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode response error: %v", err)
	}
	if out["reason"] != reasonRateLimited {
		t.Fatalf("expected reason %q, got %q", reasonRateLimited, out["reason"])
	}
}
