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
	"gatekeeper/api/internal/sessions"
	"gatekeeper/api/internal/tokens"
	"gatekeeper/api/internal/trifecta"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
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
		cfg:            cfg,
		approvals:      approvals.NewStore(),
		tokens:         tokens.NewStore(),
		runner:         runner.NewClient("http://example", cfg.RunnerSecret),
		audit:          auditLogger,
		approvalSigner: approvals.NewSigner("test-approval-secret"),
		events:         events.NewHub(),
		metrics:        metrics,
		trifecta:       trifecta.New(),
		engine:         engine,
		meta:           policy.RulepackMetadata{Version: "test", Channel: "dev"},
		rateLimiter:    ratelimit.New(cfg.RateLimitRPS, cfg.RateLimitBurst),
		sessions:       sessions.NewStore(),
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

func TestHandleTokensActiveSessionFilter(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	scoped := s.tokens.Issue(model.Token{
		SessionID:     "s1",
		Mode:          model.ApprovalModeScopedGrantOnly,
		TTLSeconds:    60,
		UsesRemaining: 1,
		Scope: &model.Scope{
			Tool:  "fs.write",
			Paths: []string{"/workspace/**"},
		},
	})
	_ = s.tokens.Issue(model.Token{
		SessionID:     "s1",
		Mode:          model.ApprovalModeOneShotRunNow,
		ActionHash:    "sha256:abc",
		TTLSeconds:    60,
		UsesRemaining: 1,
	})
	_ = s.tokens.Issue(model.Token{
		SessionID:     "s2",
		Mode:          model.ApprovalModeScopedGrantOnly,
		TTLSeconds:    60,
		UsesRemaining: 1,
		Scope: &model.Scope{
			Tool:  "fs.delete",
			Paths: []string{"/workspace/**"},
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/v1/tokens/active?session_id=s1", nil)
	rr := httptest.NewRecorder()
	s.handleTokensActive(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		Tokens []model.Token `json:"tokens"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(resp.Tokens) != 1 {
		t.Fatalf("expected 1 token, got %d", len(resp.Tokens))
	}
	if resp.Tokens[0].TokenID != scoped.TokenID {
		t.Fatalf("unexpected token_id in response")
	}
	if resp.Tokens[0].Mode != model.ApprovalModeScopedGrantOnly {
		t.Fatalf("expected scoped token, got %s", resp.Tokens[0].Mode)
	}
}

func TestHandleApprovalGet(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	action := model.Action{
		Tool:      "fs.write",
		Path:      "/workspace/hello.txt",
		SessionID: "s1",
		AgentID:   "a1",
	}
	approval := s.approvals.Create(action, "sha256:abc", "DISRUPTIVE", "fs_write_requires_approval", []string{"fs_write_requires_approval"})
	s.approvals.Approve(approval.ID, model.ApprovalModeScopedGrantOnly, "tok_123", false, false)

	req := httptest.NewRequest(http.MethodGet, "/v1/approvals/"+approval.ID, nil)
	rr := httptest.NewRecorder()
	s.handleApprovalDecision(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		ID       string   `json:"id"`
		Status   string   `json:"status"`
		TokenID  string   `json:"token_id"`
		Risk     string   `json:"risk"`
		Reason   string   `json:"reason"`
		RuleHits []string `json:"rule_hits"`
		Mode     string   `json:"approval_mode"`
		Executed bool     `json:"executed_on_approval"`
		Consumed bool     `json:"token_consumed"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.ID != approval.ID {
		t.Fatalf("expected id %s, got %s", approval.ID, resp.ID)
	}
	if resp.Status != string(model.ApprovalApproved) {
		t.Fatalf("expected status approved, got %s", resp.Status)
	}
	if resp.TokenID != "tok_123" {
		t.Fatalf("expected token_id, got %s", resp.TokenID)
	}
	if resp.Mode != model.ApprovalModeScopedGrantOnly {
		t.Fatalf("expected approval_mode, got %s", resp.Mode)
	}
	if resp.Executed || resp.Consumed {
		t.Fatalf("expected executed_on_approval=false and token_consumed=false")
	}
	if resp.Risk != "DISRUPTIVE" {
		t.Fatalf("unexpected risk: %s", resp.Risk)
	}
	if resp.Reason != "fs_write_requires_approval" {
		t.Fatalf("unexpected reason: %s", resp.Reason)
	}
	if len(resp.RuleHits) != 1 || resp.RuleHits[0] != "fs_write_requires_approval" {
		t.Fatalf("unexpected rule_hits")
	}
}

func TestHandleWorkspaceWriteAllowsEmptyContent(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	s.engine = &policy.Engine{Config: policy.PolicyConfig{}}
	s.engine.Config.Allow.FsWrite.Paths = []string{"/workspace/**"}
	runnerSrv := newRunnerStub(t)
	s.runner = runner.NewClient(runnerSrv.URL, cfg.RunnerSecret)

	body := `{"path":"/workspace/empty.txt","content":"","session_id":"s1","agent_id":"a1"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/workspace/files", strings.NewReader(body))
	rr := httptest.NewRecorder()
	s.handleWorkspaceWrite(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "approval_required" {
		t.Fatalf("expected status approval_required, got %v", resp["status"])
	}
}

func TestWithCORSAllowsDelete(t *testing.T) {
	handler := withCORS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodOptions, "/v1/workspace/files", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	allowMethods := rr.Header().Get("Access-Control-Allow-Methods")
	if !strings.Contains(allowMethods, http.MethodDelete) {
		t.Fatalf("expected DELETE in CORS methods, got %q", allowMethods)
	}
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for OPTIONS, got %d", rr.Code)
	}
}

func TestHandleApproveOneShotRunNow(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	runnerSrv := newRunnerStub(t)
	s.runner = runner.NewClient(runnerSrv.URL, cfg.RunnerSecret)

	action := model.Action{
		Tool:      "fs.write",
		Path:      "/workspace/hello.txt",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hello")),
		SessionID: "s1",
		AgentID:   "a1",
	}
	hash, _ := model.ActionHash(action)
	approval := s.approvals.Create(action, hash, "DISRUPTIVE", "fs_write_requires_approval", []string{"fs_write_requires_approval"})

	payload := map[string]any{
		"mode":        model.ApprovalModeOneShotRunNow,
		"ttl_seconds": 300,
		"uses":        1,
	}
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approval.ID+"/approve", bytes.NewBuffer(body))
	rr := httptest.NewRecorder()
	s.handleApprove(rr, req, approval.ID)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		ApprovalMode       string         `json:"approval_mode"`
		ExecutedOnApproval bool           `json:"executed_on_approval"`
		TokenConsumed      bool           `json:"token_consumed"`
		TokenID            string         `json:"token_id"`
		Token              model.Token    `json:"token"`
		Result             map[string]any `json:"result"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.ApprovalMode != model.ApprovalModeOneShotRunNow {
		t.Fatalf("expected approval_mode %s, got %s", model.ApprovalModeOneShotRunNow, resp.ApprovalMode)
	}
	if !resp.ExecutedOnApproval || !resp.TokenConsumed {
		t.Fatalf("expected executed_on_approval and token_consumed to be true")
	}
	if resp.TokenID == "" {
		t.Fatalf("expected token_id to be set")
	}
	if resp.Result == nil {
		t.Fatalf("expected result for one_shot_run_now")
	}
	if resp.Token.UsesRemaining != 0 {
		t.Fatalf("expected token uses_remaining=0, got %d", resp.Token.UsesRemaining)
	}
	if len(s.tokens.ListActive()) != 0 {
		t.Fatalf("expected no active tokens after one-shot consumption")
	}
}

func TestScopedApprovalDoesNotConsumeToken(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	s.engine = &policy.Engine{Config: policy.PolicyConfig{}}
	s.engine.Config.Allow.FsWrite.Paths = []string{"/workspace/**"}
	runnerSrv := newRunnerStub(t)
	s.runner = runner.NewClient(runnerSrv.URL, cfg.RunnerSecret)

	action := model.Action{
		Tool:      "fs.write",
		Path:      "/workspace/hello.txt",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hello")),
		SessionID: "s1",
		AgentID:   "a1",
	}
	actionBody, _ := json.Marshal(action)
	req := httptest.NewRequest(http.MethodPost, "/v1/actions/submit", bytes.NewBuffer(actionBody))
	rr := httptest.NewRecorder()
	s.handleSubmit(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var submitResp struct {
		Decision   string `json:"decision"`
		ApprovalID string `json:"approval_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &submitResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if submitResp.Decision != "ASK" || submitResp.ApprovalID == "" {
		t.Fatalf("expected approval request, got decision=%s id=%s", submitResp.Decision, submitResp.ApprovalID)
	}

	approvePayload := map[string]any{
		"mode":        model.ApprovalModeScopedGrantOnly,
		"ttl_seconds": 300,
		"uses":        1,
		"scope": map[string]any{
			"tool":  "fs.write",
			"paths": []string{"/workspace/hello.txt"},
		},
	}
	approveBody, _ := json.Marshal(approvePayload)
	approveReq := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+submitResp.ApprovalID+"/approve", bytes.NewBuffer(approveBody))
	approveRec := httptest.NewRecorder()
	s.handleApprove(approveRec, approveReq, submitResp.ApprovalID)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", approveRec.Code)
	}
	var approveResp struct {
		ApprovalMode       string      `json:"approval_mode"`
		ExecutedOnApproval bool        `json:"executed_on_approval"`
		TokenConsumed      bool        `json:"token_consumed"`
		TokenID            string      `json:"token_id"`
		Token              model.Token `json:"token"`
	}
	if err := json.Unmarshal(approveRec.Body.Bytes(), &approveResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if approveResp.ApprovalMode != model.ApprovalModeScopedGrantOnly {
		t.Fatalf("expected approval_mode %s, got %s", model.ApprovalModeScopedGrantOnly, approveResp.ApprovalMode)
	}
	if approveResp.ExecutedOnApproval || approveResp.TokenConsumed {
		t.Fatalf("expected executed_on_approval=false and token_consumed=false")
	}
	if approveResp.TokenID == "" {
		t.Fatalf("expected token_id to be set")
	}
	if approveResp.Token.UsesRemaining != 1 {
		t.Fatalf("expected token uses_remaining=1, got %d", approveResp.Token.UsesRemaining)
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/actions/submit", bytes.NewBuffer(actionBody))
	req.Header.Set("X-GK-Token", approveResp.TokenID)
	rr = httptest.NewRecorder()
	s.handleSubmit(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var submitWithTokenResp struct {
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &submitWithTokenResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if submitWithTokenResp.Decision != "ALLOW" {
		t.Fatalf("expected decision ALLOW, got %s", submitWithTokenResp.Decision)
	}
	if len(s.tokens.ListActive()) != 0 {
		t.Fatalf("expected token to be consumed after submit")
	}
}

func TestApprovalModeBackwardsCompat(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	runnerSrv := newRunnerStub(t)
	s.runner = runner.NewClient(runnerSrv.URL, cfg.RunnerSecret)

	action := model.Action{
		Tool:      "fs.write",
		Path:      "/workspace/hello.txt",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hello")),
		SessionID: "s1",
		AgentID:   "a1",
	}
	hash, _ := model.ActionHash(action)
	approval := s.approvals.Create(action, hash, "DISRUPTIVE", "fs_write_requires_approval", []string{"fs_write_requires_approval"})
	body, _ := json.Marshal(map[string]any{
		"mode":        "one_shot",
		"ttl_seconds": 300,
		"uses":        1,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approval.ID+"/approve", bytes.NewBuffer(body))
	rr := httptest.NewRecorder()
	s.handleApprove(rr, req, approval.ID)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		ApprovalMode string `json:"approval_mode"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.ApprovalMode != model.ApprovalModeOneShotRunNow {
		t.Fatalf("expected approval_mode %s, got %s", model.ApprovalModeOneShotRunNow, resp.ApprovalMode)
	}

	approval2 := s.approvals.Create(action, hash, "DISRUPTIVE", "fs_write_requires_approval", []string{"fs_write_requires_approval"})
	body, _ = json.Marshal(map[string]any{
		"mode":        "scoped",
		"ttl_seconds": 300,
		"uses":        1,
		"scope": map[string]any{
			"tool":  "fs.write",
			"paths": []string{"/workspace/hello.txt"},
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approval2.ID+"/approve", bytes.NewBuffer(body))
	rr = httptest.NewRecorder()
	s.handleApprove(rr, req, approval2.ID)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.ApprovalMode != model.ApprovalModeScopedGrantOnly {
		t.Fatalf("expected approval_mode %s, got %s", model.ApprovalModeScopedGrantOnly, resp.ApprovalMode)
	}
}

func TestValidateNetFetchScope(t *testing.T) {
	allowedDomains := []string{"example.com", "mcp-server"}
	allowedMethods := []string{"GET"}

	tests := []struct {
		name       string
		scope      model.Scope
		wantOK     bool
		wantReason string
	}{
		{
			name: "valid",
			scope: model.Scope{
				Tool:             "net.fetch",
				Domains:          []string{"MCP-SERVER"},
				Methods:          []string{"get"},
				MaxResponseBytes: 4096,
			},
			wantOK: true,
		},
		{
			name: "tool mismatch",
			scope: model.Scope{
				Tool: "fs.write",
			},
			wantReason: "net_fetch_scope_tool_mismatch",
		},
		{
			name: "missing domains",
			scope: model.Scope{
				Tool:    "net.fetch",
				Methods: []string{"GET"},
			},
			wantReason: "net_fetch_scope_missing",
		},
		{
			name: "domain not allowed",
			scope: model.Scope{
				Tool:    "net.fetch",
				Domains: []string{"denied.example"},
				Methods: []string{"GET"},
			},
			wantReason: "net_fetch_scope_domain_not_allowed",
		},
		{
			name: "method not allowed",
			scope: model.Scope{
				Tool:    "net.fetch",
				Domains: []string{"mcp-server"},
				Methods: []string{"POST"},
			},
			wantReason: "net_fetch_scope_method_not_allowed",
		},
		{
			name: "invalid limits",
			scope: model.Scope{
				Tool:         "net.fetch",
				Domains:      []string{"mcp-server"},
				Methods:      []string{"GET"},
				MaxBodyBytes: -1,
			},
			wantReason: "net_fetch_scope_invalid_limits",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, reason := validateNetFetchScope(tt.scope, allowedDomains, allowedMethods)
			if ok != tt.wantOK {
				t.Fatalf("expected ok=%v, got %v (reason=%s)", tt.wantOK, ok, reason)
			}
			if reason != tt.wantReason {
				t.Fatalf("expected reason=%q, got %q", tt.wantReason, reason)
			}
		})
	}
}

func TestHandleApproveNetFetchScopeValidation(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	s.engine = &policy.Engine{Config: policy.PolicyConfig{}}
	s.engine.Config.Allow.NetFetch.Domains = []string{"example.com", "mcp-server"}
	s.engine.Config.Allow.NetFetch.Methods = []string{"GET"}

	tests := []struct {
		name       string
		scope      map[string]any
		wantReason string
	}{
		{
			name: "domain mismatch",
			scope: map[string]any{
				"tool":    "net.fetch",
				"domains": []string{"denied.example"},
				"methods": []string{"GET"},
			},
			wantReason: reasonCapabilityEscalation,
		},
		{
			name: "method mismatch",
			scope: map[string]any{
				"tool":    "net.fetch",
				"domains": []string{"mcp-server"},
				"methods": []string{"POST"},
			},
			wantReason: reasonCapabilityEscalation,
		},
		{
			name: "invalid limits",
			scope: map[string]any{
				"tool":           "net.fetch",
				"domains":        []string{"mcp-server"},
				"methods":        []string{"GET"},
				"max_body_bytes": -1,
			},
			wantReason: "net_fetch_scope_invalid_limits",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			action := model.Action{
				Tool:      "net.fetch",
				URL:       "https://mcp-server:8081/mcp",
				Method:    "GET",
				SessionID: "s1",
				AgentID:   "a1",
			}
			hash, _ := model.ActionHash(action)
			approval := s.approvals.Create(action, hash, "DISRUPTIVE", "net_fetch_requires_approval", []string{"net_fetch_requires_approval"})

			body, _ := json.Marshal(map[string]any{
				"mode":        model.ApprovalModeScopedGrantOnly,
				"ttl_seconds": 120,
				"uses":        1,
				"scope":       tt.scope,
			})
			req := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approval.ID+"/approve", bytes.NewBuffer(body))
			rr := httptest.NewRecorder()
			s.handleApprove(rr, req, approval.ID)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d", rr.Code)
			}
			var resp map[string]string
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("failed to decode response: %v", err)
			}
			if resp["reason"] != tt.wantReason {
				t.Fatalf("expected reason %q, got %q", tt.wantReason, resp["reason"])
			}
		})
	}
}

func TestHandleApproveRejectsCapabilityEscalation(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)

	action := model.Action{
		Tool:      "fs.write",
		Path:      "/workspace/allowed.txt",
		SessionID: "s1",
		AgentID:   "a1",
	}
	hash, _ := model.ActionHash(action)
	approval := s.approvals.Create(action, hash, "DISRUPTIVE", "fs_write_requires_approval", []string{"fs_write_requires_approval"})

	body, _ := json.Marshal(map[string]any{
		"mode":        model.ApprovalModeScopedGrantOnly,
		"ttl_seconds": 120,
		"uses":        1,
		"scope": map[string]any{
			"tool":  "fs.write",
			"paths": []string{"/workspace/**"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approval.ID+"/approve", bytes.NewBuffer(body))
	rr := httptest.NewRecorder()
	s.handleApprove(rr, req, approval.ID)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rr.Code)
	}
	var resp map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["reason"] != reasonCapabilityEscalation {
		t.Fatalf("expected reason %q, got %q", reasonCapabilityEscalation, resp["reason"])
	}
}

func TestHandleSubmitTrifectaEscalatesAllowToAsk(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	s.engine = &policy.Engine{Config: policy.PolicyConfig{}}
	s.engine.Config.Allow.ShellExec.Argv0 = []string{"curl"}
	s.engine.Config.Blocked.EscapeBinaries = []string{}
	s.engine.Config.Blocked.ShellExecArgv0 = []string{}

	sessionID := "trifecta-session"
	s.trifecta.Record(sessionID, trifecta.LegPrivateData)
	s.trifecta.Record(sessionID, trifecta.LegUntrustedContent)

	action := model.Action{
		Tool:      "shell.exec",
		Argv:      []string{"curl", "https://example.com"},
		SessionID: sessionID,
		AgentID:   "a1",
	}
	body, _ := json.Marshal(action)
	req := httptest.NewRequest(http.MethodPost, "/v1/actions/submit", bytes.NewBuffer(body))
	rr := httptest.NewRecorder()
	s.handleSubmit(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		Decision string   `json:"decision"`
		Risk     string   `json:"risk"`
		Reason   string   `json:"reason"`
		RuleHits []string `json:"rule_hits"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.Decision != "ASK" {
		t.Fatalf("expected decision ASK, got %s", resp.Decision)
	}
	if resp.Risk != "DISRUPTIVE" {
		t.Fatalf("expected risk DISRUPTIVE, got %s", resp.Risk)
	}
	if resp.Reason != reasonTrifectaEscalation {
		t.Fatalf("expected reason %q, got %q", reasonTrifectaEscalation, resp.Reason)
	}
	if len(resp.RuleHits) == 0 || resp.RuleHits[len(resp.RuleHits)-1] != reasonTrifectaEscalation {
		t.Fatalf("expected trifecta rule hit, got %v", resp.RuleHits)
	}

	metric := &dto.Metric{}
	if err := s.metrics.TrifectaEscalationsTotal.WithLabelValues("shell").Write(metric); err != nil {
		t.Fatalf("metric write failed: %v", err)
	}
	if got := metric.GetCounter().GetValue(); got != 1 {
		t.Fatalf("expected trifecta escalation metric=1, got %.0f", got)
	}
}

func TestHandleSubmitTrifectaDoesNotWeakenDeny(t *testing.T) {
	cfg := Config{
		MaxRequestBytes: 256 * 1024,
		MaxFsWriteBytes: 64 * 1024,
		RateLimitRPS:    100,
		RateLimitBurst:  100,
	}
	s := newTestServer(t, cfg)
	sessionID := "trifecta-deny"
	s.trifecta.Record(sessionID, trifecta.LegPrivateData)
	s.trifecta.Record(sessionID, trifecta.LegUntrustedContent)

	action := model.Action{
		Tool:      "shell.exec",
		Argv:      []string{"bash", "-c", "echo pwned"},
		SessionID: sessionID,
		AgentID:   "a1",
	}
	body, _ := json.Marshal(action)
	req := httptest.NewRequest(http.MethodPost, "/v1/actions/submit", bytes.NewBuffer(body))
	rr := httptest.NewRecorder()
	s.handleSubmit(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.Decision != "DENY" {
		t.Fatalf("expected DENY decision, got %s", resp.Decision)
	}
	if resp.Reason == reasonTrifectaEscalation {
		t.Fatalf("expected deny reason to remain policy-driven, got %s", resp.Reason)
	}
}

func newRunnerStub(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/exec/fs" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"bytes": 5})
	}))
	t.Cleanup(srv.Close)
	return srv
}
