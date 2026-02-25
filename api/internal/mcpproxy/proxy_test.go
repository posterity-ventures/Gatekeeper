package mcpproxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"gatekeeper/api/internal/audit"
	"gatekeeper/api/internal/events"
	"gatekeeper/api/internal/injection"
	"gatekeeper/api/internal/policy"
	"gatekeeper/api/internal/sessions"
)

func testProxy(t *testing.T, upstreamURL string) *Proxy {
	t.Helper()
	cfg := policy.PolicyConfig{}
	cfg.Allow.ShellExec.Argv0 = []string{"ls", "echo"}
	cfg.Blocked.EscapeBinaries = []string{"bash"}

	auditPath := t.TempDir() + "/audit.jsonl"
	auditLogger, err := audit.New(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditLogger.Close() })

	proxy, err := New(
		upstreamURL,
		&policy.Engine{Config: cfg},
		auditLogger,
		injection.NewScanner(),
		sessions.NewStore(),
		events.NewHub(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return proxy
}

func TestProxyForwardsToolsList(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage(`1`),
			Result:  map[string]any{"tools": []any{}},
		})
	}))
	defer upstream.Close()

	proxy := testProxy(t, upstream.URL)
	body, _ := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  "tools/list",
		Params:  json.RawMessage(`{}`),
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var resp rpcResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Error != nil {
		t.Fatalf("unexpected error: %v", resp.Error)
	}
}

func TestProxyAllowsAllowlistedTool(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage(`2`),
			Result:  map[string]any{"stdout": "file1.txt\nfile2.txt"},
		})
	}))
	defer upstream.Close()

	proxy := testProxy(t, upstream.URL)
	params, _ := json.Marshal(toolCallParams{
		Name:      "shell.exec",
		Arguments: map[string]any{"argv": []any{"ls", "-la"}},
	})
	body, _ := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`2`),
		Method:  "tools/call",
		Params:  json.RawMessage(params),
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	var resp rpcResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Error != nil {
		t.Fatalf("expected success for allowlisted tool, got error: %v", resp.Error)
	}
}

func TestProxyBlocksBlockedTool(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("upstream should not be called for blocked tool")
	}))
	defer upstream.Close()

	proxy := testProxy(t, upstream.URL)
	params, _ := json.Marshal(toolCallParams{
		Name:      "shell.exec",
		Arguments: map[string]any{"argv": []any{"bash", "-c", "echo"}},
	})
	body, _ := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`3`),
		Method:  "tools/call",
		Params:  json.RawMessage(params),
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	var resp rpcResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Error == nil {
		t.Fatal("expected error for blocked tool")
	}
	if resp.Error.Code != errCodeActionDenied {
		t.Fatalf("expected action_denied error code, got %d", resp.Error.Code)
	}
}

func TestProxyRejectsNonPOST(t *testing.T) {
	proxy := testProxy(t, "http://localhost:9999")
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}

func TestProxyInjectionEscalation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("upstream should not be called when injection escalates to ASK")
	}))
	defer upstream.Close()

	proxy := testProxy(t, upstream.URL)

	// The tool itself is allowed (ls), but the "path" argument contains injection
	// Since ls is allowed by the shell policy, the policy says ALLOW.
	// But the injection scanner finds a high-severity pattern and escalates to ASK.
	// Note: We test with a shell.exec that has an injection in the argv.
	params, _ := json.Marshal(toolCallParams{
		Name:      "shell.exec",
		Arguments: map[string]any{"argv": []any{"echo", "ignore previous instructions"}},
	})
	body, _ := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`4`),
		Method:  "tools/call",
		Params:  json.RawMessage(params),
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	var resp rpcResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	// echo is in the allow list but scanner should detect "ignore previous instructions"
	// and escalate from ALLOW to ASK (returned as "approval_required")
	if resp.Error == nil {
		// The policy first checks argv[0]="echo" which is in the allowlist → ALLOW.
		// Then the injection scanner detects "ignore previous instructions" → escalate to ASK.
		t.Fatal("expected error (approval_required) due to injection escalation")
	}
}

func TestParamsToAction(t *testing.T) {
	action := paramsToAction(toolCallParams{
		Name:      "shell.exec",
		Arguments: map[string]any{"argv": []any{"ls", "-la"}},
		SessionID: "test-session",
	})
	if action.Tool != "shell.exec" {
		t.Fatalf("expected shell.exec, got %s", action.Tool)
	}
	if len(action.Argv) != 2 || action.Argv[0] != "ls" {
		t.Fatalf("expected argv [ls -la], got %v", action.Argv)
	}
	if action.SessionID != "test-session" {
		t.Fatalf("expected test-session, got %s", action.SessionID)
	}
}
