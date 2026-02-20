package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

type fakeClient struct {
	tokens      []TokenInfo
	submitResp  *SubmitResponse
	submitErr   error
	approvalSeq []ApprovalInfo
	lastAction  Action
	lastToken   string
}

func (f *fakeClient) SubmitAction(ctx context.Context, action Action, token string) (*SubmitResponse, error) {
	f.lastAction = action
	f.lastToken = token
	if f.submitResp != nil || f.submitErr != nil {
		return f.submitResp, f.submitErr
	}
	return &SubmitResponse{Decision: "ALLOW", Result: map[string]any{"exit_code": 0}}, nil
}

func (f *fakeClient) ListTokens(ctx context.Context, sessionID string) ([]TokenInfo, error) {
	return f.tokens, nil
}

func (f *fakeClient) GetApproval(ctx context.Context, approvalID string) (*ApprovalInfo, error) {
	if len(f.approvalSeq) == 0 {
		return &ApprovalInfo{ID: approvalID, Status: "pending"}, nil
	}
	current := f.approvalSeq[0]
	if len(f.approvalSeq) > 1 {
		f.approvalSeq = f.approvalSeq[1:]
	}
	return &current, nil
}

func TestToolsListSafeOnly(t *testing.T) {
	s := NewServer(&fakeClient{})
	raw, _ := json.Marshal(ToolsListParams{SessionID: "s1"})
	result, rerr := s.handleToolsList(context.Background(), raw)
	if rerr != nil {
		t.Fatalf("unexpected error: %+v", rerr)
	}
	list := result.(ToolsListResult)
	if len(list.Tools) != 2 {
		t.Fatalf("expected 2 tools (fs.read, shell.exec), got %d", len(list.Tools))
	}
	if list.Tools[0].Name != "fs.read" {
		t.Fatalf("expected fs.read in tool list")
	}
	if list.Tools[1].Name != "shell.exec" {
		t.Fatalf("expected shell.exec in tool list")
	}
	for _, tool := range list.Tools {
		if strings.HasPrefix(tool.Name, "git.") {
			t.Fatalf("did not expect git tool in safe baseline: %s", tool.Name)
		}
	}
}

func TestToolsListWithGrant(t *testing.T) {
	s := NewServer(&fakeClient{
		tokens: []TokenInfo{
			{
				TokenID: "tok_1",
				Mode:    "scoped",
				Scope: &Scope{
					Tool:  "fs.write",
					Paths: []string{"/workspace/**"},
				},
			},
		},
	})
	raw, _ := json.Marshal(ToolsListParams{SessionID: "s1"})
	result, rerr := s.handleToolsList(context.Background(), raw)
	if rerr != nil {
		t.Fatalf("unexpected error: %+v", rerr)
	}
	list := result.(ToolsListResult)
	found := false
	for _, tool := range list.Tools {
		if tool.Name == "fs.write" {
			found = true
			if len(tool.Paths) != 1 || tool.Paths[0] != "/workspace/**" {
				t.Fatalf("unexpected paths for fs.write")
			}
		}
	}
	if !found {
		t.Fatalf("expected fs.write to be listed")
	}
}

func TestToolsListWithNetFetchGrant(t *testing.T) {
	s := NewServer(&fakeClient{
		tokens: []TokenInfo{
			{
				TokenID: "tok_nf",
				Mode:    "scoped_grant_only",
				Scope: &Scope{
					Tool:             "net.fetch",
					Domains:          []string{"example.com"},
					Methods:          []string{"GET"},
					MaxResponseBytes: 2048,
				},
			},
		},
	})
	raw, _ := json.Marshal(ToolsListParams{SessionID: "s1"})
	result, rerr := s.handleToolsList(context.Background(), raw)
	if rerr != nil {
		t.Fatalf("unexpected error: %+v", rerr)
	}
	list := result.(ToolsListResult)
	found := false
	for _, tool := range list.Tools {
		if tool.Name != "net.fetch" {
			continue
		}
		found = true
		if len(tool.Domains) != 1 || tool.Domains[0] != "example.com" {
			t.Fatalf("unexpected domains: %+v", tool.Domains)
		}
		if len(tool.Methods) != 1 || tool.Methods[0] != "GET" {
			t.Fatalf("unexpected methods: %+v", tool.Methods)
		}
		if tool.MaxResponseBytes != 2048 {
			t.Fatalf("unexpected max_response_bytes: %d", tool.MaxResponseBytes)
		}
	}
	if !found {
		t.Fatalf("expected net.fetch to be listed")
	}
}

func TestToolsListNoTokenLeak(t *testing.T) {
	s := NewServer(&fakeClient{})
	raw, _ := json.Marshal(ToolsListParams{SessionID: "s1"})
	result, rerr := s.handleToolsList(context.Background(), raw)
	if rerr != nil {
		t.Fatalf("unexpected error: %+v", rerr)
	}
	out, _ := json.Marshal(result)
	if string(out) == "" {
		t.Fatalf("expected JSON output")
	}
	if string(out) != "" && string(out) != "{}" {
		if containsTokenID(out) {
			t.Fatalf("tools/list should not include token_id")
		}
	}
}

func containsTokenID(b []byte) bool {
	return strings.Contains(string(b), "token_id")
}

func TestToolCallMapping(t *testing.T) {
	tests := []struct {
		name       string
		params     ToolCallParams
		wantAction Action
		wantToken  string
	}{
		{
			name: "shell.exec",
			params: ToolCallParams{
				Name:      "shell.exec",
				Arguments: map[string]any{"argv": []any{"ls", "-la"}},
				SessionID: "s1",
				AgentID:   "a1",
				Token:     "tok_1",
			},
			wantAction: Action{
				Tool:      "shell.exec",
				Argv:      []string{"ls", "-la"},
				SessionID: "s1",
				AgentID:   "a1",
			},
			wantToken: "tok_1",
		},
		{
			name: "fs.read",
			params: ToolCallParams{
				Name:      "fs.read",
				Arguments: map[string]any{"path": "/workspace/hello.txt"},
				SessionID: "s1",
				AgentID:   "a1",
			},
			wantAction: Action{
				Tool:      "fs.read",
				Path:      "/workspace/hello.txt",
				SessionID: "s1",
				AgentID:   "a1",
			},
		},
		{
			name: "fs.write",
			params: ToolCallParams{
				Name:      "fs.write",
				Arguments: map[string]any{"path": "/workspace/hello.txt", "data": "hi"},
				SessionID: "s1",
				AgentID:   "a1",
			},
			wantAction: Action{
				Tool:      "fs.write",
				Path:      "/workspace/hello.txt",
				DataB64:   base64.StdEncoding.EncodeToString([]byte("hi")),
				SessionID: "s1",
				AgentID:   "a1",
			},
		},
		{
			name: "fs.delete",
			params: ToolCallParams{
				Name:      "fs.delete",
				Arguments: map[string]any{"path": "/workspace/old.txt"},
				SessionID: "s1",
				AgentID:   "a1",
			},
			wantAction: Action{
				Tool:      "fs.delete",
				Path:      "/workspace/old.txt",
				SessionID: "s1",
				AgentID:   "a1",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeClient{
				submitResp: &SubmitResponse{Decision: "ALLOW", Result: map[string]any{"exit_code": 0}},
			}
			s := NewServer(fake)
			raw, _ := json.Marshal(tt.params)
			_, rerr := s.handleToolsCall(context.Background(), raw)
			if rerr != nil {
				t.Fatalf("unexpected error: %+v", rerr)
			}
			if fake.lastAction.Tool != tt.wantAction.Tool ||
				fake.lastAction.Path != tt.wantAction.Path ||
				fake.lastAction.DataB64 != tt.wantAction.DataB64 ||
				fake.lastAction.SessionID != tt.wantAction.SessionID ||
				fake.lastAction.AgentID != tt.wantAction.AgentID {
				t.Fatalf("unexpected action mapping: %+v", fake.lastAction)
			}
			if !reflect.DeepEqual(fake.lastAction.Argv, tt.wantAction.Argv) {
				t.Fatalf("unexpected argv mapping: %+v", fake.lastAction.Argv)
			}
			if fake.lastToken != tt.wantToken {
				t.Fatalf("unexpected token value: %s", fake.lastToken)
			}
		})
	}
}

func TestToolCallAskAndDeny(t *testing.T) {
	s := NewServer(&fakeClient{
		submitResp: &SubmitResponse{
			Decision:   "ASK",
			Risk:       "DISRUPTIVE",
			Reason:     "fs_write_requires_approval",
			RuleHits:   []string{"fs_write_requires_approval"},
			ApprovalID: "appr_1",
		},
	})
	raw, _ := json.Marshal(ToolCallParams{
		Name:      "fs.write",
		Arguments: map[string]any{"path": "/workspace/x.txt", "data": "hi"},
		SessionID: "s1",
	})
	result, rerr := s.handleToolsCall(context.Background(), raw)
	if rerr != nil {
		t.Fatalf("unexpected error: %+v", rerr)
	}
	ask := result.(ApprovalRequiredResult)
	if ask.Status != "approval_required" || ask.ApprovalID != "appr_1" {
		t.Fatalf("unexpected approval_required response")
	}

	s = NewServer(&fakeClient{
		submitResp: &SubmitResponse{
			Decision: "DENY",
			Risk:     "BLOCKED",
			Reason:   "escape_binary",
			RuleHits: []string{"escape_binary"},
		},
	})
	raw, _ = json.Marshal(ToolCallParams{
		Name:      "shell.exec",
		Arguments: map[string]any{"argv": []any{"bash", "-c", "echo pwned"}},
		SessionID: "s1",
	})
	_, rerr = s.handleToolsCall(context.Background(), raw)
	if rerr == nil || rerr.Code != errActionDenied {
		t.Fatalf("expected action_denied error")
	}
}

func TestApprovalsWait(t *testing.T) {
	s := NewServer(&fakeClient{
		approvalSeq: []ApprovalInfo{
			{ID: "appr_1", Status: "pending"},
			{ID: "appr_1", Status: "approved", TokenID: "tok_123"},
		},
	})
	raw, _ := json.Marshal(ApprovalWaitParams{ApprovalID: "appr_1", TimeoutSeconds: 2})
	result, rerr := s.handleApprovalsWait(context.Background(), raw)
	if rerr != nil {
		t.Fatalf("unexpected error: %+v", rerr)
	}
	out := result.(ApprovalWaitResult)
	if out.Status != "approved" || out.TokenID != "tok_123" {
		t.Fatalf("unexpected approvals/wait result")
	}
}
