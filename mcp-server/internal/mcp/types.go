package mcp

import "encoding/json"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

const (
	errInvalidRequest = -32600
	errMethodNotFound = -32601
	errActionDenied   = -32001
	errUpstreamError  = -32002
)

type ToolsListParams struct {
	SessionID string `json:"session_id"`
	AgentID   string `json:"agent_id"`
}

type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
	SessionID string         `json:"session_id"`
	AgentID   string         `json:"agent_id"`
	Token     string         `json:"token,omitempty"`
}

type ApprovalWaitParams struct {
	ApprovalID     string `json:"approval_id"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

type ToolsListResult struct {
	Tools []ToolDef `json:"tools"`
}

type ToolDef struct {
	Name             string         `json:"name"`
	Description      string         `json:"description"`
	Risk             string         `json:"risk"`
	Constraints      map[string]any `json:"constraints,omitempty"`
	Paths            []string       `json:"paths,omitempty"`
	Domains          []string       `json:"domains,omitempty"`
	Methods          []string       `json:"methods,omitempty"`
	MaxResponseBytes int            `json:"max_response_bytes,omitempty"`
}

type ApprovalRequiredResult struct {
	Status     string   `json:"status"`
	ApprovalID string   `json:"approval_id"`
	Risk       string   `json:"risk"`
	Reason     string   `json:"reason"`
	RuleHits   []string `json:"rule_hits"`
}

type ApprovalWaitResult struct {
	Status  string `json:"status"`
	TokenID string `json:"token_id,omitempty"`
}

type Action struct {
	Tool          string            `json:"tool"`
	Argv          []string          `json:"argv,omitempty"`
	Path          string            `json:"path,omitempty"`
	DataB64       string            `json:"data_b64,omitempty"`
	URL           string            `json:"url,omitempty"`
	Method        string            `json:"method,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	BodyB64       string            `json:"body_b64,omitempty"`
	SessionID     string            `json:"session_id,omitempty"`
	AgentID       string            `json:"agent_id,omitempty"`
	CommitMessage string            `json:"commit_message,omitempty"`
	Branch        string            `json:"branch,omitempty"`
	Files         []string          `json:"files,omitempty"`
	PRTitle       string            `json:"pr_title,omitempty"`
	PRBody        string            `json:"pr_body,omitempty"`
	PRBase        string            `json:"pr_base,omitempty"`
}

type Scope struct {
	Tool             string   `json:"tool"`
	Paths            []string `json:"paths,omitempty"`
	Domains          []string `json:"domains,omitempty"`
	Methods          []string `json:"methods,omitempty"`
	MaxBodyBytes     int      `json:"max_body_bytes,omitempty"`
	MaxResponseBytes int      `json:"max_response_bytes,omitempty"`
}

type TokenInfo struct {
	TokenID       string `json:"token_id"`
	SessionID     string `json:"session_id"`
	Mode          string `json:"mode"`
	Scope         *Scope `json:"scope,omitempty"`
	TTLSeconds    int    `json:"ttl_seconds"`
	UsesRemaining int    `json:"uses_remaining"`
}

type TokensResponse struct {
	Tokens []TokenInfo `json:"tokens"`
}

type ApprovalInfo struct {
	ID       string   `json:"id"`
	Status   string   `json:"status"`
	TokenID  string   `json:"token_id,omitempty"`
	Risk     string   `json:"risk"`
	Reason   string   `json:"reason"`
	RuleHits []string `json:"rule_hits"`
}

type SubmitResponse struct {
	Decision          string         `json:"decision"`
	Risk              string         `json:"risk"`
	Reason            string         `json:"reason"`
	RuleHits          []string       `json:"rule_hits"`
	ActionHash        string         `json:"action_hash,omitempty"`
	ApprovalID        string         `json:"approval_id,omitempty"`
	Result            map[string]any `json:"result,omitempty"`
	InjectionFindings any            `json:"injection_findings,omitempty"`
}
