package mcpproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gatekeeper/api/internal/approvals"
	"gatekeeper/api/internal/audit"
	"gatekeeper/api/internal/events"
	"gatekeeper/api/internal/injection"
	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/policy"
	"gatekeeper/api/internal/sessions"
	"gatekeeper/api/internal/tokens"
)

// JSON-RPC types for MCP protocol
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

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
	SessionID string         `json:"session_id"`
	AgentID   string         `json:"agent_id"`
	Token     string         `json:"token,omitempty"`
}

type approvalWaitParams struct {
	ApprovalID     string `json:"approval_id"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

const (
	errCodeInvalidRequest = -32600
	errCodeActionDenied   = -32001
	errCodeUpstreamError  = -32002
)

// Proxy sits between an MCP client and an upstream MCP server,
// enforcing policy on tools/call requests.
type Proxy struct {
	upstream  *url.URL
	engine    *policy.Engine
	approvals *approvals.Store
	tokens    *tokens.Store
	audit     *audit.Logger
	scanner   *injection.Scanner
	sessions  *sessions.Store
	events    *events.Hub
	client    *http.Client
}

// New creates a new MCP proxy pointed at the given upstream URL.
func New(upstream string, engine *policy.Engine, auditLogger *audit.Logger, scanner *injection.Scanner, sess *sessions.Store, hub *events.Hub) (*Proxy, error) {
	u, err := url.Parse(upstream)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL: %w", err)
	}
	return &Proxy{
		upstream:  u,
		engine:    engine,
		approvals: approvals.NewStore(),
		tokens:    tokens.NewStore(),
		audit:     auditLogger,
		scanner:   scanner,
		sessions:  sess,
		events:    hub,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}, nil
}

// UseSharedStores wires the proxy to use the server's shared approval and token stores
// so that proxy-origin approvals appear in the approval UI alongside REST-origin approvals.
func (p *Proxy) UseSharedStores(approvalStore *approvals.Store, tokenStore *tokens.Store) {
	if approvalStore != nil {
		p.approvals = approvalStore
	}
	if tokenStore != nil {
		p.tokens = tokenStore
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		writeRPCError(w, json.RawMessage("null"), errCodeInvalidRequest, "read_error", nil)
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, json.RawMessage("null"), errCodeInvalidRequest, "invalid_json", nil)
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeRPCError(w, safeID(req.ID), errCodeInvalidRequest, "invalid_request", nil)
		return
	}

	switch req.Method {
	case "tools/call":
		p.handleToolsCall(w, req)
	case "approvals/wait":
		p.handleApprovalsWait(w, r, req)
	default:
		// Forward all other methods (tools/list, etc.) to upstream
		p.forwardToUpstream(w, req, body)
	}
}

func (p *Proxy) handleToolsCall(w http.ResponseWriter, req rpcRequest) {
	var params toolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeRPCError(w, safeID(req.ID), errCodeInvalidRequest, "invalid_params", nil)
		return
	}

	action := paramsToAction(params)
	actionHash, err := model.ActionHash(action)
	if err != nil {
		writeRPCError(w, safeID(req.ID), errCodeInvalidRequest, "invalid_request", nil)
		return
	}

	// Pre-execution injection scan
	inputFields := map[string]string{}
	if len(action.Argv) > 0 {
		inputFields["argv"] = strings.Join(action.Argv, " ")
	}
	if action.Path != "" {
		inputFields["path"] = action.Path
	}
	if action.URL != "" {
		inputFields["url"] = action.URL
	}
	var inputFindings []injection.Finding
	if p.scanner != nil {
		inputFindings = p.scanner.ScanFields(inputFields)
	}

	// Policy evaluation
	sessionCaps := p.sessions.GetCapabilities(action.SessionID)
	result := p.engine.EvaluateWithContext(action, sessionCaps)
	for _, cap := range policy.ClassifyCapabilities(action) {
		p.sessions.Record(action.SessionID, cap, action.Tool, action.Path+action.URL)
	}

	// If high-severity injection found in input, escalate
	if injection.MaxSeverity(inputFindings) == "high" && result.Decision == "ALLOW" {
		result.Decision = "ASK"
		result.RuleHits = append(result.RuleHits, "injection_detected_input")
	}

	// Token override: if client presents a valid scoped token, satisfy ASK
	decision := result.Decision
	tokenUsed := false
	tokenID := strings.TrimSpace(params.Token)
	if decision == "ASK" && result.Risk != "BLOCKED" && tokenID != "" && p.tokens != nil {
		valid, _, _ := p.tokens.ValidateAndConsume(tokenID, action)
		if valid {
			decision = "ALLOW"
			tokenUsed = true
		}
	}

	p.emitEvent("proxy_decision", map[string]any{
		"tool":           action.Tool,
		"decision":       decision,
		"risk":           result.Risk,
		"rule_hits":      result.RuleHits,
		"input_findings": len(inputFindings),
		"session_id":     action.SessionID,
		"token_used":     tokenUsed,
	})

	switch decision {
	case "ALLOW":
		// Strip token before forwarding to upstream
		forwardBody, marshalErr := stripTokenFromToolCall(req)
		if marshalErr != nil {
			writeRPCError(w, safeID(req.ID), errCodeInvalidRequest, "invalid_request", nil)
			return
		}
		upstreamResp, err := p.forward(forwardBody)
		if err != nil {
			writeRPCError(w, safeID(req.ID), errCodeUpstreamError, "upstream_error", nil)
			return
		}

		// Post-execution injection scan on response
		if p.scanner != nil && upstreamResp.Result != nil {
			if resultMap, ok := upstreamResp.Result.(map[string]any); ok {
				outputFindings := p.scanner.ScanOutput(resultMap)
				if injection.MaxSeverity(outputFindings) == "high" {
					p.emitEvent("injection_detected_output", map[string]any{
						"tool":     action.Tool,
						"findings": outputFindings,
					})
				}
			}
		}

		writeRPCResponse(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      safeID(req.ID),
			Result:  upstreamResp.Result,
			Error:   upstreamResp.Error,
		})
	case "ASK":
		approval := p.approvals.CreateWithOrigin(action, actionHash, result.Risk, result.Reason, result.RuleHits, "mcp_proxy")
		p.emitEvent("approval_requested", map[string]any{
			"approval_id": approval.ID,
			"action_hash": actionHash,
		})
		writeRPCError(w, safeID(req.ID), errCodeActionDenied, "approval_required", map[string]any{
			"approval_id": approval.ID,
			"risk":        result.Risk,
			"reason":      result.Reason,
			"rule_hits":   result.RuleHits,
			"action_hash": actionHash,
		})
	default:
		writeRPCError(w, safeID(req.ID), errCodeActionDenied, "action_denied", map[string]any{
			"risk":      result.Risk,
			"reason":    result.Reason,
			"rule_hits": result.RuleHits,
		})
	}
}

func (p *Proxy) handleApprovalsWait(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	var params approvalWaitParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeRPCError(w, safeID(req.ID), errCodeInvalidRequest, "invalid_params", nil)
		return
	}
	if strings.TrimSpace(params.ApprovalID) == "" {
		writeRPCError(w, safeID(req.ID), errCodeInvalidRequest, "invalid_params", nil)
		return
	}
	timeout := params.TimeoutSeconds
	if timeout <= 0 {
		timeout = 60
	}
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	interval := 200 * time.Millisecond

	for {
		approval, ok := p.approvals.Get(params.ApprovalID)
		if ok {
			switch approval.Status {
			case model.ApprovalApproved:
				result := map[string]any{"status": "approved"}
				if approval.TokenID != "" {
					result["token_id"] = approval.TokenID
				}
				writeRPCResponse(w, rpcResponse{
					JSONRPC: "2.0",
					ID:      safeID(req.ID),
					Result:  result,
				})
				return
			case model.ApprovalDenied:
				writeRPCResponse(w, rpcResponse{
					JSONRPC: "2.0",
					ID:      safeID(req.ID),
					Result:  map[string]any{"status": "denied"},
				})
				return
			}
		}
		if time.Now().After(deadline) {
			writeRPCResponse(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      safeID(req.ID),
				Result:  map[string]any{"status": "timeout"},
			})
			return
		}
		select {
		case <-r.Context().Done():
			writeRPCResponse(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      safeID(req.ID),
				Result:  map[string]any{"status": "timeout"},
			})
			return
		case <-time.After(interval):
		}
		if interval < 2*time.Second {
			interval *= 2
			if interval > 2*time.Second {
				interval = 2 * time.Second
			}
		}
	}
}

func (p *Proxy) forwardToUpstream(w http.ResponseWriter, req rpcRequest, body []byte) {
	resp, err := p.forward(body)
	if err != nil {
		writeRPCError(w, safeID(req.ID), errCodeUpstreamError, "upstream_error", nil)
		return
	}
	writeRPCResponse(w, *resp)
}

func (p *Proxy) forward(body []byte) (*rpcResponse, error) {
	httpReq, err := http.NewRequest(http.MethodPost, p.upstream.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := p.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(httpResp.Body, 1024*1024))
	if err != nil {
		return nil, err
	}

	var resp rpcResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return nil, fmt.Errorf("invalid upstream response: %w", err)
	}
	return &resp, nil
}

func (p *Proxy) emitEvent(eventType string, data any) {
	if p.events != nil {
		evt := events.Event{
			Type: eventType,
			Time: time.Now().UTC(),
			Data: data,
		}
		p.events.Publish(evt)
		if p.audit != nil {
			p.audit.Log(evt)
		}
	}
}

func paramsToAction(p toolCallParams) model.Action {
	action := model.Action{
		Tool:      strings.TrimSpace(p.Name),
		SessionID: strings.TrimSpace(p.SessionID),
		AgentID:   strings.TrimSpace(p.AgentID),
	}
	if args := p.Arguments; args != nil {
		if v, ok := args["argv"]; ok {
			if list, ok := v.([]any); ok {
				for _, item := range list {
					if s, ok := item.(string); ok {
						action.Argv = append(action.Argv, s)
					}
				}
			}
		}
		if v, ok := args["path"]; ok {
			if s, ok := v.(string); ok {
				action.Path = s
			}
		}
		if v, ok := args["url"]; ok {
			if s, ok := v.(string); ok {
				action.URL = s
			}
		}
		if v, ok := args["method"]; ok {
			if s, ok := v.(string); ok {
				action.Method = s
			}
		}
		if v, ok := args["message"]; ok {
			if s, ok := v.(string); ok {
				action.CommitMessage = s
			}
		}
		if v, ok := args["branch"]; ok {
			if s, ok := v.(string); ok {
				action.Branch = s
			}
		}
		if v, ok := args["title"]; ok {
			if s, ok := v.(string); ok {
				action.PRTitle = s
			}
		}
	}
	return model.NormalizeAction(action)
}

func safeID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func stripTokenFromToolCall(req rpcRequest) ([]byte, error) {
	var raw map[string]any
	if err := json.Unmarshal(req.Params, &raw); err != nil {
		return nil, err
	}
	delete(raw, "token")
	params, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(rpcRequest{
		JSONRPC: req.JSONRPC,
		ID:      safeID(req.ID),
		Method:  req.Method,
		Params:  params,
	})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string, data any) {
	writeRPCResponse(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: message, Data: data},
	})
}

func writeRPCResponse(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}
