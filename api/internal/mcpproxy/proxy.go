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

	"gatekeeper/api/internal/audit"
	"gatekeeper/api/internal/events"
	"gatekeeper/api/internal/injection"
	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/policy"
	"gatekeeper/api/internal/sessions"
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
}

const (
	errCodeInvalidRequest = -32600
	errCodeActionDenied   = -32001
	errCodeUpstreamError  = -32002
)

// Proxy sits between an MCP client and an upstream MCP server,
// enforcing policy on tools/call requests.
type Proxy struct {
	upstream *url.URL
	engine   *policy.Engine
	audit    *audit.Logger
	scanner  *injection.Scanner
	sessions *sessions.Store
	events   *events.Hub
	client   *http.Client
}

// New creates a new MCP proxy pointed at the given upstream URL.
func New(upstream string, engine *policy.Engine, auditLogger *audit.Logger, scanner *injection.Scanner, sess *sessions.Store, hub *events.Hub) (*Proxy, error) {
	u, err := url.Parse(upstream)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL: %w", err)
	}
	return &Proxy{
		upstream: u,
		engine:   engine,
		audit:    auditLogger,
		scanner:  scanner,
		sessions: sess,
		events:   hub,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		writeRPCError(w, json.RawMessage("null"), errCodeInvalidRequest, "read_error")
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, json.RawMessage("null"), errCodeInvalidRequest, "invalid_json")
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeRPCError(w, safeID(req.ID), errCodeInvalidRequest, "invalid_request")
		return
	}

	switch req.Method {
	case "tools/call":
		p.handleToolsCall(w, req, body)
	default:
		// Forward all other methods (tools/list, etc.) to upstream
		p.forwardToUpstream(w, req, body)
	}
}

func (p *Proxy) handleToolsCall(w http.ResponseWriter, req rpcRequest, originalBody []byte) {
	var params toolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeRPCError(w, safeID(req.ID), errCodeInvalidRequest, "invalid_params")
		return
	}

	action := paramsToAction(params)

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

	p.emitEvent("proxy_decision", map[string]any{
		"tool":             action.Tool,
		"decision":         result.Decision,
		"risk":             result.Risk,
		"rule_hits":        result.RuleHits,
		"input_findings":   len(inputFindings),
		"session_id":       action.SessionID,
	})

	switch result.Decision {
	case "ALLOW":
		// Forward to upstream
		upstreamResp, err := p.forward(originalBody)
		if err != nil {
			writeRPCError(w, safeID(req.ID), errCodeUpstreamError, "upstream_error")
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
		writeRPCError(w, safeID(req.ID), errCodeActionDenied, "approval_required")
	default:
		writeRPCError(w, safeID(req.ID), errCodeActionDenied, "action_denied")
	}
}

func (p *Proxy) forwardToUpstream(w http.ResponseWriter, req rpcRequest, body []byte) {
	resp, err := p.forward(body)
	if err != nil {
		writeRPCError(w, safeID(req.ID), errCodeUpstreamError, "upstream_error")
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

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	writeRPCResponse(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: message},
	})
}

func writeRPCResponse(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}
