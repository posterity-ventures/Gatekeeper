package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

func (s *Server) handleToolsList(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p ToolsListParams
	if err := decodeParams(params, &p); err != nil {
		return nil, &rpcError{Code: errInvalidRequest, Message: "invalid_request"}
	}
	sessionID := strings.TrimSpace(p.SessionID)
	var tokens []TokenInfo
	if sessionID != "" {
		list, err := s.client.ListTokens(ctx, sessionID)
		if err != nil {
			return nil, &rpcError{Code: errUpstreamError, Message: "upstream_error"}
		}
		tokens = list
	}
	return ToolsListResult{Tools: ShapeTools(tokens)}, nil
}

func (s *Server) handleToolsCall(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p ToolCallParams
	if err := decodeParams(params, &p); err != nil {
		return nil, &rpcError{Code: errInvalidRequest, Message: "invalid_request"}
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return nil, &rpcError{Code: errInvalidRequest, Message: "invalid_request"}
	}
	action, err := toolCallToAction(p)
	if err != nil {
		return nil, &rpcError{Code: errInvalidRequest, Message: "invalid_request"}
	}
	resp, err := s.client.SubmitAction(ctx, action, p.Token)
	if err != nil {
		return nil, &rpcError{Code: errUpstreamError, Message: "upstream_error"}
	}

	switch resp.Decision {
	case "ALLOW":
		result := map[string]any{"status": "success"}
		for k, v := range resp.Result {
			result[k] = v
		}
		return result, nil
	case "ASK":
		return ApprovalRequiredResult{
			Status:     "approval_required",
			ApprovalID: resp.ApprovalID,
			Risk:       resp.Risk,
			Reason:     resp.Reason,
			RuleHits:   resp.RuleHits,
		}, nil
	case "DENY", "BLOCKED":
		return nil, &rpcError{
			Code:    errActionDenied,
			Message: "action_denied",
			Data: map[string]any{
				"risk":      resp.Risk,
				"reason":    resp.Reason,
				"rule_hits": resp.RuleHits,
			},
		}
	default:
		return nil, &rpcError{Code: errUpstreamError, Message: "upstream_error"}
	}
}

func (s *Server) handleApprovalsWait(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p ApprovalWaitParams
	if err := decodeParams(params, &p); err != nil {
		return nil, &rpcError{Code: errInvalidRequest, Message: "invalid_request"}
	}
	if strings.TrimSpace(p.ApprovalID) == "" {
		return nil, &rpcError{Code: errInvalidRequest, Message: "invalid_request"}
	}
	timeout := p.TimeoutSeconds
	if timeout <= 0 {
		timeout = 60
	}
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	interval := 200 * time.Millisecond
	for {
		approval, err := s.client.GetApproval(ctx, p.ApprovalID)
		if err != nil {
			return nil, &rpcError{Code: errUpstreamError, Message: "upstream_error"}
		}
		switch approval.Status {
		case "approved":
			return ApprovalWaitResult{Status: "approved", TokenID: approval.TokenID}, nil
		case "denied":
			return ApprovalWaitResult{Status: "denied"}, nil
		}
		if time.Now().After(deadline) {
			return ApprovalWaitResult{Status: "timeout"}, nil
		}
		select {
		case <-ctx.Done():
			return ApprovalWaitResult{Status: "timeout"}, nil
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

func toolCallToAction(p ToolCallParams) (Action, error) {
	action := Action{
		Tool:      p.Name,
		SessionID: strings.TrimSpace(p.SessionID),
		AgentID:   strings.TrimSpace(p.AgentID),
	}
	switch p.Name {
	case "shell.exec":
		argv, err := getStringSlice(p.Arguments, "argv")
		if err != nil || len(argv) == 0 {
			return Action{}, errInvalidParams
		}
		action.Argv = argv
	case "fs.read", "fs.delete":
		path, err := getString(p.Arguments, "path")
		if err != nil || strings.TrimSpace(path) == "" {
			return Action{}, errInvalidParams
		}
		action.Path = path
	case "fs.write":
		path, err := getString(p.Arguments, "path")
		if err != nil || strings.TrimSpace(path) == "" {
			return Action{}, errInvalidParams
		}
		data, err := getString(p.Arguments, "data")
		if err != nil {
			return Action{}, errInvalidParams
		}
		action.Path = path
		action.DataB64 = base64.StdEncoding.EncodeToString([]byte(data))
	case "net.fetch":
		url, err := getString(p.Arguments, "url")
		if err != nil || strings.TrimSpace(url) == "" {
			return Action{}, errInvalidParams
		}
		method, _ := getOptionalString(p.Arguments, "method")
		if strings.TrimSpace(method) == "" {
			method = "GET"
		}
		headers, err := getStringMap(p.Arguments, "headers")
		if err != nil {
			return Action{}, errInvalidParams
		}
		body, _ := getOptionalString(p.Arguments, "body")
		bodyB64, _ := getOptionalString(p.Arguments, "body_b64")
		action.URL = url
		action.Method = method
		if len(headers) > 0 {
			action.Headers = headers
		}
		if bodyB64 != "" {
			action.BodyB64 = bodyB64
		} else if body != "" {
			action.BodyB64 = base64.StdEncoding.EncodeToString([]byte(body))
		}
	case "git.commit":
		msg, err := getString(p.Arguments, "message")
		if err != nil || strings.TrimSpace(msg) == "" {
			return Action{}, errInvalidParams
		}
		action.CommitMessage = msg
		files, _ := getStringSlice(p.Arguments, "files")
		action.Files = files
	case "git.push":
		branch, _ := getOptionalString(p.Arguments, "branch")
		action.Branch = branch
	case "git.pr":
		title, err := getString(p.Arguments, "title")
		if err != nil || strings.TrimSpace(title) == "" {
			return Action{}, errInvalidParams
		}
		action.PRTitle = title
		body, _ := getOptionalString(p.Arguments, "body")
		action.PRBody = body
		base, _ := getOptionalString(p.Arguments, "base")
		action.PRBase = base
	default:
		return Action{}, errInvalidParams
	}
	return action, nil
}

var errInvalidParams = errors.New("invalid_params")

func decodeParams(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return errInvalidParams
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return err
	}
	return nil
}

func getString(args map[string]any, key string) (string, error) {
	val, ok := args[key]
	if !ok {
		return "", errInvalidParams
	}
	str, ok := val.(string)
	if !ok {
		return "", errInvalidParams
	}
	return str, nil
}

func getStringSlice(args map[string]any, key string) ([]string, error) {
	val, ok := args[key]
	if !ok {
		return nil, errInvalidParams
	}
	list, ok := val.([]any)
	if !ok {
		return nil, errInvalidParams
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		str, ok := item.(string)
		if !ok {
			return nil, errInvalidParams
		}
		out = append(out, str)
	}
	return out, nil
}

func getStringMap(args map[string]any, key string) (map[string]string, error) {
	val, ok := args[key]
	if !ok {
		return nil, nil
	}
	raw, ok := val.(map[string]any)
	if !ok {
		return nil, errInvalidParams
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		str, ok := v.(string)
		if !ok {
			return nil, errInvalidParams
		}
		out[k] = str
	}
	return out, nil
}

func getOptionalString(args map[string]any, key string) (string, error) {
	val, ok := args[key]
	if !ok {
		return "", nil
	}
	str, ok := val.(string)
	if !ok {
		return "", errInvalidParams
	}
	return str, nil
}
