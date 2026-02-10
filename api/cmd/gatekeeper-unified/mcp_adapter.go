package main

import (
	"context"
	"net/http"

	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/policy"
	mcpPkg "gatekeeper/mcp-server/mcp"
)

// MCPAdapter implements mcp.GatekeeperClient via direct store calls.
type MCPAdapter struct {
	server *UnifiedServer
}

func (a *MCPAdapter) SubmitAction(_ context.Context, action mcpPkg.Action, token string) (*mcpPkg.SubmitResponse, error) {
	modelAction := model.Action{
		Tool:          action.Tool,
		Argv:          action.Argv,
		Path:          action.Path,
		DataB64:       action.DataB64,
		URL:           action.URL,
		Method:        action.Method,
		Headers:       action.Headers,
		BodyB64:       action.BodyB64,
		SessionID:     action.SessionID,
		AgentID:       action.AgentID,
		CommitMessage: action.CommitMessage,
		Branch:        action.Branch,
		Files:         action.Files,
		PRTitle:       action.PRTitle,
		PRBody:        action.PRBody,
		PRBase:        action.PRBase,
	}
	modelAction = model.NormalizeAction(modelAction)

	actionHash, err := model.ActionHash(modelAction)
	if err != nil {
		return nil, err
	}

	sessionCaps := a.server.sessions.GetCapabilities(modelAction.SessionID)
	result := a.server.getEngine().EvaluateWithContext(modelAction, sessionCaps)
	for _, cap := range policy.ClassifyCapabilities(modelAction) {
		a.server.sessions.Record(modelAction.SessionID, cap, modelAction.Tool, modelAction.Path+modelAction.URL)
	}

	decision := result.Decision
	tokenUsed := false
	var usedToken *model.Token
	if shouldTokenOverride(result.Decision, result.Risk) && token != "" {
		valid, updated, _ := a.server.tokens.ValidateAndConsume(token, modelAction)
		if valid {
			decision = "ALLOW"
			tokenUsed = true
			usedToken = updated
		}
	}

	a.server.emit("action_submitted", map[string]any{
		"action_hash": actionHash,
		"action":      sanitizeAction(modelAction),
	})
	a.server.emit("decision_made", map[string]any{
		"action_hash": actionHash,
		"decision":    decision,
		"risk":        result.Risk,
		"rule_hits":   result.RuleHits,
		"reason":      result.Reason,
		"token_used":  tokenUsed,
	})

	resp := &mcpPkg.SubmitResponse{
		Decision:   decision,
		Risk:       result.Risk,
		Reason:     result.Reason,
		RuleHits:   result.RuleHits,
		ActionHash: actionHash,
	}

	if decision == "ALLOW" {
		var scope *model.Scope
		if usedToken != nil {
			scope = usedToken.Scope
		}
		execResult, err := a.server.executeAction(modelAction, result.AllowedArgv0, scope)
		a.server.emit("execution_result", map[string]any{
			"action_hash": actionHash,
			"result":      sanitizeExecResult(modelAction, execResult),
		})
		if err != nil {
			return nil, err
		}
		resp.Result = execResult
	} else if decision == "ASK" {
		approval := a.server.approvals.Create(modelAction, actionHash, result.Risk, result.Reason, result.RuleHits)
		a.server.emit("approval_requested", map[string]any{
			"approval_id": approval.ID,
			"action_hash": actionHash,
		})
		resp.ApprovalID = approval.ID
	}

	return resp, nil
}

func (a *MCPAdapter) ListTokens(_ context.Context, sessionID string) ([]mcpPkg.TokenInfo, error) {
	tokens := a.server.tokens.ListScopedBySession(sessionID)
	result := make([]mcpPkg.TokenInfo, 0, len(tokens))
	for _, t := range tokens {
		info := mcpPkg.TokenInfo{
			TokenID:       t.TokenID,
			SessionID:     t.SessionID,
			Mode:          t.Mode,
			TTLSeconds:    t.TTLSeconds,
			UsesRemaining: t.UsesRemaining,
		}
		if t.Scope != nil {
			info.Scope = &mcpPkg.Scope{
				Tool:             t.Scope.Tool,
				Paths:            t.Scope.Paths,
				Domains:          t.Scope.Domains,
				Methods:          t.Scope.Methods,
				MaxBodyBytes:     t.Scope.MaxBodyBytes,
				MaxResponseBytes: t.Scope.MaxResponseBytes,
			}
		}
		result = append(result, info)
	}
	return result, nil
}

func (a *MCPAdapter) GetApproval(_ context.Context, approvalID string) (*mcpPkg.ApprovalInfo, error) {
	approval, ok := a.server.approvals.Get(approvalID)
	if !ok {
		return nil, &httpError{status: http.StatusNotFound, message: "approval not found"}
	}
	return &mcpPkg.ApprovalInfo{
		ID:       approval.ID,
		Status:   string(approval.Status),
		TokenID:  approval.TokenID,
		Risk:     approval.Risk,
		Reason:   approval.Reason,
		RuleHits: approval.RuleHits,
	}, nil
}

type httpError struct {
	status  int
	message string
}

func (e *httpError) Error() string {
	return e.message
}

func newMCPServer(adapter *MCPAdapter) http.Handler {
	return mcpPkg.NewServer(adapter)
}
