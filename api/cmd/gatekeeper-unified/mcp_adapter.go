package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"gatekeeper/api/internal/budget"
	"gatekeeper/api/internal/injection"
	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/policy"
	"gatekeeper/api/internal/profiles"
	"gatekeeper/api/internal/quarantine"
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

	// Validate action
	if err := validateAction(modelAction); err != nil {
		return nil, err
	}

	// Pre-execution injection scan
	var inputFindings []injection.Finding
	if a.server.scanner != nil {
		inputFields := map[string]string{}
		if len(modelAction.Argv) > 0 {
			inputFields["argv"] = strings.Join(modelAction.Argv, " ")
		}
		if modelAction.Path != "" {
			inputFields["path"] = modelAction.Path
		}
		if modelAction.URL != "" {
			inputFields["url"] = modelAction.URL
		}
		if modelAction.DataB64 != "" {
			inputFields["data_b64"] = modelAction.DataB64
		}
		inputFindings = a.server.scanner.ScanFields(inputFields)
	}

	// Rate limiting (use session/agent ID as key; no RemoteAddr for MCP)
	rateKey := strings.TrimSpace(modelAction.SessionID)
	if rateKey == "" {
		rateKey = strings.TrimSpace(modelAction.AgentID)
	}
	if rateKey == "" {
		rateKey = "mcp-default"
	}
	if a.server.rateLimiter != nil && !a.server.rateLimiter.Allow(rateKey) {
		return &mcpPkg.SubmitResponse{Decision: "DENY", Reason: "rate_limited"}, nil
	}

	// fs.write payload size check
	if modelAction.Tool == "fs.write" {
		decoded, err := base64.StdEncoding.DecodeString(modelAction.DataB64)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 in data_b64")
		}
		if len(decoded) > a.server.cfg.MaxFsWriteBytes {
			return &mcpPkg.SubmitResponse{Decision: "DENY", Reason: "fs_write_payload_too_large"}, nil
		}
	}

	actionHash, err := model.ActionHash(modelAction)
	if err != nil {
		return nil, err
	}

	// Budget check
	if a.server.budgets != nil && a.server.activeProfile != nil && modelAction.SessionID != "" {
		bl := a.server.activeProfile.Budget
		if bl.MaxCostUSD > 0 || bl.MaxInputTokens > 0 || bl.MaxOutputTokens > 0 {
			b := a.server.budgets.GetOrInit(modelAction.SessionID, budget.BudgetLimits{
				MaxCostUSD:      bl.MaxCostUSD,
				MaxInputTokens:  bl.MaxInputTokens,
				MaxOutputTokens: bl.MaxOutputTokens,
			})
			if !b.HasRemaining() {
				a.server.metrics.BudgetExceededTotal.Inc()
				return &mcpPkg.SubmitResponse{
					Decision:   "DENY",
					Risk:       "BLOCKED",
					Reason:     "budget_exhausted",
					RuleHits:   []string{"budget_exhausted"},
					ActionHash: actionHash,
				}, nil
			}
		}
	}

	sessionCaps := a.server.sessions.GetCapabilities(modelAction.SessionID)
	result := a.server.getEngine().EvaluateWithContext(modelAction, sessionCaps)
	for _, cap := range policy.ClassifyCapabilities(modelAction) {
		a.server.sessions.Record(modelAction.SessionID, cap, modelAction.Tool, modelAction.Path+modelAction.URL)
	}

	// Advisory check
	if a.server.advStore != nil {
		advMatches := a.server.advStore.Match(modelAction)
		for _, m := range advMatches {
			if m.Action == "DENY" {
				result.Decision = "DENY"
				result.RuleHits = append(result.RuleHits, "advisory_"+m.AdvisoryID)
				result.Risk = "BLOCKED"
				result.Reason = "advisory_match"
			} else if m.Action == "ASK" && result.Decision == "ALLOW" {
				result.Decision = "ASK"
				result.RuleHits = append(result.RuleHits, "advisory_"+m.AdvisoryID)
			}
		}
	}

	// Quick rules: if a quick rule matches and decision is ASK, auto-approve
	if a.server.quickRules != nil && result.Decision == "ASK" {
		if qr := a.server.quickRules.Match(modelAction); qr != nil {
			result.Decision = "ALLOW"
			result.RuleHits = append(result.RuleHits, "quick_rule_"+qr.ID)
			a.server.quickRules.RecordUse(qr.ID)
		}
	}

	// Injection escalation: if high-severity injection detected, escalate ALLOW to ASK
	if injection.MaxSeverity(inputFindings) == "high" && result.Decision == "ALLOW" {
		result.Decision = "ASK"
		result.RuleHits = append(result.RuleHits, "injection_detected")
		if result.Risk == "SAFE" {
			result.Risk = "SENSITIVE"
		}
	}

	// Profile-level override
	decision := result.Decision
	if a.server.activeProfile != nil && decision == "ALLOW" {
		toolLevel := profiles.ToolLevel(*a.server.activeProfile, modelAction.Tool)
		if toolLevel == profiles.Restricted {
			decision = "ASK"
		}
	}

	// Token override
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

	// Metrics
	toolLbl := toolLabel(modelAction.Tool)
	a.server.metrics.RequestsTotal.WithLabelValues(toolLbl, result.Risk, decision).Inc()
	if decision == "DENY" {
		a.server.metrics.DeniesTotal.WithLabelValues(result.Reason).Inc()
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

	switch decision {
	case "ALLOW":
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
		// Post-execution injection scan
		var outputFindings []injection.Finding
		if a.server.scanner != nil && execResult != nil {
			outputFindings = a.server.scanner.ScanOutput(execResult)
		}
		allFindings := append(inputFindings, outputFindings...)
		resp.Result = execResult
		if len(allFindings) > 0 {
			resp.InjectionFindings = allFindings
		}
	case "ASK":
		approval := a.server.approvals.Create(modelAction, actionHash, result.Risk, result.Reason, result.RuleHits)
		a.server.emit("approval_requested", map[string]any{
			"approval_id": approval.ID,
			"action_hash": actionHash,
		})
		resp.ApprovalID = approval.ID
	default:
		// Quarantine capture for denied filesystem operations
		if a.server.quarantine != nil && (modelAction.Tool == "fs.write" || modelAction.Tool == "fs.delete") {
			var data []byte
			var decErr error
			if modelAction.DataB64 != "" {
				data, decErr = base64.StdEncoding.DecodeString(modelAction.DataB64)
				if decErr != nil {
					log.Printf("quarantine: failed to decode base64 payload for %s: %v", actionHash, decErr)
				}
			}
			qRandBytes := make([]byte, 8)
			if _, err := rand.Read(qRandBytes); err != nil {
				log.Printf("quarantine: failed to generate random ID: %v", err)
			}
			qID := fmt.Sprintf("q-%s", hex.EncodeToString(qRandBytes))
			if qErr := a.server.quarantine.Capture(quarantine.Entry{
				ID:        qID,
				Time:      time.Now().UTC(),
				Tool:      modelAction.Tool,
				Path:      modelAction.Path,
				Reason:    result.Reason,
				RuleHits:  result.RuleHits,
				Size:      len(data),
				SessionID: modelAction.SessionID,
				AgentID:   modelAction.AgentID,
			}, data); qErr != nil {
				a.server.emit("quarantine_error", map[string]any{
					"error":       qErr.Error(),
					"action_hash": actionHash,
				})
			}
		}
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
