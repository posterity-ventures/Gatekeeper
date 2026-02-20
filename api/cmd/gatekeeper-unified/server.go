package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"gatekeeper/api/internal/advisories"
	"gatekeeper/api/internal/approvals"
	"gatekeeper/api/internal/audit"
	"gatekeeper/api/internal/budget"
	"gatekeeper/api/internal/events"
	"gatekeeper/api/internal/injection"
	"gatekeeper/api/internal/metrics"
	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/policy"
	"gatekeeper/api/internal/profiles"
	"gatekeeper/api/internal/quarantine"
	"gatekeeper/api/internal/quickrules"
	"gatekeeper/api/internal/ratelimit"
	"gatekeeper/api/internal/sessions"
	"gatekeeper/api/internal/tokens"
	"gatekeeper/api/internal/webhooks"
	egressFetch "gatekeeper/egress-proxy/fetch"
	runnerExec "gatekeeper/runner/exec"
)

const (
	reasonPayloadTooLarge        = "payload_too_large"
	reasonFsWritePayloadTooLarge = "fs_write_payload_too_large"
	reasonRateLimited            = "rate_limited"
	reasonInvalidApprovalMode    = "invalid_approval_mode"
	reasonCapabilityEscalation   = "capability_escalation"
)

type UnifiedServer struct {
	cfg            Config
	approvals      *approvals.Store
	tokens         *tokens.Store
	audit          *audit.Logger
	approvalSigner *approvals.Signer
	events         *events.Hub
	metrics        *metrics.Metrics
	sessions       *sessions.Store
	sandboxMode    string

	policyMu      sync.RWMutex
	engine        *policy.Engine
	meta          policy.RulepackMetadata
	rateLimiter   *ratelimit.Limiter
	activeProfile *profiles.Profile
	budgets       *budget.Store

	scanner    *injection.Scanner
	webhooksMu sync.RWMutex
	wh         *webhooks.Dispatcher
	advStore   *advisories.Store
	quickRules *quickrules.Store
	quarantine     *quarantine.Store
	stopIntegrity  context.CancelFunc
}

type ApproveRequest struct {
	Mode             string       `json:"mode"`
	TTLSeconds       int          `json:"ttl_seconds"`
	Uses             int          `json:"uses"`
	Scope            *model.Scope `json:"scope,omitempty"`
	ApprovalArtifact string       `json:"approval_artifact,omitempty"`
}

func (s *UnifiedServer) getEngine() *policy.Engine {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	return s.engine
}

func (s *UnifiedServer) emit(eventType string, data any) {
	evt := events.Event{
		Type: eventType,
		Time: time.Now().UTC(),
		Data: data,
	}
	s.events.Publish(evt)
	s.audit.Log(evt)
	if s.wh != nil {
		s.wh.Dispatch(evt)
	}
}

func (s *UnifiedServer) handleSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBytes)
	var action model.Action
	if err := json.NewDecoder(r.Body).Decode(&action); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.emit("request_rejected", map[string]any{
				"reason":      reasonPayloadTooLarge,
				"limit_bytes": s.cfg.MaxRequestBytes,
			})
			s.metrics.RejectionsTotal.WithLabelValues(reasonPayloadTooLarge).Inc()
			writeJSONError(w, http.StatusRequestEntityTooLarge, reasonPayloadTooLarge)
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	action = model.NormalizeAction(action)
	if err := validateAction(action); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Pre-execution injection scan
	var inputFindings []injection.Finding
	if s.scanner != nil {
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
		if action.DataB64 != "" {
			inputFields["data_b64"] = action.DataB64
		}
		inputFindings = s.scanner.ScanFields(inputFields)
	}

	rateKey := strings.TrimSpace(action.SessionID)
	if rateKey == "" {
		rateKey = strings.TrimSpace(action.AgentID)
	}
	if rateKey == "" {
		rateKey = r.RemoteAddr
	}
	if s.rateLimiter != nil && !s.rateLimiter.Allow(rateKey) {
		s.emit("request_rejected", map[string]any{
			"reason": reasonRateLimited,
			"scope":  "session",
		})
		s.metrics.RateLimitedTotal.WithLabelValues("session").Inc()
		writeJSONError(w, http.StatusTooManyRequests, reasonRateLimited)
		return
	}
	if action.Tool == "fs.write" {
		decoded, err := base64.StdEncoding.DecodeString(action.DataB64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_base64")
			return
		}
		if len(decoded) > s.cfg.MaxFsWriteBytes {
			s.emit("request_rejected", map[string]any{
				"reason":   reasonFsWritePayloadTooLarge,
				"data_len": len(decoded),
			})
			s.metrics.RejectionsTotal.WithLabelValues(reasonFsWritePayloadTooLarge).Inc()
			writeJSONError(w, http.StatusRequestEntityTooLarge, reasonFsWritePayloadTooLarge)
			return
		}
	}

	actionHash, err := model.ActionHash(action)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_action")
		return
	}

	// Budget check
	if s.budgets != nil && s.activeProfile != nil && action.SessionID != "" {
		bl := s.activeProfile.Budget
		if bl.MaxCostUSD > 0 || bl.MaxInputTokens > 0 || bl.MaxOutputTokens > 0 {
			b := s.budgets.GetOrInit(action.SessionID, budget.BudgetLimits{
				MaxCostUSD:      bl.MaxCostUSD,
				MaxInputTokens:  bl.MaxInputTokens,
				MaxOutputTokens: bl.MaxOutputTokens,
			})
			if !b.HasRemaining() {
				s.metrics.BudgetExceededTotal.Inc()
				explanations := policy.ExplainAll([]string{"budget_exhausted"})
				writeJSON(w, map[string]any{
					"decision":     "DENY",
					"risk":         "BLOCKED",
					"reason":       "budget_exhausted",
					"rule_hits":    []string{"budget_exhausted"},
					"action_hash":  actionHash,
					"explanations": explanations,
				})
				return
			}
		}
	}

	startEval := time.Now()
	sessionCaps := s.sessions.GetCapabilities(action.SessionID)
	result := s.getEngine().EvaluateWithContext(action, sessionCaps)
	for _, cap := range policy.ClassifyCapabilities(action) {
		s.sessions.Record(action.SessionID, cap, action.Tool, action.Path+action.URL)
	}
	s.metrics.PolicyEvalSeconds.Observe(time.Since(startEval).Seconds())

	// Advisory check: if any DENY advisories match, override decision.
	if s.advStore != nil {
		advMatches := s.advStore.Match(action)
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

	// Quick rules: if a quick rule matches and decision is ASK, auto-approve.
	var matchedQuickRule *quickrules.Rule
	if s.quickRules != nil && result.Decision == "ASK" {
		if qr := s.quickRules.Match(action); qr != nil {
			result.Decision = "ALLOW"
			result.RuleHits = append(result.RuleHits, "quick_rule_"+qr.ID)
			matchedQuickRule = qr
		}
	}

	// Injection escalation: if high-severity injection detected, escalate ALLOW to ASK.
	if injection.MaxSeverity(inputFindings) == "high" && result.Decision == "ALLOW" {
		result.Decision = "ASK"
		result.RuleHits = append(result.RuleHits, "injection_detected")
		if result.Risk == "SAFE" {
			result.Risk = "SENSITIVE"
		}
	}

	// Profile-level override: if tool level is Restricted but engine says ALLOW, escalate to ASK.
	decision := result.Decision
	if s.activeProfile != nil && decision == "ALLOW" {
		toolLevel := profiles.ToolLevel(*s.activeProfile, action.Tool)
		if toolLevel == profiles.Restricted {
			decision = "ASK"
		}
	}
	tokenID := tokenFromRequest(r)
	tokenPresent := tokenID != ""
	tokenUsed := false
	var usedToken *model.Token
	if shouldTokenOverride(result.Decision, result.Risk) && tokenPresent {
		valid, updated, _ := s.tokens.ValidateAndConsume(tokenID, action)
		if valid {
			decision = "ALLOW"
			tokenUsed = true
			usedToken = updated
		}
	}

	toolLabel := toolLabel(action.Tool)
	s.metrics.RequestsTotal.WithLabelValues(toolLabel, result.Risk, decision).Inc()
	if decision == "DENY" {
		s.metrics.DeniesTotal.WithLabelValues(result.Reason).Inc()
	}

	s.emit("action_submitted", map[string]any{
		"action_hash": actionHash,
		"action":      sanitizeAction(action),
	})
	// Derive a display-friendly target for the History view.
	// Order: path > URL > argv. The UI-side target() function handles
	// additional fields (commit_message, pr_title, branch) not covered here.
	var decisionTarget string
	switch {
	case action.Path != "":
		decisionTarget = action.Path
	case action.URL != "":
		decisionTarget = action.Method + " " + action.URL
	case len(action.Argv) > 0:
		decisionTarget = strings.Join(action.Argv, " ")
	}
	decisionEvent := map[string]any{
		"action_hash":   actionHash,
		"decision":      decision,
		"risk":          result.Risk,
		"rule_hits":     result.RuleHits,
		"reason":        result.Reason,
		"token_present": tokenPresent,
		"token_used":    tokenUsed,
		"tool":          action.Tool,
		"target":        decisionTarget,
	}
	if tokenUsed {
		decisionEvent["token_id"] = tokenID
	}
	if matchedQuickRule != nil {
		decisionEvent["quick_rule_id"] = matchedQuickRule.ID
		decisionEvent["quick_rule_label"] = matchedQuickRule.Label
		s.quickRules.RecordUse(matchedQuickRule.ID)
	}
	s.emit("decision_made", decisionEvent)

	explanations := policy.ExplainAll(result.RuleHits)

	switch decision {
	case "ALLOW":
		var scope *model.Scope
		if usedToken != nil {
			scope = usedToken.Scope
		}
		execResult, err := s.executeAction(action, result.AllowedArgv0, scope)
		s.emit("execution_result", map[string]any{
			"action_hash": actionHash,
			"result":      sanitizeExecResult(action, execResult),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Post-execution injection scan
		var outputFindings []injection.Finding
		if s.scanner != nil && execResult != nil {
			outputFindings = s.scanner.ScanOutput(execResult)
		}
		allFindings := append(inputFindings, outputFindings...)
		resp := map[string]any{
			"decision":     decision,
			"risk":         result.Risk,
			"reason":       result.Reason,
			"rule_hits":    result.RuleHits,
			"action_hash":  actionHash,
			"result":       execResult,
			"explanations": explanations,
		}
		if len(allFindings) > 0 {
			resp["injection_findings"] = allFindings
		}
		writeJSON(w, resp)
	case "ASK":
		approval := s.approvals.Create(action, actionHash, result.Risk, result.Reason, result.RuleHits)
		approvalArtifact := s.signApprovalArtifact(approval, "", "", "")
		s.emit("approval_requested", map[string]any{
			"approval_id": approval.ID,
			"action_hash": actionHash,
		})
		askResp := map[string]any{
			"decision":          decision,
			"risk":              result.Risk,
			"reason":            result.Reason,
			"rule_hits":         result.RuleHits,
			"action_hash":       actionHash,
			"approval_id":       approval.ID,
			"approval_artifact": approvalArtifact,
			"explanations":      explanations,
		}
		if len(inputFindings) > 0 {
			askResp["injection_findings"] = inputFindings
		}
		writeJSON(w, askResp)
	default:
		// Quarantine capture for denied filesystem operations
		if s.quarantine != nil && (action.Tool == "fs.write" || action.Tool == "fs.delete") {
			var data []byte
			var decErr error
			if action.DataB64 != "" {
				data, decErr = base64.StdEncoding.DecodeString(action.DataB64)
				if decErr != nil {
					log.Printf("quarantine: failed to decode base64 payload for %s: %v", actionHash, decErr)
				}
			}
			qRandBytes := make([]byte, 8)
			if _, err := rand.Read(qRandBytes); err != nil {
				log.Printf("quarantine: failed to generate random ID: %v", err)
			}
			qID := fmt.Sprintf("q-%s", hex.EncodeToString(qRandBytes))
			if qErr := s.quarantine.Capture(quarantine.Entry{
				ID:        qID,
				Time:      time.Now().UTC(),
				Tool:      action.Tool,
				Path:      action.Path,
				Reason:    result.Reason,
				RuleHits:  result.RuleHits,
				Size:      len(data),
				SessionID: action.SessionID,
				AgentID:   action.AgentID,
			}, data); qErr != nil {
				s.emit("quarantine_error", map[string]any{
					"error":       qErr.Error(),
					"action_hash": actionHash,
				})
			}
		}
		denyResp := map[string]any{
			"decision":     decision,
			"risk":         result.Risk,
			"reason":       result.Reason,
			"rule_hits":    result.RuleHits,
			"action_hash":  actionHash,
			"explanations": explanations,
		}
		if len(inputFindings) > 0 {
			denyResp["injection_findings"] = inputFindings
		}
		writeJSON(w, denyResp)
	}
}

func (s *UnifiedServer) handlePendingApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	list := s.approvals.ListPending()
	writeJSON(w, map[string]any{"approvals": list})
}

func (s *UnifiedServer) handleApprovalDecision(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/v1/approvals/") {
		http.NotFound(w, r)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/approvals/")
	if id == "" {
		http.Error(w, "invalid approval path", http.StatusBadRequest)
		return
	}
	parts := strings.Split(id, "/")
	approvalID := parts[0]
	if len(parts) == 1 && r.Method == http.MethodGet {
		s.handleApprovalGet(w, approvalID)
		return
	}
	if len(parts) < 2 {
		http.Error(w, "invalid approval path", http.StatusBadRequest)
		return
	}
	action := parts[1]
	switch action {
	case "approve":
		s.handleApprove(w, r, approvalID)
	case "deny":
		s.handleDeny(w, r, approvalID)
	default:
		http.NotFound(w, r)
	}
}

func (s *UnifiedServer) handleApprovalGet(w http.ResponseWriter, approvalID string) {
	approval, ok := s.approvals.Get(approvalID)
	if !ok {
		http.Error(w, "approval not found", http.StatusNotFound)
		return
	}
	resp := map[string]any{
		"id":                   approval.ID,
		"status":               approval.Status,
		"risk":                 approval.Risk,
		"reason":               approval.Reason,
		"rule_hits":            approval.RuleHits,
		"approval_mode":        approval.ApprovalMode,
		"executed_on_approval": approval.ExecutedOnApproval,
		"token_consumed":       approval.TokenConsumed,
	}
	if approval.Status == model.ApprovalApproved && approval.TokenID != "" {
		resp["token_id"] = approval.TokenID
	}
	writeJSON(w, resp)
}

func (s *UnifiedServer) handleApprove(w http.ResponseWriter, r *http.Request, approvalID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ApproveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	approvalMode := normalizeApprovalMode(req.Mode)
	if approvalMode == "" {
		writeJSONError(w, http.StatusBadRequest, reasonInvalidApprovalMode)
		return
	}
	if req.TTLSeconds <= 0 {
		req.TTLSeconds = 300
	}
	if req.Uses <= 0 {
		req.Uses = 1
	}

	approval, ok := s.approvals.Get(approvalID)
	if !ok || approval.Status != model.ApprovalPending {
		http.Error(w, "approval not pending", http.StatusNotFound)
		return
	}
	var verifiedClaims *approvals.ArtifactClaims
	if strings.TrimSpace(req.ApprovalArtifact) != "" {
		claims, reason, valid := s.approvalSigner.VerifyAndConsume(strings.TrimSpace(req.ApprovalArtifact), time.Now().UTC())
		if !valid {
			writeJSONError(w, http.StatusBadRequest, reason)
			return
		}
		if claims.ApprovalID != approval.ID || claims.ActionHash != approval.ActionHash {
			writeJSONError(w, http.StatusBadRequest, approvals.ReasonApprovalArtifactInvalid)
			return
		}
		verifiedClaims = &claims
	}

	parentScopeHash := ""
	token := model.Token{
		SessionID:     approval.Action.SessionID,
		AgentID:       approval.Action.AgentID,
		Mode:          approvalMode,
		TTLSeconds:    req.TTLSeconds,
		UsesRemaining: req.Uses,
		ApprovalID:    approval.ID,
	}
	if approvalMode == model.ApprovalModeOneShotRunNow {
		token.ActionHash = approval.ActionHash
		if verifiedClaims != nil && verifiedClaims.ScopeHash != "" {
			writeJSONError(w, http.StatusBadRequest, approvals.ReasonApprovalArtifactInvalid)
			return
		}
	} else {
		if req.Scope == nil {
			http.Error(w, "scope required for scoped approval", http.StatusBadRequest)
			return
		}
		envelopeScope, ok := approvalEnvelopeScope(approval.Action)
		if !ok {
			writeJSONError(w, http.StatusBadRequest, reasonCapabilityEscalation)
			return
		}
		if !tokens.ScopeWithinEnvelope(*req.Scope, envelopeScope) {
			writeJSONError(w, http.StatusBadRequest, reasonCapabilityEscalation)
			return
		}
		token.Scope = req.Scope
		parentScopeHash = tokens.ScopeHash(envelopeScope)
	}
	token.ParentScopeHash = parentScopeHash
	token = s.tokens.Issue(token)
	s.updateActiveTokensGauge()

	var execResult map[string]any
	var err error
	executedOnApproval := false
	tokenConsumed := false
	if approvalMode == model.ApprovalModeOneShotRunNow {
		if ok, updated, _ := s.tokens.ValidateAndConsume(token.TokenID, approval.Action); !ok {
			http.Error(w, "token validation failed", http.StatusBadRequest)
			return
		} else if updated != nil {
			token = *updated
		}
		s.updateActiveTokensGauge()
		tokenConsumed = true
		execResult, err = s.executeAction(approval.Action, s.getEngine().Config.Allow.ShellExec.Argv0, nil)
		s.emit("execution_result", map[string]any{
			"action_hash": approval.ActionHash,
			"result":      sanitizeExecResult(approval.Action, execResult),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		executedOnApproval = true
	}

	approval, _ = s.approvals.Approve(approvalID, approvalMode, token.TokenID, executedOnApproval, tokenConsumed)
	s.metrics.ApprovalsTotal.WithLabelValues("approved", approvalMode).Inc()
	s.metrics.ObserveApprovalLatency("approved", time.Since(approval.AskedAt))

	s.emit("approval_decided", map[string]any{
		"approval_id":          approval.ID,
		"decision":             "approved",
		"approval_mode":        approvalMode,
		"executed_on_approval": executedOnApproval,
		"token_consumed":       tokenConsumed,
		"token_id":             token.TokenID,
	})
	s.emit("token_issued", token)
	resp := map[string]any{
		"approval_id":          approval.ID,
		"approval_mode":        approvalMode,
		"executed_on_approval": executedOnApproval,
		"token_consumed":       tokenConsumed,
		"token_id":             token.TokenID,
		"token":                token,
		"approval_artifact":    s.signApprovalArtifact(approval, approvalMode, scopeHashOrEmpty(req.Scope), parentScopeHash),
	}
	if executedOnApproval {
		resp["result"] = execResult
	}
	writeJSON(w, resp)
}

func (s *UnifiedServer) handleDeny(w http.ResponseWriter, r *http.Request, approvalID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	approval, ok := s.approvals.Deny(approvalID)
	if !ok {
		http.Error(w, "approval not found", http.StatusNotFound)
		return
	}
	s.metrics.ApprovalsTotal.WithLabelValues("denied", "unknown").Inc()
	s.metrics.ObserveApprovalLatency("denied", time.Since(approval.AskedAt))
	s.emit("approval_decided", map[string]any{
		"approval_id": approval.ID,
		"decision":    "denied",
	})
	writeJSON(w, map[string]any{"status": "denied"})
}

func (s *UnifiedServer) handleTokenValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var payload struct {
		TokenID string       `json:"token_id"`
		Action  model.Action `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	payload.Action = model.NormalizeAction(payload.Action)
	valid, token, reason := s.tokens.Validate(payload.TokenID, payload.Action)
	writeJSON(w, map[string]any{
		"valid":  valid,
		"reason": reason,
		"token":  token,
	})
}

func (s *UnifiedServer) handleTokensActive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("session_id"))
	if sessionID != "" {
		all := s.tokens.ListActive()
		s.metrics.ActiveTokens.Set(float64(len(all)))
		list := s.tokens.ListScopedBySession(sessionID)
		writeJSON(w, map[string]any{"tokens": list})
		return
	}
	list := s.tokens.ListActive()
	s.metrics.ActiveTokens.Set(float64(len(list)))
	writeJSON(w, map[string]any{"tokens": list})
}

func (s *UnifiedServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.policyMu.RLock()
	meta := s.meta
	s.policyMu.RUnlock()
	writeJSON(w, map[string]any{
		"ok": true,
		"ruleset": map[string]any{
			"version": meta.Version,
			"channel": meta.Channel,
		},
		"sandbox": s.sandboxMode,
		"unified": true,
	})
}

func (s *UnifiedServer) handleRulesets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.policyMu.RLock()
	meta := s.meta
	eng := s.engine
	var cfg policy.PolicyConfig
	if eng != nil {
		// Shallow copy of Config; safe because reload replaces the entire Engine (never mutates in place).
		cfg = eng.Config
	}
	hasEngine := eng != nil
	s.policyMu.RUnlock()

	resp := map[string]any{"metadata": meta}
	if hasEngine {
		resp["policy"] = map[string]any{
			"allow": map[string]any{
				"shell_exec": map[string]any{"argv0": cfg.Allow.ShellExec.Argv0},
				"fs_read":    map[string]any{"paths": cfg.Allow.FsRead.Paths},
				"fs_write":   map[string]any{"paths": cfg.Allow.FsWrite.Paths},
				"fs_delete":  map[string]any{"paths": cfg.Allow.FsDelete.Paths},
				"net_fetch":  map[string]any{"domains": cfg.Allow.NetFetch.Domains, "methods": cfg.Allow.NetFetch.Methods},
			},
			"blocked": map[string]any{
				"sensitive_paths": cfg.Blocked.SensitivePaths,
				"shell_argv0":    cfg.Blocked.ShellExecArgv0,
				"shell_patterns": cfg.Blocked.ShellExecPatterns,
			},
			"git": map[string]any{
				"commit_level":    cfg.Git.CommitLevel,
				"push_level":      cfg.Git.PushLevel,
				"pr_level":        cfg.Git.PRLevel,
				"blocked_branches": cfg.Git.BlockedBranches,
			},
			"trifecta": map[string]any{
				"enabled":  cfg.TrifectaDetection.Enabled,
				"decision": cfg.TrifectaDetection.Decision,
			},
		}
	}
	writeJSON(w, resp)
}

func (s *UnifiedServer) handleRulesetsReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	loadResult, err := policy.LoadRulepack(s.cfg.RulepackDir, s.cfg.PubKeyPath, s.cfg.UnsafeDevMode)
	if err != nil {
		s.emit("ruleset_rejected", map[string]any{"error": err.Error()})
		http.Error(w, "ruleset rejected", http.StatusBadRequest)
		return
	}
	s.policyMu.Lock()
	s.engine = &policy.Engine{Config: loadResult.Config}
	s.meta = loadResult.Metadata
	s.policyMu.Unlock()
	s.emit("ruleset_loaded", map[string]any{"metadata": loadResult.Metadata})
	writeJSON(w, map[string]any{"status": "ok"})
}

func (s *UnifiedServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "stream unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := s.events.Subscribe()
	defer s.events.Unsubscribe(ch)

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case evt := <-ch:
			payload, _ := json.Marshal(evt)
			_, _ = w.Write([]byte("data: " + string(payload) + "\n\n"))
			flusher.Flush()
		case <-heartbeat.C:
			_, _ = w.Write([]byte(": ping\n\n"))
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (s *UnifiedServer) executeAction(action model.Action, allowedArgv0 []string, scope *model.Scope) (map[string]any, error) {
	switch action.Tool {
	case "shell.exec":
		return s.executeShell(action, allowedArgv0)
	case "fs.read", "fs.write", "fs.delete":
		return s.executeFs(action)
	case "net.fetch":
		return s.executeNetFetch(action, scope)
	case "git.commit":
		return s.executeGitCommit(action)
	case "git.push":
		return s.executeGitPush(action)
	case "git.pr":
		return s.executeGitPR(action)
	default:
		return map[string]any{"error": "unsupported tool"}, fmt.Errorf("unsupported tool")
	}
}

func (s *UnifiedServer) executeShell(action model.Action, allowedArgv0 []string) (map[string]any, error) {
	start := time.Now()

	if s.sandboxMode != "none" {
		resp, err := runInSandbox(s.sandboxMode, SandboxRequest{
			Op:             "shell",
			Workspace:      s.cfg.Workspace,
			Argv:           action.Argv,
			AllowedArgv0:   allowedArgv0,
			TimeoutSeconds: 5,
			MaxOutputBytes: 64 * 1024,
		})
		if err != nil {
			return map[string]any{"exit_code": -1, "error": err.Error()}, err
		}
		if resp.Error != "" {
			return map[string]any{"exit_code": -1, "error": resp.Error}, fmt.Errorf("%s", resp.Error)
		}
		s.metrics.ExecutionSeconds.WithLabelValues("shell", "allow").Observe(time.Since(start).Seconds())
		return map[string]any{
			"stdout":     audit.RedactString(resp.Shell.Stdout),
			"stderr":     audit.RedactString(resp.Shell.Stderr),
			"exit_code":  resp.Shell.ExitCode,
			"truncated":  resp.Shell.Truncated,
			"durationMs": resp.Shell.DurationMs,
		}, nil
	}

	resp, err := runnerExec.RunShell(runnerExec.ShellRequest{
		Argv:           action.Argv,
		TimeoutSeconds: 5,
		MaxOutputBytes: 64 * 1024,
		AllowedArgv0:   allowedArgv0,
	})
	if err != nil {
		return map[string]any{"exit_code": -1, "error": err.Error()}, err
	}
	s.metrics.ExecutionSeconds.WithLabelValues("shell", "allow").Observe(time.Since(start).Seconds())
	return map[string]any{
		"stdout":     audit.RedactString(resp.Stdout),
		"stderr":     audit.RedactString(resp.Stderr),
		"exit_code":  resp.ExitCode,
		"truncated":  resp.Truncated,
		"durationMs": resp.DurationMs,
	}, nil
}

func (s *UnifiedServer) executeFs(action model.Action) (map[string]any, error) {
	start := time.Now()
	op := fsOp(action.Tool)

	if s.sandboxMode != "none" {
		resp, err := runInSandbox(s.sandboxMode, SandboxRequest{
			Op:        "fs",
			Workspace: s.cfg.Workspace,
			FsOp:      op,
			Path:      action.Path,
			DataB64:   action.DataB64,
		})
		if err != nil {
			return map[string]any{"exit_code": -1, "error": err.Error()}, err
		}
		if resp.Error != "" {
			return map[string]any{"exit_code": -1, "error": resp.Error}, fmt.Errorf("%s", resp.Error)
		}
		s.metrics.ExecutionSeconds.WithLabelValues("fs", "allow").Observe(time.Since(start).Seconds())
		result := map[string]any{"bytes": resp.Fs.Bytes, "exit_code": 0}
		if action.Tool == "fs.write" {
			result["data_len"] = resp.Fs.Bytes
		} else if resp.Fs.DataB64 != "" {
			result["data_b64"] = resp.Fs.DataB64
		}
		return result, nil
	}

	resp, err := runnerExec.RunFs(runnerExec.FsRequest{
		Op:      op,
		Path:    action.Path,
		DataB64: action.DataB64,
	})
	if err != nil {
		return map[string]any{"exit_code": -1, "error": err.Error()}, err
	}
	s.metrics.ExecutionSeconds.WithLabelValues("fs", "allow").Observe(time.Since(start).Seconds())
	result := map[string]any{"bytes": resp.Bytes, "exit_code": 0}
	if action.Tool == "fs.write" {
		result["data_len"] = resp.Bytes
	} else if resp.DataB64 != "" {
		result["data_b64"] = resp.DataB64
	}
	return result, nil
}

func (s *UnifiedServer) executeNetFetch(action model.Action, scope *model.Scope) (map[string]any, error) {
	start := time.Now()
	allow := s.getEngine().Config.Allow.NetFetch
	domains := normalizeFolded(allow.Domains)
	methods := normalizeFolded(allow.Methods)
	cidrs := dedupeNonEmpty(allow.CIDRs)
	policyHash := netFetchPolicyHash(allow.Domains, allow.Methods, allow.CIDRs)

	maxResp := 1024 * 1024
	if scope != nil && scope.MaxResponseBytes > 0 {
		if scope.MaxResponseBytes < maxResp {
			maxResp = scope.MaxResponseBytes
		}
		if len(scope.Domains) > 0 {
			domains = intersectFolded(domains, scope.Domains)
		}
		if len(scope.Methods) > 0 {
			methods = intersectFolded(methods, scope.Methods)
		}
	}
	if len(domains) == 0 || len(methods) == 0 {
		return map[string]any{"error": "egress_denied"}, fmt.Errorf("egress_denied")
	}

	fetchReq := egressFetch.FetchRequest{
		URL:              strings.TrimSpace(action.URL),
		Method:           strings.ToUpper(strings.TrimSpace(action.Method)),
		Headers:          filterHeaders(action.Headers),
		BodyB64:          strings.TrimSpace(action.BodyB64),
		MaxResponseBytes: maxResp,
		TimeoutMs:        10000,
		AllowedDomains:   domains,
		AllowedMethods:   methods,
		AllowedCIDRs:     cidrs,
		PolicyHash:       policyHash,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := egressFetch.Do(ctx, fetchReq, egressFetch.Config{
		Timeout:            10 * time.Second,
		MaxResponseBytes:   maxResp,
		MaxBodyBytes:       64 * 1024,
		AllowHTTP:          false,
		ExpectedPolicyHash: policyHash,
	})
	if err != nil {
		var ferr *egressFetch.Error
		if errors.As(err, &ferr) {
			return map[string]any{"error": ferr.Reason}, err
		}
		return map[string]any{"error": err.Error()}, err
	}
	s.metrics.ExecutionSeconds.WithLabelValues("net", "allow").Observe(time.Since(start).Seconds())
	return map[string]any{
		"status_code":  resp.StatusCode,
		"content_type": resp.ContentType,
		"body_b64":     resp.BodyB64,
		"bytes":        resp.Bytes,
		"truncated":    resp.Truncated,
		"duration_ms":  resp.DurationMs,
	}, nil
}

func (s *UnifiedServer) executeGitCommit(action model.Action) (map[string]any, error) {
	start := time.Now()
	if s.sandboxMode != "none" {
		resp, err := runInSandbox(s.sandboxMode, SandboxRequest{
			Op:         "git.commit",
			Workspace:  s.cfg.Workspace,
			GitFiles:   action.Files,
			GitMessage: action.CommitMessage,
		})
		if err != nil {
			return map[string]any{"exit_code": -1, "error": err.Error()}, err
		}
		if resp.Error != "" {
			return map[string]any{"exit_code": -1, "error": resp.Error}, fmt.Errorf("%s", resp.Error)
		}
		s.metrics.ExecutionSeconds.WithLabelValues("git", "allow").Observe(time.Since(start).Seconds())
		return map[string]any{
			"stdout":     resp.GitCommit.Stdout,
			"stderr":     resp.GitCommit.Stderr,
			"exit_code":  resp.GitCommit.ExitCode,
			"durationMs": resp.GitCommit.DurationMs,
		}, nil
	}
	resp, err := runnerExec.RunGitCommit(runnerExec.GitCommitRequest{
		Files:   action.Files,
		Message: action.CommitMessage,
	})
	if err != nil {
		return map[string]any{"exit_code": -1, "error": err.Error()}, err
	}
	s.metrics.ExecutionSeconds.WithLabelValues("git", "allow").Observe(time.Since(start).Seconds())
	return map[string]any{
		"stdout":     resp.Stdout,
		"stderr":     resp.Stderr,
		"exit_code":  resp.ExitCode,
		"durationMs": resp.DurationMs,
	}, nil
}

func (s *UnifiedServer) executeGitPush(action model.Action) (map[string]any, error) {
	start := time.Now()
	var blockedBranches []string
	if s.activeProfile != nil {
		blockedBranches = s.activeProfile.Git.BlockedBranches
	}
	if s.sandboxMode != "none" {
		resp, err := runInSandbox(s.sandboxMode, SandboxRequest{
			Op:               "git.push",
			Workspace:        s.cfg.Workspace,
			GitBranch:        action.Branch,
			GitBlockedBranch: blockedBranches,
		})
		if err != nil {
			return map[string]any{"exit_code": -1, "error": err.Error()}, err
		}
		if resp.Error != "" {
			return map[string]any{"exit_code": -1, "error": resp.Error}, fmt.Errorf("%s", resp.Error)
		}
		s.metrics.ExecutionSeconds.WithLabelValues("git", "allow").Observe(time.Since(start).Seconds())
		return map[string]any{
			"stdout":     resp.GitPush.Stdout,
			"stderr":     resp.GitPush.Stderr,
			"exit_code":  resp.GitPush.ExitCode,
			"durationMs": resp.GitPush.DurationMs,
		}, nil
	}
	resp, err := runnerExec.RunGitPush(runnerExec.GitPushRequest{
		Branch:          action.Branch,
		BlockedBranches: blockedBranches,
	})
	if err != nil {
		return map[string]any{"exit_code": -1, "error": err.Error()}, err
	}
	s.metrics.ExecutionSeconds.WithLabelValues("git", "allow").Observe(time.Since(start).Seconds())
	return map[string]any{
		"stdout":     resp.Stdout,
		"stderr":     resp.Stderr,
		"exit_code":  resp.ExitCode,
		"durationMs": resp.DurationMs,
	}, nil
}

func (s *UnifiedServer) executeGitPR(action model.Action) (map[string]any, error) {
	start := time.Now()
	if s.sandboxMode != "none" {
		resp, err := runInSandbox(s.sandboxMode, SandboxRequest{
			Op:         "git.pr",
			Workspace:  s.cfg.Workspace,
			GitPRTitle: action.PRTitle,
			GitPRBody:  action.PRBody,
			GitPRBase:  action.PRBase,
		})
		if err != nil {
			return map[string]any{"exit_code": -1, "error": err.Error()}, err
		}
		if resp.Error != "" {
			return map[string]any{"exit_code": -1, "error": resp.Error}, fmt.Errorf("%s", resp.Error)
		}
		s.metrics.ExecutionSeconds.WithLabelValues("git", "allow").Observe(time.Since(start).Seconds())
		return map[string]any{
			"stdout":     resp.GitPR.Stdout,
			"stderr":     resp.GitPR.Stderr,
			"exit_code":  resp.GitPR.ExitCode,
			"pr_url":     resp.GitPR.PRURL,
			"durationMs": resp.GitPR.DurationMs,
		}, nil
	}
	resp, err := runnerExec.RunGitPR(runnerExec.GitPRRequest{
		Title: action.PRTitle,
		Body:  action.PRBody,
		Base:  action.PRBase,
	})
	if err != nil {
		return map[string]any{"exit_code": -1, "error": err.Error()}, err
	}
	s.metrics.ExecutionSeconds.WithLabelValues("git", "allow").Observe(time.Since(start).Seconds())
	return map[string]any{
		"stdout":     resp.Stdout,
		"stderr":     resp.Stderr,
		"exit_code":  resp.ExitCode,
		"pr_url":     resp.PRURL,
		"durationMs": resp.DurationMs,
	}, nil
}

func (s *UnifiedServer) handleProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.activeProfile == nil {
		writeJSON(w, map[string]any{"active": false})
		return
	}
	writeJSON(w, map[string]any{
		"active":      true,
		"name":        s.activeProfile.Name,
		"description": s.activeProfile.Description,
		"tools":       s.activeProfile.Tools,
		"git":         s.activeProfile.Git,
		"budget":      s.activeProfile.Budget,
		"trifecta":    s.activeProfile.Trifecta,
	})
}

func (s *UnifiedServer) handleProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{"profiles": profiles.ListAvailable()})
}

func (s *UnifiedServer) handleBudget(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("session_id"))
	if sessionID == "" || s.budgets == nil {
		writeJSON(w, map[string]any{"budget": nil})
		return
	}
	b := s.budgets.Get(sessionID)
	if b == nil {
		writeJSON(w, map[string]any{"budget": nil})
		return
	}
	writeJSON(w, map[string]any{"budget": b.Summary()})
}

func (s *UnifiedServer) handleBudgetRecord(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.budgets == nil {
		writeJSONError(w, http.StatusBadRequest, "budget_not_configured")
		return
	}
	var req struct {
		SessionID    string  `json:"session_id"`
		CostUSD      float64 `json:"cost_usd"`
		InputTokens  int64   `json:"input_tokens"`
		OutputTokens int64   `json:"output_tokens"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if req.SessionID == "" {
		writeJSONError(w, http.StatusBadRequest, "session_id required")
		return
	}
	b := s.budgets.Get(req.SessionID)
	if b == nil {
		writeJSONError(w, http.StatusNotFound, "no budget for session")
		return
	}
	ok, msg := b.Record(req.CostUSD, req.InputTokens, req.OutputTokens)
	if !ok {
		s.metrics.BudgetExceededTotal.Inc()
	}
	summary := b.Summary()
	s.metrics.BudgetConsumedUSD.Set(summary.ConsumedCostUSD)
	s.metrics.BudgetRemainingPercent.Set(100 - summary.PercentUsed)
	writeJSON(w, map[string]any{
		"ok":      ok,
		"message": msg,
		"budget":  summary,
	})
}

func (s *UnifiedServer) handleSessionsExposure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{"sessions": s.sessions.ListSessions()})
}

func (s *UnifiedServer) handleSessionExposure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Extract session ID from path: /v1/sessions/{id}/exposure
	path := strings.TrimPrefix(r.URL.Path, "/v1/sessions/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[1] != "exposure" {
		http.NotFound(w, r)
		return
	}
	sessionID := parts[0]
	exposure := s.sessions.GetExposure(sessionID)
	if exposure == nil {
		writeJSON(w, map[string]any{"exposure": nil})
		return
	}
	writeJSON(w, map[string]any{"exposure": exposure})
}

func (s *UnifiedServer) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	result, err := audit.VerifyFile(s.cfg.AuditPath)
	if err != nil {
		writeJSON(w, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	writeJSON(w, map[string]any{
		"valid":     true,
		"entries":   result.Entries,
		"chain_id":  result.ChainID,
		"last_hash": result.LastHash,
	})
}

func (s *UnifiedServer) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	since := int64(0)
	if v := r.URL.Query().Get("since"); v != "" {
		fmt.Sscanf(v, "%d", &since)
	}
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		fmt.Sscanf(v, "%d", &limit)
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	entries, err := audit.ExportEntries(s.cfg.AuditPath, since, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"entries": entries})
}

func (s *UnifiedServer) handleAuditTail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	n := 50
	if v := r.URL.Query().Get("n"); v != "" {
		fmt.Sscanf(v, "%d", &n)
	}
	if n <= 0 || n > 500 {
		n = 50
	}
	entries, err := audit.TailEntries(s.cfg.AuditPath, n)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"entries": entries})
}

func (s *UnifiedServer) handleAdvisories(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.advStore == nil {
			writeJSON(w, map[string]any{"advisories": []any{}})
			return
		}
		writeJSON(w, map[string]any{"advisories": s.advStore.List()})
	case http.MethodPost:
		if s.advStore == nil {
			writeJSONError(w, http.StatusBadRequest, "advisories_not_configured")
			return
		}
		var adv advisories.Advisory
		if err := json.NewDecoder(r.Body).Decode(&adv); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_json")
			return
		}
		if adv.ID == "" || adv.ToolPattern == "" {
			writeJSONError(w, http.StatusBadRequest, "id and tool_pattern required")
			return
		}
		s.advStore.Add(adv)
		s.emit("advisory_added", map[string]any{
			"id":       adv.ID,
			"severity": adv.Severity,
		})
		writeJSON(w, map[string]any{"status": "ok", "count": s.advStore.Count()})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// Quick Rules: temporary flow-level policies.
func (s *UnifiedServer) handleQuickRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rules := s.quickRules.List()
		if rules == nil {
			rules = []quickrules.Rule{}
		}
		writeJSON(w, map[string]any{"rules": rules})
	case http.MethodPost:
		var req struct {
			Label       string `json:"label"`
			Tool        string `json:"tool"`
			PathPattern string `json:"path_pattern"`
			Domain      string `json:"domain"`
			SessionID   string `json:"session_id"`
			TTLMinutes  int    `json:"ttl_minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_json")
			return
		}
		if req.Tool == "" {
			writeJSONError(w, http.StatusBadRequest, "tool required")
			return
		}
		ttl := time.Duration(req.TTLMinutes) * time.Minute
		if ttl <= 0 {
			ttl = 60 * time.Minute
		}
		if ttl > 24*time.Hour {
			ttl = 24 * time.Hour
		}
		rule := s.quickRules.Add(quickrules.Rule{
			Label:       req.Label,
			Tool:        req.Tool,
			PathPattern: req.PathPattern,
			Domain:      req.Domain,
			SessionID:   req.SessionID,
			ExpiresAt:   time.Now().UTC().Add(ttl),
		})
		s.emit("quick_rule_created", map[string]any{
			"rule_id": rule.ID,
			"label":   rule.Label,
			"tool":    rule.Tool,
		})
		writeJSON(w, map[string]any{"rule": rule})
	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSONError(w, http.StatusBadRequest, "id required")
			return
		}
		if s.quickRules.Remove(id) {
			s.emit("quick_rule_removed", map[string]any{"rule_id": id})
			writeJSON(w, map[string]any{"status": "removed"})
		} else {
			http.Error(w, "rule not found", http.StatusNotFound)
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *UnifiedServer) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.quarantine == nil {
		writeJSON(w, map[string]any{"entries": []any{}})
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id != "" {
		data, err := s.quarantine.Get(id)
		if err != nil {
			log.Printf("quarantine: get %q: %v", id, err)
			http.Error(w, "entry not found", http.StatusNotFound)
			return
		}
		// Sanitize ID for Content-Disposition header to prevent header injection
		safeID := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '_'
		}, id)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s.dat", safeID))
		w.Write(data)
		return
	}
	entries, err := s.quarantine.List()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"entries": entries})
}

// Bulk approve/deny: operate on multiple pending approvals at once.
func (s *UnifiedServer) handleBulkApprovalAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IDs    []string `json:"ids"`
		Action string   `json:"action"` // "approve" or "deny"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if req.Action != "approve" && req.Action != "deny" {
		writeJSONError(w, http.StatusBadRequest, "action must be 'approve' or 'deny'")
		return
	}
	results := make([]map[string]any, 0, len(req.IDs))
	for _, id := range req.IDs {
		if req.Action == "deny" {
			if a, ok := s.approvals.Deny(id); ok {
				s.emit("approval_decided", map[string]any{"approval_id": a.ID, "decision": "denied"})
				results = append(results, map[string]any{"id": id, "status": "denied"})
			} else {
				results = append(results, map[string]any{"id": id, "status": "not_found"})
			}
			continue
		}
		// approve: one_shot run-now
		approval, ok := s.approvals.Get(id)
		if !ok || approval.Status != model.ApprovalPending {
			results = append(results, map[string]any{"id": id, "status": "not_found"})
			continue
		}
		token := model.Token{
			SessionID:     approval.Action.SessionID,
			AgentID:       approval.Action.AgentID,
			Mode:          model.ApprovalModeOneShotRunNow,
			TTLSeconds:    300,
			UsesRemaining: 1,
			ApprovalID:    approval.ID,
			ActionHash:    approval.ActionHash,
		}
		token = s.tokens.Issue(token)
		if ok, _, _ := s.tokens.ValidateAndConsume(token.TokenID, approval.Action); !ok {
			log.Printf("bulk approve: token validation failed for approval %s", approval.ID)
		}
		execResult, execErr := s.executeAction(approval.Action, s.getEngine().Config.Allow.ShellExec.Argv0, nil)
		if execErr != nil {
			log.Printf("bulk approve: execution error for approval %s: %v", approval.ID, execErr)
		}
		s.approvals.Approve(id, model.ApprovalModeOneShotRunNow, token.TokenID, true, true)
		s.emit("approval_decided", map[string]any{
			"approval_id": approval.ID,
			"decision":    "approved",
			"bulk":        true,
		})
		entry := map[string]any{"id": id, "status": "approved"}
		if execResult != nil {
			entry["result"] = execResult
		}
		results = append(results, entry)
	}
	writeJSON(w, map[string]any{"results": results})
}

func (s *UnifiedServer) signApprovalArtifact(approval model.Approval, mode string, scopeHash string, parentScopeHash string) string {
	if s.approvalSigner == nil {
		return ""
	}
	claims := approvals.ArtifactClaims{
		ApprovalID:      approval.ID,
		ActionHash:      approval.ActionHash,
		Mode:            mode,
		ScopeHash:       scopeHash,
		SessionID:       approval.Action.SessionID,
		AgentID:         approval.Action.AgentID,
		ParentScopeHash: parentScopeHash,
		IssuedAt:        time.Now().UTC(),
		ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
	}
	token, err := s.approvalSigner.Sign(claims)
	if err != nil {
		log.Printf("approval artifact signing failed for %s: %v", approval.ID, err)
		return ""
	}
	return token
}

func (s *UnifiedServer) updateActiveTokensGauge() {
	active := s.tokens.ListActive()
	s.metrics.ActiveTokens.Set(float64(len(active)))
}

// --- Helpers ---

func validateAction(action model.Action) error {
	switch action.Tool {
	case "shell.exec":
		if len(action.Argv) == 0 {
			return errors.New("argv required")
		}
	case "fs.read", "fs.write", "fs.delete":
		if action.Path == "" {
			return errors.New("path required")
		}
	case "net.fetch":
		if strings.TrimSpace(action.URL) == "" {
			return errors.New("url required")
		}
	case "git.commit":
		if strings.TrimSpace(action.CommitMessage) == "" {
			return errors.New("commit_message required")
		}
	case "git.push":
		// Branch is optional (defaults to HEAD)
	case "git.pr":
		if strings.TrimSpace(action.PRTitle) == "" {
			return errors.New("pr_title required")
		}
	default:
		return errors.New("unknown tool")
	}
	return nil
}

func shouldTokenOverride(decision string, risk string) bool {
	return decision == "ASK" && risk != "BLOCKED"
}

func normalizeApprovalMode(mode string) string {
	switch strings.TrimSpace(mode) {
	case "one_shot", model.ApprovalModeOneShotRunNow:
		return model.ApprovalModeOneShotRunNow
	case "scoped", model.ApprovalModeScopedGrantOnly:
		return model.ApprovalModeScopedGrantOnly
	default:
		return ""
	}
}

func sanitizeAction(action model.Action) model.Action {
	action.DataB64 = ""
	action.BodyB64 = ""
	action.Headers = nil
	if action.Tool == "net.fetch" && action.URL != "" {
		if parsed, err := url.Parse(strings.TrimSpace(action.URL)); err == nil {
			action.URL = parsed.Hostname()
		} else {
			action.URL = ""
		}
	}
	return action
}

func sanitizeExecResult(action model.Action, result map[string]any) map[string]any {
	if action.Tool != "net.fetch" {
		return result
	}
	safe := map[string]any{}
	if parsed, err := url.Parse(strings.TrimSpace(action.URL)); err == nil {
		if host := parsed.Hostname(); host != "" {
			safe["host"] = host
		}
	}
	if method := strings.ToUpper(strings.TrimSpace(action.Method)); method != "" {
		safe["method"] = method
	}
	for _, key := range []string{"status_code", "bytes", "truncated", "duration_ms", "error"} {
		if v, ok := result[key]; ok {
			safe[key] = v
		}
	}
	return safe
}

func approvalEnvelopeScope(action model.Action) (model.Scope, bool) {
	switch action.Tool {
	case "shell.exec":
		if len(action.Argv) == 0 {
			return model.Scope{}, false
		}
		return model.Scope{Tool: "shell.exec", CmdAllowlist: []string{action.Argv[0]}}, true
	case "fs.read", "fs.write", "fs.delete":
		path := strings.TrimSpace(action.Path)
		if path == "" {
			return model.Scope{}, false
		}
		return model.Scope{Tool: action.Tool, Paths: []string{path}}, true
	case "net.fetch":
		parsed, err := url.Parse(strings.TrimSpace(action.URL))
		if err != nil || parsed.Hostname() == "" {
			return model.Scope{}, false
		}
		method := strings.ToUpper(strings.TrimSpace(action.Method))
		if method == "" {
			method = "GET"
		}
		return model.Scope{
			Tool:    "net.fetch",
			Domains: []string{strings.ToLower(parsed.Hostname())},
			Methods: []string{method},
		}, true
	case "git.commit", "git.push", "git.pr":
		return model.Scope{Tool: action.Tool}, true
	default:
		return model.Scope{}, false
	}
}

func scopeHashOrEmpty(scope *model.Scope) string {
	if scope == nil {
		return ""
	}
	return tokens.ScopeHash(*scope)
}

func tokenFromRequest(r *http.Request) string {
	if v := r.Header.Get("X-GK-Token"); v != "" {
		return v
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return ""
}

func toolLabel(tool string) string {
	switch {
	case strings.HasPrefix(tool, "shell"):
		return "shell"
	case strings.HasPrefix(tool, "fs."):
		return "fs"
	case strings.HasPrefix(tool, "net"):
		return "net"
	case strings.HasPrefix(tool, "git."):
		return "git"
	default:
		return "other"
	}
}

func fsOp(tool string) string {
	switch tool {
	case "fs.read":
		return "read"
	case "fs.write":
		return "write"
	case "fs.delete":
		return "delete"
	default:
		return ""
	}
}

func normalizeFolded(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{})
	for _, value := range values {
		trimmed := strings.ToLower(strings.TrimSpace(value))
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func dedupeNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{})
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func intersectFolded(left []string, right []string) []string {
	if len(left) == 0 || len(right) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(left))
	for _, value := range left {
		set[strings.ToLower(strings.TrimSpace(value))] = struct{}{}
	}
	out := []string{}
	for _, value := range right {
		needle := strings.ToLower(strings.TrimSpace(value))
		if needle == "" {
			continue
		}
		if _, ok := set[needle]; ok {
			out = append(out, needle)
		}
	}
	return normalizeFolded(out)
}

func filterHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string]string)
	for k, v := range headers {
		switch strings.ToLower(k) {
		case "accept", "content-type":
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func netFetchPolicyHash(domains []string, methods []string, cidrs []string) string {
	d := normalizedList(domains)
	m := normalizedList(methods)
	c := normalizedList(cidrs)
	payload := strings.Join([]string{
		"domains=" + strings.Join(d, ","),
		"methods=" + strings.Join(m, ","),
		"cidrs=" + strings.Join(c, ","),
	}, ";")
	sum := sha256.Sum256([]byte(payload))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func normalizedList(values []string) []string {
	out := []string{}
	seen := make(map[string]struct{})
	for _, value := range values {
		trimmed := strings.ToLower(strings.TrimSpace(value))
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":  reason,
		"reason": reason,
	})
}
