package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"gatekeeper/api/internal/model"
)

type workspaceFileRequest struct {
	Path       string  `json:"path"`
	Content    *string `json:"content"`
	ContentB64 *string `json:"content_b64"`
	SessionID  string  `json:"session_id"`
	AgentID    string  `json:"agent_id"`
}

func (s *Server) handleWorkspaceFiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.handleWorkspaceWrite(w, r)
	case http.MethodGet:
		s.handleWorkspaceRead(w, r)
	case http.MethodDelete:
		s.handleWorkspaceDelete(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleWorkspaceWrite(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBytes)
	var req workspaceFileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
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

	path := strings.TrimSpace(req.Path)
	if path == "" {
		writeJSONError(w, http.StatusBadRequest, "path_required")
		return
	}

	if req.Content == nil && req.ContentB64 == nil {
		writeJSONError(w, http.StatusBadRequest, "content_required")
		return
	}
	dataB64 := ""
	if req.ContentB64 != nil {
		dataB64 = strings.TrimSpace(*req.ContentB64)
	}
	if req.Content != nil && req.ContentB64 == nil {
		dataB64 = base64.StdEncoding.EncodeToString([]byte(*req.Content))
	}

	action := model.NormalizeAction(model.Action{
		Tool:      "fs.write",
		Path:      path,
		DataB64:   dataB64,
		SessionID: strings.TrimSpace(req.SessionID),
		AgentID:   strings.TrimSpace(req.AgentID),
	})

	s.processWorkspaceAction(w, r, action)
}

func (s *Server) handleWorkspaceRead(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSpace(r.URL.Query().Get("path"))
	if path == "" {
		writeJSONError(w, http.StatusBadRequest, "path_required")
		return
	}
	action := model.NormalizeAction(model.Action{
		Tool:      "fs.read",
		Path:      path,
		SessionID: strings.TrimSpace(r.URL.Query().Get("session_id")),
		AgentID:   strings.TrimSpace(r.URL.Query().Get("agent_id")),
	})
	s.processWorkspaceAction(w, r, action)
}

func (s *Server) handleWorkspaceDelete(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSpace(r.URL.Query().Get("path"))
	if path == "" {
		writeJSONError(w, http.StatusBadRequest, "path_required")
		return
	}
	action := model.NormalizeAction(model.Action{
		Tool:      "fs.delete",
		Path:      path,
		SessionID: strings.TrimSpace(r.URL.Query().Get("session_id")),
		AgentID:   strings.TrimSpace(r.URL.Query().Get("agent_id")),
	})
	s.processWorkspaceAction(w, r, action)
}

func (s *Server) processWorkspaceAction(w http.ResponseWriter, r *http.Request, action model.Action) {
	if err := validateAction(action); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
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

	startEval := time.Now()
	result := s.getEngine().Evaluate(action)
	s.metrics.PolicyEvalSeconds.Observe(time.Since(startEval).Seconds())

	decision := result.Decision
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
			s.updateActiveTokensGauge()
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
	decisionEvent := map[string]any{
		"action_hash":   actionHash,
		"decision":      decision,
		"risk":          result.Risk,
		"rule_hits":     result.RuleHits,
		"reason":        result.Reason,
		"token_present": tokenPresent,
		"token_used":    tokenUsed,
	}
	if tokenUsed {
		decisionEvent["token_id"] = tokenID
	}
	s.emit("decision_made", decisionEvent)

	if decision != "ALLOW" {
		status := "denied"
		if decision == "ASK" && shouldTokenOverride(result.Decision, result.Risk) {
			status = "approval_required"
		}
		writeJSON(w, map[string]any{
			"status":      status,
			"decision":    decision,
			"risk":        result.Risk,
			"reason":      result.Reason,
			"rule_hits":   result.RuleHits,
			"action_hash": actionHash,
		})
		return
	}

	var scope *model.Scope
	if usedToken != nil {
		scope = usedToken.Scope
	}
	execResult, runnerRejected, err := s.executeAction(action, result.AllowedArgv0, scope)
	s.emit("execution_result", map[string]any{
		"action_hash": actionHash,
		"result":      sanitizeExecResult(action, execResult),
	})
	if err != nil {
		status := http.StatusInternalServerError
		if runnerRejected {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}

	writeJSON(w, map[string]any{
		"status":      "success",
		"decision":    decision,
		"risk":        result.Risk,
		"reason":      result.Reason,
		"rule_hits":   result.RuleHits,
		"action_hash": actionHash,
		"result":      execResult,
	})
}
