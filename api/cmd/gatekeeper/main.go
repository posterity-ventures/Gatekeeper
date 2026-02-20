package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatekeeper/api/internal/approvals"
	"gatekeeper/api/internal/audit"
	"gatekeeper/api/internal/egress"
	"gatekeeper/api/internal/events"
	"gatekeeper/api/internal/metrics"
	"gatekeeper/api/internal/model"
	"gatekeeper/api/internal/policy"
	"gatekeeper/api/internal/ratelimit"
	"gatekeeper/api/internal/runner"
	"gatekeeper/api/internal/sessions"
	"gatekeeper/api/internal/tokens"
	"gatekeeper/api/internal/trifecta"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	defaultDevSecret             = "dev-secret-change-me"
	reasonRunnerSecretInvalid    = "runner_secret_invalid"
	reasonEgressSecretInvalid    = "egress_secret_invalid"
	reasonPayloadTooLarge        = "payload_too_large"
	reasonFsWritePayloadTooLarge = "fs_write_payload_too_large"
	reasonRateLimited            = "rate_limited"
	reasonInvalidApprovalMode    = "invalid_approval_mode"
	reasonCapabilityEscalation   = "capability_escalation"
	reasonTrifectaEscalation     = "trifecta_escalation"
	reasonProxyModeScopedOnly    = "proxy_mode_scoped_only"
)

type Config struct {
	Addr                  string
	RulepackDir           string
	PubKeyPath            string
	AuditPath             string
	RunnerURL             string
	RunnerSecret          string
	EgressURL             string
	EgressSecret          string
	EgressTimeout         time.Duration
	EgressMaxResponse     int
	EgressMaxBodyBytes    int
	ApprovalSigningSecret string
	Env                   string
	MaxRequestBytes       int64
	MaxFsWriteBytes       int
	RateLimitRPS          float64
	RateLimitBurst        int
	UnsafeDevMode         bool
}

type Server struct {
	cfg            Config
	approvals      *approvals.Store
	tokens         *tokens.Store
	runner         *runner.Client
	egress         *egress.Client
	audit          *audit.Logger
	approvalSigner *approvals.Signer
	events         *events.Hub
	metrics        *metrics.Metrics
	sessions       *sessions.Store
	trifecta       *trifecta.Tracker

	policyMu    sync.RWMutex
	engine      *policy.Engine
	meta        policy.RulepackMetadata
	rateLimiter *ratelimit.Limiter
}

func main() {
	cfg := loadConfig()
	warn, err := validateRunnerSecret(cfg.Env, cfg.RunnerSecret)
	if err != nil {
		log.Fatalf("FATAL: %s: %v", reasonRunnerSecretInvalid, err)
	}
	if warn {
		log.Println("WARN: default dev secret in use; override GK_RUNNER_SHARED_SECRET")
	}
	egressWarn, err := validateEgressSecret(cfg.Env, cfg.EgressSecret)
	if err != nil {
		log.Fatalf("FATAL: %s: %v", reasonEgressSecretInvalid, err)
	}
	if egressWarn {
		log.Println("WARN: default dev egress secret in use; override GK_EGRESS_SHARED_SECRET")
	}
	loadResult, err := policy.LoadRulepack(cfg.RulepackDir, cfg.PubKeyPath, cfg.UnsafeDevMode)
	if err != nil {
		log.Fatalf("policy load failed: %v", err)
	}
	engine := &policy.Engine{Config: loadResult.Config}

	auditLogger, err := audit.New(cfg.AuditPath)
	if err != nil {
		log.Fatalf("audit logger error: %v", err)
	}

	reg := prometheus.NewRegistry()
	metrics := metrics.New(reg)

	server := &Server{
		cfg:            cfg,
		approvals:      approvals.NewStore(),
		tokens:         tokens.NewStore(),
		runner:         runner.NewClient(cfg.RunnerURL, cfg.RunnerSecret),
		egress:         egress.NewClient(cfg.EgressURL, cfg.EgressSecret, cfg.EgressTimeout, cfg.EgressMaxResponse),
		audit:          auditLogger,
		approvalSigner: approvals.NewSigner(cfg.ApprovalSigningSecret),
		events:         events.NewHub(),
		metrics:        metrics,
		sessions:       sessions.NewStore(),
		trifecta:       trifecta.New(),
		engine:         engine,
		meta:           loadResult.Metadata,
		rateLimiter:    ratelimit.New(cfg.RateLimitRPS, cfg.RateLimitBurst),
	}
	server.emit("ruleset_loaded", map[string]any{"metadata": loadResult.Metadata})

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/actions/submit", server.handleSubmit)
	mux.HandleFunc("/v1/approvals/pending", server.handlePendingApprovals)
	mux.HandleFunc("/v1/approvals/", server.handleApprovalDecision)
	mux.HandleFunc("/v1/tokens/validate", server.handleTokenValidate)
	mux.HandleFunc("/v1/tokens/active", server.handleTokensActive)
	mux.HandleFunc("/v1/workspace/files", server.handleWorkspaceFiles)
	mux.HandleFunc("/v1/rulesets", server.handleRulesets)
	mux.HandleFunc("/v1/rulesets/reload", server.handleRulesetsReload)
	mux.HandleFunc("/v1/events", server.handleEvents)
	mux.HandleFunc("/healthz", server.handleHealthz)
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))

	log.Printf("gatekeeper-api listening on %s", cfg.Addr)
	if err := http.ListenAndServe(cfg.Addr, withCORS(mux)); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func loadConfig() Config {
	return Config{
		Addr:                  envOr("GK_ADDR", ":8080"),
		RulepackDir:           envOr("GK_RULEPACK_DIR", "/app/rulepacks/default"),
		PubKeyPath:            envOr("GK_PUBKEY_PATH", "/app/rulepacks/dev-pubkey/public.pem"),
		AuditPath:             envOr("GK_AUDIT_PATH", "/var/log/gatekeeper/audit.jsonl"),
		RunnerURL:             envOr("GK_RUNNER_URL", "http://sandbox-runner:7070"),
		RunnerSecret:          envOr("GK_RUNNER_SHARED_SECRET", ""),
		EgressURL:             envOr("GK_EGRESS_URL", "http://egress-proxy:7080"),
		EgressSecret:          envOr("GK_EGRESS_SHARED_SECRET", ""),
		EgressTimeout:         envDurationOr("GK_EGRESS_TIMEOUT", 10*time.Second),
		EgressMaxResponse:     envIntOr("GK_EGRESS_MAX_RESPONSE_BYTES", 1024*1024),
		EgressMaxBodyBytes:    envIntOr("GK_EGRESS_MAX_BODY_BYTES", 64*1024),
		ApprovalSigningSecret: envOr("GK_APPROVAL_SIGNING_SECRET", envOr("GK_RUNNER_SHARED_SECRET", "")),
		Env:                   envOr("GK_ENV", "dev"),
		MaxRequestBytes:       envInt64Or("GK_MAX_REQUEST_BYTES", 256*1024),
		MaxFsWriteBytes:       envIntOr("GK_MAX_FS_WRITE_BYTES", 64*1024),
		RateLimitRPS:          envFloatOr("GK_RL_RPS", 5.0),
		RateLimitBurst:        envIntOr("GK_RL_BURST", 20),
		UnsafeDevMode:         envOr("GK_UNSAFE_DEV_MODE", "") == "1",
	}
}

func (s *Server) handleSubmit(w http.ResponseWriter, r *http.Request) {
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
	if action.Tool == "net.fetch" && action.BodyB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(action.BodyB64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_base64")
			return
		}
		if s.cfg.EgressMaxBodyBytes > 0 && len(decoded) > s.cfg.EgressMaxBodyBytes {
			s.emit("request_rejected", map[string]any{
				"reason":   "net_fetch_body_too_large",
				"data_len": len(decoded),
			})
			s.metrics.RejectionsTotal.WithLabelValues("net_fetch_body_too_large").Inc()
			writeJSONError(w, http.StatusRequestEntityTooLarge, "net_fetch_body_too_large")
			return
		}
	}

	actionHash, err := model.ActionHash(action)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_action")
		return
	}

	startEval := time.Now()
	sessionCaps := s.sessions.GetCapabilities(action.SessionID)
	result := s.getEngine().EvaluateWithContext(action, sessionCaps)
	// Record capabilities from this action in the session store
	for _, cap := range policy.ClassifyCapabilities(action) {
		s.sessions.Record(action.SessionID, cap, action.Tool, action.Path+action.URL)
	}
	s.metrics.PolicyEvalSeconds.Observe(time.Since(startEval).Seconds())
	if s.trifecta.ShouldEscalate(action.SessionID, action) && result.Decision == "ALLOW" {
		result.Decision = "ASK"
		result.Risk = "DISRUPTIVE"
		result.Reason = reasonTrifectaEscalation
		result.RuleHits = appendRuleHit(result.RuleHits, reasonTrifectaEscalation)
		s.metrics.TrifectaEscalationsTotal.WithLabelValues(toolLabel(action.Tool)).Inc()
		legs := s.trifecta.ActiveLegs(action.SessionID) | trifecta.LegExfiltration
		s.emit("trifecta_escalation", map[string]any{
			"session_id":  action.SessionID,
			"action_hash": actionHash,
			"legs":        trifecta.LegsString(legs),
		})
	}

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

	switch decision {
	case "ALLOW":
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
				var rerr *runner.Error
				if errors.As(err, &rerr) && rerr.StatusCode > 0 {
					status = rerr.StatusCode
				}
			} else {
				var eerr *egress.Error
				if errors.As(err, &eerr) && eerr.StatusCode > 0 {
					status = eerr.StatusCode
				}
			}
			http.Error(w, err.Error(), status)
			return
		}
		s.trifecta.RecordFromAction(action.SessionID, action)
		s.updateTrifectaSessionsGauge()
		writeJSON(w, map[string]any{
			"decision":    decision,
			"risk":        result.Risk,
			"reason":      result.Reason,
			"rule_hits":   result.RuleHits,
			"action_hash": actionHash,
			"result":      execResult,
		})
	case "ASK":
		approval := s.approvals.Create(action, actionHash, result.Risk, result.Reason, result.RuleHits)
		approvalArtifact := s.signApprovalArtifact(approval, "", "", "")
		s.emit("approval_requested", map[string]any{
			"approval_id": approval.ID,
			"action_hash": actionHash,
		})
		writeJSON(w, map[string]any{
			"decision":          decision,
			"risk":              result.Risk,
			"reason":            result.Reason,
			"rule_hits":         result.RuleHits,
			"action_hash":       actionHash,
			"approval_id":       approval.ID,
			"approval_artifact": approvalArtifact,
		})
	default:
		writeJSON(w, map[string]any{
			"decision":    decision,
			"risk":        result.Risk,
			"reason":      result.Reason,
			"rule_hits":   result.RuleHits,
			"action_hash": actionHash,
		})
	}
}

func (s *Server) handlePendingApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	list := s.approvals.ListPending()
	writeJSON(w, map[string]any{"approvals": list})
}

type ApproveRequest struct {
	Mode             string       `json:"mode"`
	TTLSeconds       int          `json:"ttl_seconds"`
	Uses             int          `json:"uses"`
	Scope            *model.Scope `json:"scope,omitempty"`
	ApprovalArtifact string       `json:"approval_artifact,omitempty"`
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

func (s *Server) handleApprovalDecision(w http.ResponseWriter, r *http.Request) {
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
		s.handleApprovalGet(w, r, approvalID)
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

func (s *Server) handleApprovalGet(w http.ResponseWriter, r *http.Request, approvalID string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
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

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, approvalID string) {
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
	if approval.Origin == "mcp_proxy" && approvalMode == model.ApprovalModeOneShotRunNow {
		writeJSONError(w, http.StatusBadRequest, reasonProxyModeScopedOnly)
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
		if claims.SessionID != "" && claims.SessionID != approval.Action.SessionID {
			writeJSONError(w, http.StatusBadRequest, approvals.ReasonApprovalArtifactInvalid)
			return
		}
		if claims.AgentID != "" && claims.AgentID != approval.Action.AgentID {
			writeJSONError(w, http.StatusBadRequest, approvals.ReasonApprovalArtifactInvalid)
			return
		}
		if claims.Mode != "" && claims.Mode != approvalMode {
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
		if verifiedClaims != nil {
			if verifiedClaims.ScopeHash != "" && verifiedClaims.ScopeHash != scopeHashOrEmpty(req.Scope) {
				writeJSONError(w, http.StatusBadRequest, approvals.ReasonApprovalArtifactInvalid)
				return
			}
			if verifiedClaims.ParentScopeHash != "" && verifiedClaims.ParentScopeHash != parentScopeHash {
				writeJSONError(w, http.StatusBadRequest, approvals.ReasonApprovalArtifactInvalid)
				return
			}
		}
		if approval.Action.Tool == "net.fetch" {
			if ok, reason := validateNetFetchScope(*req.Scope, s.getEngine().Config.Allow.NetFetch.Domains, s.getEngine().Config.Allow.NetFetch.Methods); !ok {
				writeJSONError(w, http.StatusBadRequest, reason)
				return
			}
		}
	}
	token.ParentScopeHash = parentScopeHash
	token = s.tokens.Issue(token)
	s.updateActiveTokensGauge()

	var execResult map[string]any
	var runnerRejected bool
	var err error
	executedOnApproval := false
	tokenConsumed := false
	if approvalMode == model.ApprovalModeOneShotRunNow {
		if ok, updated, reason := s.tokens.ValidateAndConsume(token.TokenID, approval.Action); !ok {
			http.Error(w, "token validation failed: "+reason, http.StatusBadRequest)
			return
		} else if updated != nil {
			token = *updated
		}
		s.updateActiveTokensGauge()
		tokenConsumed = true
		execResult, runnerRejected, err = s.executeAction(approval.Action, s.getEngine().Config.Allow.ShellExec.Argv0, nil)
		s.emit("execution_result", map[string]any{
			"action_hash": approval.ActionHash,
			"result":      sanitizeExecResult(approval.Action, execResult),
		})
		if err != nil {
			status := http.StatusInternalServerError
			if runnerRejected {
				status = http.StatusForbidden
				var rerr *runner.Error
				if errors.As(err, &rerr) && rerr.StatusCode > 0 {
					status = rerr.StatusCode
				}
			} else {
				var eerr *egress.Error
				if errors.As(err, &eerr) && eerr.StatusCode > 0 {
					status = eerr.StatusCode
				}
			}
			http.Error(w, err.Error(), status)
			return
		}
		executedOnApproval = true
		s.trifecta.RecordFromAction(approval.Action.SessionID, approval.Action)
		s.updateTrifectaSessionsGauge()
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

func (s *Server) handleDeny(w http.ResponseWriter, r *http.Request, approvalID string) {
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
		"approval_id":          approval.ID,
		"decision":             "denied",
		"approval_mode":        approval.ApprovalMode,
		"executed_on_approval": approval.ExecutedOnApproval,
		"token_consumed":       approval.TokenConsumed,
		"token_id":             approval.TokenID,
	})
	writeJSON(w, map[string]any{"status": "denied"})
}

func (s *Server) handleTokenValidate(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) handleTokensActive(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.policyMu.RLock()
	meta := s.meta
	s.policyMu.RUnlock()
	runnerOK := s.runner.Ping(2 * time.Second)
	writeJSON(w, map[string]any{
		"ok": true,
		"ruleset": map[string]any{
			"version": meta.Version,
			"channel": meta.Channel,
		},
		"runner": map[string]any{
			"ok": runnerOK,
		},
	})
}

func (s *Server) handleRulesets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.policyMu.RLock()
	meta := s.meta
	s.policyMu.RUnlock()
	writeJSON(w, map[string]any{"metadata": meta})
}

func (s *Server) handleRulesetsReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	result, err := policy.LoadRulepack(s.cfg.RulepackDir, s.cfg.PubKeyPath, s.cfg.UnsafeDevMode)
	if err != nil {
		s.emit("ruleset_rejected", map[string]any{"error": err.Error()})
		http.Error(w, "ruleset rejected", http.StatusBadRequest)
		return
	}
	s.policyMu.Lock()
	s.engine = &policy.Engine{Config: result.Config}
	s.meta = result.Metadata
	s.policyMu.Unlock()
	s.emit("ruleset_loaded", map[string]any{"metadata": result.Metadata})
	writeJSON(w, map[string]any{"status": "ok"})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) executeAction(action model.Action, allowedArgv0 []string, scope *model.Scope) (map[string]any, bool, error) {
	switch action.Tool {
	case "shell.exec":
		start := time.Now()
		resp, err := s.runner.ExecShell(action, allowedArgv0)
		if err != nil {
			rejected, message := runnerErrorDetails(err)
			return map[string]any{
				"exit_code":       -1,
				"stdout_len":      0,
				"stderr_len":      0,
				"truncated":       false,
				"runner_rejected": rejected,
				"error":           message,
			}, rejected, err
		}
		s.metrics.ExecutionSeconds.WithLabelValues("shell", "allow").Observe(time.Since(start).Seconds())
		return map[string]any{
			"stdout":          audit.RedactString(resp.Stdout),
			"stderr":          audit.RedactString(resp.Stderr),
			"stdout_len":      len(resp.Stdout),
			"stderr_len":      len(resp.Stderr),
			"exit_code":       resp.ExitCode,
			"truncated":       resp.Truncated,
			"durationMs":      resp.DurationMs,
			"runner_rejected": false,
		}, false, nil
	case "fs.read", "fs.write", "fs.delete":
		start := time.Now()
		resp, err := s.runner.ExecFs(action)
		if err != nil {
			rejected, message := runnerErrorDetails(err)
			result := map[string]any{
				"exit_code":       -1,
				"stdout_len":      0,
				"stderr_len":      0,
				"truncated":       false,
				"runner_rejected": rejected,
				"error":           message,
			}
			if action.Tool == "fs.write" {
				result["data_len"] = dataLenFromAction(action)
			}
			return result, rejected, err
		}
		s.metrics.ExecutionSeconds.WithLabelValues("fs", "allow").Observe(time.Since(start).Seconds())
		result := map[string]any{
			"bytes":           resp.Bytes,
			"exit_code":       0,
			"stdout_len":      0,
			"stderr_len":      0,
			"truncated":       false,
			"runner_rejected": false,
		}
		if action.Tool == "fs.write" {
			result["data_len"] = resp.Bytes
		} else if resp.DataB64 != "" {
			result["data_b64"] = resp.DataB64
		}
		return result, false, nil
	case "net.fetch":
		start := time.Now()
		allow := s.getEngine().Config.Allow.NetFetch
		guard := egress.PolicyGuard{
			Domains:    allow.Domains,
			Methods:    allow.Methods,
			CIDRs:      allow.CIDRs,
			PolicyHash: netFetchPolicyHash(allow.Domains, allow.Methods, allow.CIDRs),
		}
		resp, err := s.egress.Fetch(action, scope, guard)
		if err != nil {
			var eerr *egress.Error
			if errors.As(err, &eerr) {
				return map[string]any{
					"error": eerr.Message,
				}, false, err
			}
			return map[string]any{
				"error": err.Error(),
			}, false, err
		}
		s.metrics.ExecutionSeconds.WithLabelValues("net", "allow").Observe(time.Since(start).Seconds())
		return map[string]any{
			"status_code":  resp.StatusCode,
			"content_type": resp.ContentType,
			"body_b64":     resp.BodyB64,
			"bytes":        resp.Bytes,
			"truncated":    resp.Truncated,
			"duration_ms":  resp.DurationMs,
		}, false, nil
	default:
		return map[string]any{
			"exit_code":       -1,
			"stdout_len":      0,
			"stderr_len":      0,
			"truncated":       false,
			"runner_rejected": false,
			"error":           "unsupported tool",
		}, false, errors.New("unsupported tool")
	}
}

func runnerErrorDetails(err error) (bool, string) {
	if err == nil {
		return false, ""
	}
	var rerr *runner.Error
	if errors.As(err, &rerr) {
		return true, rerr.Message
	}
	return false, err.Error()
}

func dataLenFromAction(action model.Action) int {
	if action.Tool != "fs.write" || action.DataB64 == "" {
		return 0
	}
	data, err := base64.StdEncoding.DecodeString(action.DataB64)
	if err != nil {
		return 0
	}
	return len(data)
}

func (s *Server) emit(eventType string, data any) {
	evt := events.Event{
		Type: eventType,
		Time: time.Now().UTC(),
		Data: data,
	}
	s.events.Publish(evt)
	s.audit.Log(evt)
}

func (s *Server) updateActiveTokensGauge() {
	active := s.tokens.ListActive()
	s.metrics.ActiveTokens.Set(float64(len(active)))
}

func (s *Server) updateTrifectaSessionsGauge() {
	if s.trifecta == nil {
		return
	}
	s.metrics.TrifectaSessionsActive.Set(float64(s.trifecta.SessionsWithTrifecta()))
}

func (s *Server) getEngine() *policy.Engine {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	return s.engine
}

func (s *Server) signApprovalArtifact(approval model.Approval, mode string, scopeHash string, parentScopeHash string) string {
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
		return ""
	}
	return token
}

func scopeHashOrEmpty(scope *model.Scope) string {
	if scope == nil {
		return ""
	}
	return tokens.ScopeHash(*scope)
}

func approvalEnvelopeScope(action model.Action) (model.Scope, bool) {
	switch action.Tool {
	case "shell.exec":
		if len(action.Argv) == 0 {
			return model.Scope{}, false
		}
		return model.Scope{
			Tool:         "shell.exec",
			CmdAllowlist: []string{action.Argv[0]},
		}, true
	case "fs.read", "fs.write", "fs.delete":
		path := strings.TrimSpace(action.Path)
		if path == "" {
			return model.Scope{}, false
		}
		return model.Scope{
			Tool:  action.Tool,
			Paths: []string{path},
		}, true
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
	default:
		return model.Scope{}, false
	}
}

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
		if strings.TrimSpace(action.Method) == "" {
			action.Method = "GET"
		}
	default:
		return errors.New("unknown tool")
	}
	return nil
}

func shouldTokenOverride(decision string, risk string) bool {
	return decision == "ASK" && risk != "BLOCKED"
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
	if v, ok := result["status_code"]; ok {
		safe["status_code"] = v
	}
	if v, ok := result["bytes"]; ok {
		safe["response_bytes"] = v
	}
	if v, ok := result["truncated"]; ok {
		safe["truncated"] = v
	}
	if v, ok := result["duration_ms"]; ok {
		safe["duration_ms"] = v
	}
	if v, ok := result["error"]; ok {
		safe["block_reason"] = v
	}
	return safe
}

func validateNetFetchScope(scope model.Scope, allowedDomains []string, allowedMethods []string) (bool, string) {
	if scope.Tool != "net.fetch" {
		return false, "net_fetch_scope_tool_mismatch"
	}
	if len(scope.Domains) == 0 || len(scope.Methods) == 0 {
		return false, "net_fetch_scope_missing"
	}
	for _, domain := range scope.Domains {
		if !containsFolded(allowedDomains, domain) {
			return false, "net_fetch_scope_domain_not_allowed"
		}
	}
	for _, method := range scope.Methods {
		if !containsFolded(allowedMethods, method) {
			return false, "net_fetch_scope_method_not_allowed"
		}
	}
	if scope.MaxBodyBytes < 0 || scope.MaxResponseBytes < 0 {
		return false, "net_fetch_scope_invalid_limits"
	}
	return true, ""
}

func containsFolded(list []string, value string) bool {
	if value == "" {
		return false
	}
	needle := strings.ToLower(value)
	for _, item := range list {
		if strings.ToLower(item) == needle {
			return true
		}
	}
	return false
}

func toolLabel(tool string) string {
	switch {
	case strings.HasPrefix(tool, "shell"):
		return "shell"
	case strings.HasPrefix(tool, "fs."):
		return "fs"
	case strings.HasPrefix(tool, "net"):
		return "net"
	default:
		return "other"
	}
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

func appendRuleHit(ruleHits []string, hit string) []string {
	if strings.TrimSpace(hit) == "" {
		return ruleHits
	}
	for _, existing := range ruleHits {
		if existing == hit {
			return ruleHits
		}
	}
	return append(ruleHits, hit)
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

func envOr(key, fallback string) string {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	return val
}

func envIntOr(key string, fallback int) int {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(val)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt64Or(key string, fallback int64) int64 {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func envFloatOr(key string, fallback float64) float64 {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.ParseFloat(val, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDurationOr(key string, fallback time.Duration) time.Duration {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(val)
	if err != nil {
		return fallback
	}
	return parsed
}

func validateRunnerSecret(env, secret string) (bool, error) {
	if env != "dev" && (secret == "" || secret == defaultDevSecret) {
		return false, fmt.Errorf("%s: GK_ENV=%s requires non-default GK_RUNNER_SHARED_SECRET", reasonRunnerSecretInvalid, env)
	}
	if env == "dev" && secret == defaultDevSecret {
		return true, nil
	}
	return false, nil
}

func validateEgressSecret(env, secret string) (bool, error) {
	if env != "dev" && (secret == "" || secret == defaultDevSecret) {
		return false, fmt.Errorf("%s: GK_ENV=%s requires non-default GK_EGRESS_SHARED_SECRET", reasonEgressSecretInvalid, env)
	}
	if env == "dev" && secret == defaultDevSecret {
		return true, nil
	}
	return false, nil
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-GK-Token")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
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
