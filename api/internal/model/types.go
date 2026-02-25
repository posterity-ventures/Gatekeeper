package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

type Action struct {
	Tool      string            `json:"tool"`
	Argv      []string          `json:"argv"`
	Path      string            `json:"path"`
	DataB64   string            `json:"data_b64"`
	URL       string            `json:"url,omitempty"`
	Method    string            `json:"method,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	BodyB64   string            `json:"body_b64,omitempty"`
	SessionID string            `json:"session_id"`
	AgentID   string            `json:"agent_id"`
	// Git operation fields
	CommitMessage string   `json:"commit_message,omitempty"`
	Branch        string   `json:"branch,omitempty"`
	Files         []string `json:"files,omitempty"`
	PRTitle       string   `json:"pr_title,omitempty"`
	PRBody        string   `json:"pr_body,omitempty"`
	PRBase        string   `json:"pr_base,omitempty"`
}

func NormalizeAction(a Action) Action {
	if a.Argv == nil {
		a.Argv = []string{}
	}
	a.Tool = strings.TrimSpace(a.Tool)
	a.Path = strings.TrimSpace(a.Path)
	a.URL = strings.TrimSpace(a.URL)
	if a.Method == "" && a.Tool == "net.fetch" {
		a.Method = "GET"
	} else if a.Method != "" {
		a.Method = strings.ToUpper(strings.TrimSpace(a.Method))
	}
	a.SessionID = strings.TrimSpace(a.SessionID)
	a.AgentID = strings.TrimSpace(a.AgentID)
	a.CommitMessage = strings.TrimSpace(a.CommitMessage)
	a.Branch = strings.TrimSpace(a.Branch)
	a.PRTitle = strings.TrimSpace(a.PRTitle)
	a.PRBody = strings.TrimSpace(a.PRBody)
	a.PRBase = strings.TrimSpace(a.PRBase)
	return a
}

func ActionHash(a Action) (string, error) {
	normalized := NormalizeAction(a)
	b, err := json.Marshal(normalized)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
)

const (
	ApprovalModeOneShotRunNow   = "one_shot_run_now"
	ApprovalModeScopedGrantOnly = "scoped_grant_only"
)

type Approval struct {
	ID                 string         `json:"id"`
	Action             Action         `json:"action"`
	ActionHash         string         `json:"action_hash"`
	Origin             string         `json:"origin,omitempty"`
	Risk               string         `json:"risk"`
	Reason             string         `json:"reason,omitempty"`
	RuleHits           []string       `json:"rule_hits"`
	Status             ApprovalStatus `json:"status"`
	AskedAt            time.Time      `json:"asked_at"`
	DecidedAt          *time.Time     `json:"decided_at,omitempty"`
	Decision           string         `json:"decision,omitempty"`
	ApprovalMode       string         `json:"approval_mode,omitempty"`
	ExecutedOnApproval bool           `json:"executed_on_approval,omitempty"`
	TokenConsumed      bool           `json:"token_consumed,omitempty"`
	Mode               string         `json:"mode,omitempty"`
	TokenID            string         `json:"token_id,omitempty"`
}

type Scope struct {
	Tool             string   `json:"tool"`
	Paths            []string `json:"paths,omitempty"`
	Domains          []string `json:"domains,omitempty"`
	Methods          []string `json:"methods,omitempty"`
	MaxBodyBytes     int      `json:"max_body_bytes,omitempty"`
	MaxResponseBytes int      `json:"max_response_bytes,omitempty"`
	CmdAllowlist     []string `json:"cmd_allowlist,omitempty"`
}

type Token struct {
	TokenID         string    `json:"token_id"`
	JTI             string    `json:"jti,omitempty"`
	Nonce           string    `json:"nonce,omitempty"`
	SessionID       string    `json:"session_id"`
	AgentID         string    `json:"agent_id"`
	Mode            string    `json:"mode"`
	ActionHash      string    `json:"action_hash,omitempty"`
	Scope           *Scope    `json:"scope,omitempty"`
	ParentScopeHash string    `json:"parent_scope_hash,omitempty"`
	TTLSeconds      int       `json:"ttl_seconds"`
	UsesRemaining   int       `json:"uses_remaining"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"-"`
	ApprovalID      string    `json:"approval_id,omitempty"`
}
