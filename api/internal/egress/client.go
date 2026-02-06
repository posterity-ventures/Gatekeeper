package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gatekeeper/api/internal/model"
)

const egressAuthHeader = "X-Gatekeeper-Egress-Token"

type Client struct {
	baseURL          string
	http             *http.Client
	secret           string
	maxResponseBytes int
}

type PolicyGuard struct {
	Domains    []string
	Methods    []string
	CIDRs      []string
	PolicyHash string
}

type Error struct {
	StatusCode int
	Message    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("egress rejected (%d): %s", e.StatusCode, e.Message)
}

type FetchRequest struct {
	URL              string            `json:"url"`
	Method           string            `json:"method"`
	Headers          map[string]string `json:"headers,omitempty"`
	BodyB64          string            `json:"body_b64,omitempty"`
	MaxResponseBytes int               `json:"max_response_bytes,omitempty"`
	TimeoutMs        int               `json:"timeout_ms,omitempty"`
	AllowedDomains   []string          `json:"allowed_domains,omitempty"`
	AllowedMethods   []string          `json:"allowed_methods,omitempty"`
	AllowedCIDRs     []string          `json:"allowed_cidrs,omitempty"`
	PolicyHash       string            `json:"policy_hash,omitempty"`
}

type FetchResponse struct {
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type,omitempty"`
	BodyB64     string `json:"body_b64,omitempty"`
	Bytes       int    `json:"bytes"`
	Truncated   bool   `json:"truncated"`
	DurationMs  int64  `json:"duration_ms"`
	Error       string `json:"error,omitempty"`
}

func NewClient(baseURL, secret string, timeout time.Duration, maxResponseBytes int) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		http: &http.Client{
			Timeout: timeout,
		},
		maxResponseBytes: maxResponseBytes,
	}
}

func (c *Client) Fetch(action model.Action, scope *model.Scope, guard PolicyGuard) (*FetchResponse, error) {
	maxResp := c.maxResponseBytes
	domains := normalizeFolded(guard.Domains)
	methods := normalizeFolded(guard.Methods)
	cidrs := dedupeNonEmpty(guard.CIDRs)
	if scope != nil && scope.MaxResponseBytes > 0 {
		if maxResp == 0 || scope.MaxResponseBytes < maxResp {
			maxResp = scope.MaxResponseBytes
		}
		if len(scope.Domains) > 0 {
			domains = intersectFolded(domains, scope.Domains)
		}
		if len(scope.Methods) > 0 {
			methods = intersectFolded(methods, scope.Methods)
		}
		if len(scope.Methods) == 0 || len(scope.Domains) == 0 {
			return nil, &Error{StatusCode: http.StatusForbidden, Message: "egress_denied"}
		}
	}
	if len(domains) == 0 || len(methods) == 0 {
		return nil, &Error{StatusCode: http.StatusForbidden, Message: "egress_denied"}
	}
	reqBody := FetchRequest{
		URL:              strings.TrimSpace(action.URL),
		Method:           strings.ToUpper(strings.TrimSpace(action.Method)),
		Headers:          filterHeaders(action.Headers),
		BodyB64:          strings.TrimSpace(action.BodyB64),
		MaxResponseBytes: maxResp,
		TimeoutMs:        int(c.http.Timeout.Milliseconds()),
		AllowedDomains:   domains,
		AllowedMethods:   methods,
		AllowedCIDRs:     cidrs,
		PolicyHash:       strings.TrimSpace(guard.PolicyHash),
	}
	resp := &FetchResponse{}
	if err := c.postJSON(context.Background(), "/v1/fetch", reqBody, resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, &Error{StatusCode: http.StatusBadGateway, Message: resp.Error}
	}
	return resp, nil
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

func (c *Client) postJSON(ctx context.Context, path string, body any, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewBuffer(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.secret != "" {
		req.Header.Set(egressAuthHeader, c.secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		} else {
			var payload struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(body, &payload); err == nil && payload.Error != "" {
				msg = payload.Error
			}
		}
		return &Error{StatusCode: resp.StatusCode, Message: msg}
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return err
	}
	return nil
}
