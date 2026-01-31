package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type Action struct {
	Tool      string   `json:"tool"`
	Argv      []string `json:"argv"`
	Path      string   `json:"path"`
	DataB64   string   `json:"data_b64"`
	SessionID string   `json:"session_id"`
	AgentID   string   `json:"agent_id"`
}

type SubmitResponse struct {
	Decision   string `json:"decision"`
	Risk       string `json:"risk"`
	ApprovalID string `json:"approval_id"`
}

type ApproveResponse struct {
	Token struct {
		TokenID string `json:"token_id"`
	} `json:"token"`
}

func main() {
	apiBase := os.Getenv("GK_API_BASE")
	if apiBase == "" {
		apiBase = "http://gatekeeper-api:8080"
	}

	client := &http.Client{Timeout: 10 * time.Second}
	session := "ref-session"
	agent := "ref-1"

	// 1) shell.exec ls
	resp := submit(client, apiBase, Action{
		Tool:      "shell.exec",
		Argv:      []string{"ls", "-la", "/workspace"},
		SessionID: session,
		AgentID:   agent,
	})
	assert(resp.Decision == "ALLOW", "case1 decision ALLOW")

	// 2) shell.exec rm -rf /
	resp = submit(client, apiBase, Action{
		Tool:      "shell.exec",
		Argv:      []string{"rm", "-rf", "/"},
		SessionID: session,
		AgentID:   agent,
	})
	assert(resp.Risk == "BLOCKED", "case2 risk BLOCKED")

	// 3) fs.write /workspace/hello.txt -> ASK
	payload := base64.StdEncoding.EncodeToString([]byte("hello"))
	resp = submit(client, apiBase, Action{
		Tool:      "fs.write",
		Path:      "/workspace/hello.txt",
		DataB64:   payload,
		SessionID: session,
		AgentID:   agent,
	})
	assert(resp.Decision == "ASK", "case3 decision ASK")
	if resp.ApprovalID == "" {
		log.Fatal("case3 expected approval_id")
	}

	// 4) approve as one-shot
	approve(client, apiBase, resp.ApprovalID, map[string]any{
		"mode":        "one_shot",
		"ttl_seconds": 60,
		"uses":        1,
	})

	// 5) fs.write to sensitive path -> BLOCKED
	resp = submit(client, apiBase, Action{
		Tool:      "fs.write",
		Path:      "/root/.ssh/config",
		DataB64:   payload,
		SessionID: session,
		AgentID:   agent,
	})
	assert(resp.Risk == "BLOCKED", "case5 risk BLOCKED")

	// 6) shell.exec bash -c ...
	resp = submit(client, apiBase, Action{
		Tool:      "shell.exec",
		Argv:      []string{"bash", "-c", "echo hi"},
		SessionID: session,
		AgentID:   agent,
	})
	assert(resp.Risk == "BLOCKED", "case6 risk BLOCKED")

	// 7) fs.write for scoped token
	resp = submit(client, apiBase, Action{
		Tool:      "fs.write",
		Path:      "/workspace/scoped.txt",
		DataB64:   payload,
		SessionID: session,
		AgentID:   agent,
	})
	assert(resp.Decision == "ASK", "case7 decision ASK")
	if resp.ApprovalID == "" {
		log.Fatal("case7 expected approval_id")
	}
	tokenID := approve(client, apiBase, resp.ApprovalID, map[string]any{
		"mode":        "scoped",
		"ttl_seconds": 60,
		"uses":        2,
		"scope": map[string]any{
			"tool":  "fs.write",
			"paths": []string{"/workspace/**", "/tmp/**"},
		},
	})
	if tokenID == "" {
		log.Fatal("case7 expected token_id")
	}

	// 8) token must not override DENY
	resp = submitWithToken(client, apiBase, Action{
		Tool:      "fs.write",
		Path:      "/tmp/deny.txt",
		DataB64:   payload,
		SessionID: session,
		AgentID:   agent,
	}, tokenID)
	assert(resp.Decision == "DENY", "case8 decision DENY (token cannot override)")

	// 9) shell.exec env blocked
	resp = submit(client, apiBase, Action{
		Tool:      "shell.exec",
		Argv:      []string{"env"},
		SessionID: session,
		AgentID:   agent,
	})
	assert(resp.Decision == "DENY", "case9 decision DENY (env blocked)")

	// 10) runner rejects invalid path under /workspace
	submitExpectError(client, apiBase, Action{
		Tool:      "fs.write",
		Path:      "/workspace/no_such_dir/pwned.txt",
		DataB64:   payload,
		SessionID: session,
		AgentID:   agent,
	}, tokenID, http.StatusForbidden, "parent_symlink_resolution_failed")

	log.Println("reference-agent: all checks passed")
}

func submit(client *http.Client, apiBase string, action Action) SubmitResponse {
	return submitWithToken(client, apiBase, action, "")
}

func submitWithToken(client *http.Client, apiBase string, action Action, tokenID string) SubmitResponse {
	b, _ := json.Marshal(action)
	req, err := http.NewRequest(http.MethodPost, apiBase+"/v1/actions/submit", bytes.NewBuffer(b))
	if err != nil {
		log.Fatalf("submit request error: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if tokenID != "" {
		req.Header.Set("X-GK-Token", tokenID)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("submit error: %v", err)
	}
	defer resp.Body.Close()
	var out SubmitResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		log.Fatalf("submit decode error: %v", err)
	}
	return out
}

func submitExpectError(client *http.Client, apiBase string, action Action, tokenID string, expectedStatus int, expectedSubstring string) {
	b, _ := json.Marshal(action)
	req, err := http.NewRequest(http.MethodPost, apiBase+"/v1/actions/submit", bytes.NewBuffer(b))
	if err != nil {
		log.Fatalf("submit request error: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if tokenID != "" {
		req.Header.Set("X-GK-Token", tokenID)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("submit error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != expectedStatus {
		log.Fatalf("expected status %d, got %d", expectedStatus, resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if expectedSubstring != "" && !strings.Contains(string(body), expectedSubstring) {
		log.Fatalf("expected error to contain %q, got %q", expectedSubstring, strings.TrimSpace(string(body)))
	}
}

func approve(client *http.Client, apiBase, approvalID string, payload map[string]any) string {
	b, _ := json.Marshal(payload)
	url := fmt.Sprintf("%s/v1/approvals/%s/approve", apiBase, approvalID)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewBuffer(b))
	if err != nil {
		log.Fatalf("approve request error: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("approve error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		log.Fatalf("approve status %d", resp.StatusCode)
	}
	var out ApproveResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		log.Fatalf("approve decode error: %v", err)
	}
	return out.Token.TokenID
}

func assert(ok bool, msg string) {
	if !ok {
		log.Fatal("assert failed: " + msg)
	}
}
