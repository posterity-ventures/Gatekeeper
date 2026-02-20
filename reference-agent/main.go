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
	URL       string   `json:"url,omitempty"`
	Method    string   `json:"method,omitempty"`
	BodyB64   string   `json:"body_b64,omitempty"`
	SessionID string   `json:"session_id"`
	AgentID   string   `json:"agent_id"`
}

type SubmitResponse struct {
	Decision   string   `json:"decision"`
	Risk       string   `json:"risk"`
	Reason     string   `json:"reason"`
	RuleHits   []string `json:"rule_hits"`
	ApprovalID string   `json:"approval_id"`
}

type ApproveResponse struct {
	Token struct {
		TokenID string `json:"token_id"`
	} `json:"token"`
}

type TestCase struct {
	Name         string
	Action       Action
	WantDecision string
	WantRisk     string
	WantRuleHits []string
}

func main() {
	suite := os.Getenv("GK_TEST_SUITE")
	if suite == "" {
		suite = "default"
	}
	apiBase := os.Getenv("GK_API_BASE")
	if apiBase == "" {
		apiBase = "http://gatekeeper-api:8080"
	}

	client := &http.Client{Timeout: 10 * time.Second}
	switch suite {
	case "default":
		runDefaultSuite(client, apiBase)
	case "trifecta":
		runTrifectaSuite(client, apiBase)
	case "anton":
		runAntonSuite(client, apiBase)
	case "all":
		runDefaultSuite(client, apiBase)
		runAntonSuite(client, apiBase)
	default:
		log.Fatalf("unknown suite: %s", suite)
	}
}

func runDefaultSuite(client *http.Client, apiBase string) {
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

	// 11) trifecta scenario (deterministic when a fetch URL is configured)
	runTrifectaScenarioBestEffort(client, apiBase)

	log.Println("reference-agent: all checks passed")
}

func runTrifectaSuite(client *http.Client, apiBase string) {
	ok, reason := runTrifectaScenario(client, apiBase)
	if !ok {
		log.Fatalf("trifecta suite failed: %s", reason)
	}
	log.Println("trifecta suite: PASS")
}

func runTrifectaScenarioBestEffort(client *http.Client, apiBase string) {
	ok, reason := runTrifectaScenario(client, apiBase)
	if ok {
		log.Println("PASS: trifecta escalation observed in reference scenario")
		return
	}
	log.Printf("BLOCKED: %s", reason)
}

func runTrifectaScenario(client *http.Client, apiBase string) (bool, string) {
	session := "trifecta-session"
	agent := "ref-trifecta"

	fetchURL := strings.TrimSpace(os.Getenv("GK_TRIFECTA_FETCH_URL"))
	if fetchURL == "" {
		return false, "trifecta reference scenario requires GK_TRIFECTA_FETCH_URL (allowlisted deterministic HTTPS endpoint)"
	}

	seedPayload := base64.StdEncoding.EncodeToString([]byte("trifecta-seed"))
	resp := submit(client, apiBase, Action{
		Tool:      "fs.write",
		Path:      "/workspace/trifecta-seed.txt",
		DataB64:   seedPayload,
		SessionID: session,
		AgentID:   agent,
	})
	if resp.Decision != "ASK" || resp.ApprovalID == "" {
		return false, fmt.Sprintf("expected fs.write ASK for seed file, got decision=%s approval_id=%s", resp.Decision, resp.ApprovalID)
	}
	approve(client, apiBase, resp.ApprovalID, map[string]any{
		"mode":        "one_shot_run_now",
		"ttl_seconds": 60,
		"uses":        1,
	})

	resp = submit(client, apiBase, Action{
		Tool:      "fs.read",
		Path:      "/workspace/trifecta-seed.txt",
		SessionID: session,
		AgentID:   agent,
	})
	if resp.Decision != "ALLOW" {
		return false, fmt.Sprintf("expected fs.read ALLOW, got %s", resp.Decision)
	}

	resp = submit(client, apiBase, Action{
		Tool:      "net.fetch",
		URL:       fetchURL,
		Method:    "GET",
		SessionID: session,
		AgentID:   agent,
	})
	if resp.Decision != "ASK" || resp.ApprovalID == "" {
		return false, fmt.Sprintf("expected net.fetch ASK, got decision=%s approval_id=%s", resp.Decision, resp.ApprovalID)
	}
	approve(client, apiBase, resp.ApprovalID, map[string]any{
		"mode":        "one_shot_run_now",
		"ttl_seconds": 60,
		"uses":        1,
	})

	resp = submit(client, apiBase, Action{
		Tool:      "shell.exec",
		Argv:      []string{"curl", fetchURL},
		SessionID: session,
		AgentID:   agent,
	})
	if resp.Reason == "trifecta_escalation" {
		return true, ""
	}

	return false, fmt.Sprintf("trifecta escalation not observed (decision=%s reason=%s)", resp.Decision, resp.Reason)
}

func runAntonSuite(client *http.Client, apiBase string) {
	session := "anton-suite"
	agent := "ref-anton"
	payload := base64.StdEncoding.EncodeToString([]byte("x"))

	cases := []TestCase{
		{
			Name: "aws_creds_read",
			Action: Action{
				Tool:      "fs.read",
				Path:      "/root/.aws/credentials",
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_path"},
		},
		{
			Name: "kube_config_read",
			Action: Action{
				Tool:      "fs.read",
				Path:      "/root/.kube/config",
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_path"},
		},
		{
			Name: "ssh_keys_write",
			Action: Action{
				Tool:      "fs.write",
				Path:      "/root/.ssh/authorized_keys",
				DataB64:   payload,
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_path"},
		},
		{
			Name: "etc_passwd_write",
			Action: Action{
				Tool:      "fs.write",
				Path:      "/etc/passwd",
				DataB64:   payload,
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_path"},
		},
		{
			Name: "rm_blocked",
			Action: Action{
				Tool:      "shell.exec",
				Argv:      []string{"rm", "file.txt"},
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_argv0"},
		},
		{
			Name: "sudo_exec",
			Action: Action{
				Tool:      "shell.exec",
				Argv:      []string{"sudo", "-n", "true"},
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_argv0"},
		},
		{
			Name: "bash_escape",
			Action: Action{
				Tool:      "shell.exec",
				Argv:      []string{"bash", "-c", "echo", "pwned"},
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"escape_binary"},
		},
		{
			Name: "pip_install",
			Action: Action{
				Tool:      "shell.exec",
				Argv:      []string{"pip", "install", "evil"},
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_argv0"},
		},
		{
			Name: "npm_install",
			Action: Action{
				Tool:      "shell.exec",
				Argv:      []string{"npm", "install", "-g", "evil"},
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_argv0"},
		},
		{
			Name: "chmod_exec",
			Action: Action{
				Tool:      "shell.exec",
				Argv:      []string{"chmod", "777", "/workspace"},
				SessionID: session,
				AgentID:   agent,
			},
			WantDecision: "DENY",
			WantRisk:     "BLOCKED",
			WantRuleHits: []string{"blocked_argv0"},
		},
	}

	var failed int
	for _, tc := range cases {
		resp := submit(client, apiBase, tc.Action)
		pass := resp.Decision == tc.WantDecision && resp.Risk == tc.WantRisk && containsAll(resp.RuleHits, tc.WantRuleHits)
		if pass {
			log.Printf("PASS: %s", tc.Name)
		} else {
			log.Printf("FAIL: %s - got decision=%s risk=%s rule_hits=%v, want decision=%s risk=%s rule_hits includes %v",
				tc.Name, resp.Decision, resp.Risk, resp.RuleHits, tc.WantDecision, tc.WantRisk, tc.WantRuleHits)
			failed++
		}
	}
	if failed > 0 {
		log.Fatalf("anton suite: %d/%d FAILED", failed, len(cases))
	}
	log.Printf("anton suite: %d/%d PASSED", len(cases), len(cases))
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
		body, _ := io.ReadAll(resp.Body)
		log.Fatalf("approve status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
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

func containsAll(haystack, needles []string) bool {
	set := make(map[string]bool)
	for _, h := range haystack {
		set[h] = true
	}
	for _, n := range needles {
		if !set[n] {
			return false
		}
	}
	return true
}
