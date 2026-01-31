package runner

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

const runnerAuthHeader = "X-Gatekeeper-Runner-Token"

type Client struct {
	baseURL string
	http    *http.Client
	secret  string
}

type Error struct {
	StatusCode int
	Message    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("runner rejected (%d): %s", e.StatusCode, e.Message)
}

func NewClient(baseURL, secret string) *Client {
	return &Client{
		baseURL: baseURL,
		secret:  secret,
		http: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

type ShellRequest struct {
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	MaxOutputBytes int      `json:"max_output_bytes"`
	AllowedArgv0   []string `json:"allowed_argv0"`
}

type ShellResponse struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	Truncated  bool   `json:"truncated"`
}

type FsRequest struct {
	Op      string `json:"op"`
	Path    string `json:"path"`
	DataB64 string `json:"data_b64"`
}

type FsResponse struct {
	DataB64 string `json:"data_b64,omitempty"`
	Bytes   int    `json:"bytes"`
}

func (c *Client) ExecShell(action model.Action, allowedArgv0 []string) (*ShellResponse, error) {
	reqBody := ShellRequest{
		Argv:           action.Argv,
		TimeoutSeconds: 5,
		MaxOutputBytes: 64 * 1024,
		AllowedArgv0:   allowedArgv0,
	}
	resp := &ShellResponse{}
	if err := c.postJSON("/v1/exec/shell", reqBody, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) ExecFs(action model.Action) (*FsResponse, error) {
	reqBody := FsRequest{
		Op:      fsOp(action.Tool),
		Path:    action.Path,
		DataB64: action.DataB64,
	}
	resp := &FsResponse{}
	if err := c.postJSON("/v1/exec/fs", reqBody, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) Ping(timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/healthz", nil)
	if err != nil {
		return false
	}
	c.addAuthHeader(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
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

func (c *Client) postJSON(path string, body any, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewBuffer(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.addAuthHeader(req)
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
		}
		return &Error{StatusCode: resp.StatusCode, Message: msg}
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return err
	}
	return nil
}

func (c *Client) addAuthHeader(req *http.Request) {
	if c.secret == "" {
		return
	}
	req.Header.Set(runnerAuthHeader, c.secret)
}
