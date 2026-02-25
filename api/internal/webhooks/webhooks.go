package webhooks

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"gatekeeper/api/internal/events"
)

// Config defines a single webhook endpoint.
type Config struct {
	URL     string            `yaml:"url"     json:"url"`
	Events  []string          `yaml:"events"  json:"events"`  // e.g. ["approval_requested", "action_denied", "trifecta_detected"]
	Headers map[string]string `yaml:"headers" json:"headers"` // custom headers (e.g. Authorization)
	Secret  string            `yaml:"secret"  json:"secret"`  // HMAC-SHA256 signing key
}

// Dispatcher sends webhook notifications asynchronously.
type Dispatcher struct {
	configs []Config
	client  *http.Client
}

// New creates a Dispatcher for the given webhook configurations.
func New(configs []Config) *Dispatcher {
	return &Dispatcher{
		configs: configs,
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

// Dispatch sends the event to all matching webhook endpoints asynchronously.
// It never blocks the caller.
func (d *Dispatcher) Dispatch(evt events.Event) {
	if len(d.configs) == 0 {
		return
	}
	for _, cfg := range d.configs {
		if !matchesEvent(cfg.Events, evt.Type) {
			continue
		}
		go d.send(cfg, evt)
	}
}

func matchesEvent(filter []string, eventType string) bool {
	if len(filter) == 0 {
		return true // no filter = all events
	}
	for _, e := range filter {
		if e == eventType || e == "*" {
			return true
		}
	}
	return false
}

func (d *Dispatcher) send(cfg Config, evt events.Event) {
	payload, err := json.Marshal(map[string]any{
		"type": evt.Type,
		"time": evt.Time.UTC().Format(time.RFC3339),
		"data": evt.Data,
	})
	if err != nil {
		return
	}

	retries := 3
	delays := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second}

	for attempt := 0; attempt < retries; attempt++ {
		req, err := http.NewRequest(http.MethodPost, cfg.URL, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Gatekeeper-Webhook/1.0")

		for k, v := range cfg.Headers {
			req.Header.Set(k, v)
		}

		if cfg.Secret != "" {
			sig := computeHMAC(payload, cfg.Secret)
			req.Header.Set("X-Gatekeeper-Signature", "sha256="+sig)
		}

		resp, err := d.client.Do(req)
		if err != nil {
			if attempt < retries-1 {
				time.Sleep(delays[attempt])
				continue
			}
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return // success
		}
		if resp.StatusCode >= 500 && attempt < retries-1 {
			time.Sleep(delays[attempt])
			continue
		}
		return // 4xx or final failure
	}
}

func computeHMAC(payload []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}
