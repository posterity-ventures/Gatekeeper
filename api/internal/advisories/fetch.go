package advisories

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// defaultAllowedDomains is the list of domains allowed for remote advisory feeds.
var defaultAllowedDomains = []string{
	"raw.githubusercontent.com",
	"github.com",
}

// DefaultAllowedDomains returns a copy of the default allowed domain list.
func DefaultAllowedDomains() []string {
	out := make([]string, len(defaultAllowedDomains))
	copy(out, defaultAllowedDomains)
	return out
}

// FetchConfig configures remote advisory feed fetching.
type FetchConfig struct {
	URL            string
	AllowedDomains []string      // empty = DefaultAllowedDomains()
	Timeout        time.Duration // default 10s
	Client         *http.Client  // optional; if set, used instead of creating a new client
}

// FetchAndLoad fetches a remote JSONL advisory feed and loads it into the store.
// Returns the number of advisories loaded.
func FetchAndLoad(store *Store, cfg FetchConfig) (int, error) {
	if cfg.URL == "" {
		return 0, fmt.Errorf("advisory fetch: empty URL")
	}

	parsed, err := url.Parse(cfg.URL)
	if err != nil {
		return 0, fmt.Errorf("advisory fetch: invalid URL: %w", err)
	}
	if parsed.Scheme != "https" {
		return 0, fmt.Errorf("advisory fetch: only HTTPS allowed, got %q", parsed.Scheme)
	}

	host := strings.ToLower(parsed.Hostname())
	allowed := cfg.AllowedDomains
	if len(allowed) == 0 {
		allowed = DefaultAllowedDomains()
	}
	if !isDomainAllowed(host, allowed) {
		return 0, fmt.Errorf("advisory fetch: domain %q not in allowlist", host)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
			CheckRedirect: makeRedirectChecker(allowed),
		}
	}

	resp, err := client.Get(cfg.URL)
	if err != nil {
		return 0, fmt.Errorf("advisory fetch: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("advisory fetch: HTTP %d", resp.StatusCode)
	}

	count := 0
	skipped := 0
	lineNum := 0
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var adv Advisory
		if err := json.Unmarshal([]byte(line), &adv); err != nil {
			log.Printf("advisory fetch: line %d: malformed JSON: %v", lineNum, err)
			skipped++
			continue
		}
		if adv.ID == "" || adv.ToolPattern == "" {
			log.Printf("advisory fetch: line %d: missing id or tool_pattern, skipping", lineNum)
			skipped++
			continue
		}
		store.Add(adv)
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, fmt.Errorf("advisory fetch: read body: %w", err)
	}
	if skipped > 0 {
		log.Printf("advisory fetch: loaded %d of %d advisories (%d skipped: malformed)", count, count+skipped, skipped)
	}

	return count, nil
}

// makeRedirectChecker returns a CheckRedirect function that validates
// redirect targets against the allowed domain list, preventing SSRF.
func makeRedirectChecker(allowed []string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("advisory fetch: too many redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("advisory fetch: redirect to non-HTTPS blocked")
		}
		host := strings.ToLower(req.URL.Hostname())
		if !isDomainAllowed(host, allowed) {
			return fmt.Errorf("advisory fetch: redirect to %q not in allowlist", host)
		}
		return nil
	}
}

func isDomainAllowed(host string, allowed []string) bool {
	for _, d := range allowed {
		if strings.EqualFold(host, d) {
			return true
		}
	}
	return false
}
