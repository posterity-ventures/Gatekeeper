package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gatekeeper/egress-proxy/internal/auth"
	"gatekeeper/egress-proxy/internal/fetch"
	"gatekeeper/egress-proxy/internal/metrics"
	"gatekeeper/egress-proxy/internal/types"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Config struct {
	Addr             string
	SharedSecret     string
	Timeout          time.Duration
	MaxResponseBytes int
	MaxBodyBytes     int
	AllowHTTP        bool
	MaxRequestBytes  int64
	AllowedDomains   []string
	AllowedMethods   []string
	AllowedCIDRs     []string
	CACertPath       string
}

func main() {
	cfg := loadConfig()
	if strings.TrimSpace(cfg.SharedSecret) == "" {
		log.Fatal("missing GK_EGRESS_SHARED_SECRET")
	}

	reg := prometheus.NewRegistry()
	metrics := metrics.New(reg)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/v1/fetch", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, cfg.MaxRequestBytes)
		var req types.FetchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid_json", http.StatusBadRequest)
			return
		}
		start := time.Now()
		result, err := fetch.Do(r.Context(), req, fetch.Config{
			Timeout:            cfg.Timeout,
			MaxResponseBytes:   cfg.MaxResponseBytes,
			MaxBodyBytes:       cfg.MaxBodyBytes,
			AllowHTTP:          cfg.AllowHTTP,
			ExpectedPolicyHash: policyHash(cfg.AllowedDomains, cfg.AllowedMethods, cfg.AllowedCIDRs),
			CACertPath:         cfg.CACertPath,
		})
		if err != nil {
			if ferr, ok := err.(*fetch.Error); ok {
				outcome := resultLabel(ferr.StatusCode)
				metrics.Observe(outcome, 0, time.Since(start))
				logFetch(req, 0, 0, false, time.Since(start), ferr.Reason)
				writeJSON(w, types.FetchResponse{Error: ferr.Reason}, ferr.StatusCode)
				return
			}
			metrics.Observe("error", 0, time.Since(start))
			logFetch(req, 0, 0, false, time.Since(start), "upstream_error")
			writeJSON(w, types.FetchResponse{Error: "upstream_error"}, http.StatusBadGateway)
			return
		}
		metrics.Observe("allow", result.Bytes, time.Since(start))
		logFetch(req, result.StatusCode, result.Bytes, result.Truncated, time.Since(start), "")
		writeJSON(w, types.FetchResponse{
			StatusCode:  result.StatusCode,
			ContentType: result.ContentType,
			BodyB64:     result.BodyB64,
			Bytes:       result.Bytes,
			Truncated:   result.Truncated,
			DurationMs:  result.DurationMs,
		}, http.StatusOK)
	})

	handler := auth.RequireSharedSecret(cfg.SharedSecret, mux)
	log.Printf("egress-proxy listening on %s", cfg.Addr)
	if err := http.ListenAndServe(cfg.Addr, handler); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func logFetch(req types.FetchRequest, statusCode int, bytes int, truncated bool, d time.Duration, reason string) {
	host := ""
	if req.URL != "" {
		host = hostOnly(req.URL)
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	log.Printf("fetch host=%s method=%s status=%d bytes=%d truncated=%t duration_ms=%d reason=%s",
		host, method, statusCode, bytes, truncated, d.Milliseconds(), reason)
}

func hostOnly(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func resultLabel(statusCode int) string {
	if statusCode == http.StatusForbidden {
		return "blocked"
	}
	if statusCode >= 400 {
		return "error"
	}
	return "allow"
}

func writeJSON(w http.ResponseWriter, v any, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func loadConfig() Config {
	return Config{
		Addr:             envOr("GK_EGRESS_ADDR", ":7080"),
		SharedSecret:     envOr("GK_EGRESS_SHARED_SECRET", ""),
		Timeout:          envDurationOr("GK_EGRESS_TIMEOUT", 10*time.Second),
		MaxResponseBytes: envIntOr("GK_EGRESS_MAX_RESPONSE_BYTES", 1024*1024),
		MaxBodyBytes:     envIntOr("GK_EGRESS_MAX_BODY_BYTES", 64*1024),
		AllowHTTP:        envOr("GK_EGRESS_ALLOW_HTTP", "") == "1",
		MaxRequestBytes:  envInt64Or("GK_EGRESS_MAX_REQUEST_BYTES", 256*1024),
		AllowedDomains:   envListOr("GK_EGRESS_ALLOWED_DOMAINS", "example.com,mcp-server"),
		AllowedMethods:   envListOr("GK_EGRESS_ALLOWED_METHODS", "GET"),
		AllowedCIDRs:     envListOr("GK_EGRESS_ALLOWED_CIDRS", ""),
		CACertPath:       envOr("GK_EGRESS_CA_CERT_PATH", ""),
	}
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

func envListOr(key, fallback string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		raw = fallback
	}
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := []string{}
	seen := make(map[string]struct{})
	for _, part := range parts {
		item := strings.ToLower(strings.TrimSpace(part))
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func policyHash(domains []string, methods []string, cidrs []string) string {
	d := normalized(domains)
	m := normalized(methods)
	c := normalized(cidrs)
	payload := strings.Join([]string{
		"domains=" + strings.Join(d, ","),
		"methods=" + strings.Join(m, ","),
		"cidrs=" + strings.Join(c, ","),
	}, ";")
	sum := sha256.Sum256([]byte(payload))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func normalized(values []string) []string {
	out := []string{}
	seen := make(map[string]struct{})
	for _, value := range values {
		item := strings.ToLower(strings.TrimSpace(value))
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}
