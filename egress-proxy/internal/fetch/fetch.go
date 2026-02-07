package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"gatekeeper/egress-proxy/internal/ssrf"
	"gatekeeper/egress-proxy/internal/types"
)

type Config struct {
	Timeout            time.Duration
	MaxResponseBytes   int
	MaxBodyBytes       int
	AllowHTTP          bool
	ExpectedPolicyHash string
	CACertPath         string
}

type Result struct {
	StatusCode  int
	ContentType string
	BodyB64     string
	Bytes       int
	Truncated   bool
	DurationMs  int64
}

type Error struct {
	StatusCode int
	Reason     string
}

func (e *Error) Error() string {
	return e.Reason
}

var allowedHeaders = map[string]bool{
	"accept":       true,
	"content-type": true,
}

func Do(ctx context.Context, req types.FetchRequest, cfg Config) (*Result, error) {
	if strings.TrimSpace(cfg.ExpectedPolicyHash) != "" && strings.TrimSpace(req.PolicyHash) != strings.TrimSpace(cfg.ExpectedPolicyHash) {
		return nil, &Error{StatusCode: http.StatusServiceUnavailable, Reason: "egress_policy_drift"}
	}
	parsed, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, &Error{StatusCode: http.StatusBadRequest, Reason: "invalid_url"}
	}
	if parsed.Scheme != "https" && !(cfg.AllowHTTP && parsed.Scheme == "http") {
		return nil, &Error{StatusCode: http.StatusBadRequest, Reason: "invalid_scheme"}
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method != http.MethodGet && method != http.MethodPost {
		return nil, &Error{StatusCode: http.StatusBadRequest, Reason: "method_not_allowed"}
	}
	host := strings.ToLower(parsed.Hostname())
	if !containsFolded(req.AllowedDomains, host) {
		return nil, &Error{StatusCode: http.StatusForbidden, Reason: "egress_denied"}
	}
	if !containsFolded(req.AllowedMethods, method) {
		return nil, &Error{StatusCode: http.StatusForbidden, Reason: "egress_denied"}
	}
	body, err := decodeBody(req.BodyB64, cfg.MaxBodyBytes)
	if err != nil {
		return nil, err
	}
	resolved, err := ssrf.ResolveRaw(ctx, host)
	if err != nil {
		if ssrf.IsBlockedHostError(err) {
			return nil, &Error{StatusCode: http.StatusForbidden, Reason: "blocked_host"}
		}
		return nil, &Error{StatusCode: http.StatusBadRequest, Reason: "dns_failed"}
	}
	if ok, reason := validateResolvedAddrs(resolved, req.AllowedCIDRs); !ok {
		return nil, &Error{StatusCode: statusForReason(reason), Reason: reason}
	}

	timeout := cfg.Timeout
	if req.TimeoutMs > 0 {
		reqTimeout := time.Duration(req.TimeoutMs) * time.Millisecond
		if reqTimeout < timeout {
			timeout = reqTimeout
		}
	}
	maxResp := cfg.MaxResponseBytes
	if req.MaxResponseBytes > 0 && req.MaxResponseBytes < maxResp {
		maxResp = req.MaxResponseBytes
	}

	dialer := &net.Dialer{Timeout: timeout}
	targetPort := parsed.Port()
	if targetPort == "" {
		if parsed.Scheme == "https" {
			targetPort = "443"
		} else {
			targetPort = "80"
		}
	}
	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{ServerName: host},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			var lastErr error
			for _, addr := range resolved {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), targetPort))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("dial_failed")
		},
	}
	if pool := loadCustomRootCAs(cfg.CACertPath); pool != nil {
		transport.TLSClientConfig.RootCAs = pool
	}
	client := &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}

	start := time.Now()
	var (
		resp *http.Response
	)
	for attempt := 0; attempt < 3; attempt++ {
		httpReq, reqErr := http.NewRequestWithContext(ctx, method, parsed.String(), bytes.NewReader(body))
		if reqErr != nil {
			return nil, &Error{StatusCode: http.StatusBadRequest, Reason: "invalid_request"}
		}
		httpReq.Host = parsed.Host
		for k, v := range req.Headers {
			if allowedHeaders[strings.ToLower(k)] {
				httpReq.Header.Set(k, v)
			}
		}
		resp, err = client.Do(httpReq)
		if err == nil {
			break
		}
		if attempt < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if err != nil {
		return nil, &Error{StatusCode: http.StatusBadGateway, Reason: "upstream_error"}
	}
	defer resp.Body.Close()

	bodyBytes, truncated, err := readLimited(resp.Body, maxResp)
	if err != nil {
		return nil, &Error{StatusCode: http.StatusBadGateway, Reason: "upstream_error"}
	}
	contentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	return &Result{
		StatusCode:  resp.StatusCode,
		ContentType: contentType,
		BodyB64:     base64.StdEncoding.EncodeToString(bodyBytes),
		Bytes:       len(bodyBytes),
		Truncated:   truncated,
		DurationMs:  time.Since(start).Milliseconds(),
	}, nil
}

func decodeBody(bodyB64 string, maxBytes int) ([]byte, error) {
	if strings.TrimSpace(bodyB64) == "" {
		return nil, nil
	}
	data, err := base64.StdEncoding.DecodeString(bodyB64)
	if err != nil {
		return nil, &Error{StatusCode: http.StatusBadRequest, Reason: "invalid_base64"}
	}
	if maxBytes > 0 && len(data) > maxBytes {
		return nil, &Error{StatusCode: http.StatusRequestEntityTooLarge, Reason: "body_too_large"}
	}
	return data, nil
}

func readLimited(r io.Reader, maxBytes int) ([]byte, bool, error) {
	if maxBytes <= 0 {
		b, err := io.ReadAll(r)
		return b, false, err
	}
	limit := maxBytes + 1
	limited := io.LimitReader(r, int64(limit))
	b, err := io.ReadAll(limited)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	if len(b) > maxBytes {
		return b[:maxBytes], true, nil
	}
	return b, false, nil
}

func containsFolded(list []string, value string) bool {
	if value == "" {
		return false
	}
	needle := strings.ToLower(strings.TrimSpace(value))
	for _, item := range list {
		if strings.ToLower(strings.TrimSpace(item)) == needle {
			return true
		}
	}
	return false
}

func ipAllowed(addrs []netip.Addr, cidrs []string) bool {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return false
		}
		prefixes = append(prefixes, pfx)
	}
	for _, addr := range addrs {
		for _, pfx := range prefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
	}
	return false
}

func validateResolvedAddrs(addrs []netip.Addr, cidrs []string) (bool, string) {
	if len(addrs) == 0 {
		return false, "dns_failed"
	}
	hasBlocked := false
	for _, addr := range addrs {
		if ssrf.IsBlockedIP(addr) {
			hasBlocked = true
			break
		}
	}
	if hasBlocked {
		if len(cidrs) == 0 {
			return false, "blocked_host"
		}
		if !ipAllowed(addrs, cidrs) {
			return false, "egress_denied"
		}
	}
	if len(cidrs) > 0 && !ipAllowed(addrs, cidrs) {
		return false, "egress_denied"
	}
	return true, ""
}

func statusForReason(reason string) int {
	switch reason {
	case "blocked_host":
		return http.StatusForbidden
	case "egress_denied":
		return http.StatusForbidden
	default:
		return http.StatusBadRequest
	}
}

func loadCustomRootCAs(path string) *x509.CertPool {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil
	}
	return pool
}
