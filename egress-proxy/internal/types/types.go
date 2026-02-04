package types

type FetchRequest struct {
	URL              string            `json:"url"`
	Method           string            `json:"method"`
	Headers          map[string]string `json:"headers,omitempty"`
	BodyB64          string            `json:"body_b64,omitempty"`
	MaxResponseBytes int               `json:"max_response_bytes,omitempty"`
	TimeoutMs        int               `json:"timeout_ms,omitempty"`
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
