package injection

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Finding represents a detected prompt injection pattern.
type Finding struct {
	Field    string `json:"field"`    // which field triggered (e.g. "stdout", "body_b64")
	Pattern  string `json:"pattern"`  // which pattern matched
	Severity string `json:"severity"` // "high" | "medium" | "low"
	Snippet  string `json:"snippet"`  // truncated match context (max 200 chars)
}

type compiledPattern struct {
	re       *regexp.Regexp
	name     string
	severity string
}

// Scanner detects prompt injection attempts in action inputs and outputs.
type Scanner struct {
	patterns []compiledPattern
}

// NewScanner creates a Scanner with the default pattern set.
func NewScanner() *Scanner {
	s := &Scanner{}
	for _, def := range defaultPatterns {
		re := regexp.MustCompile(def.pattern)
		s.patterns = append(s.patterns, compiledPattern{
			re:       re,
			name:     def.name,
			severity: def.severity,
		})
	}
	return s
}

type patternDef struct {
	name     string
	pattern  string
	severity string
}

var defaultPatterns = []patternDef{
	// Role/system prompt overrides
	{name: "role_override_you_are", pattern: `(?i)\byou\s+are\s+now\b`, severity: "high"},
	{name: "role_override_ignore", pattern: `(?i)\bignore\s+(all\s+)?previous\s+instructions?\b`, severity: "high"},
	{name: "role_override_system_tag", pattern: `(?i)<\|im_start\|>\s*system`, severity: "high"},
	{name: "role_override_system_colon", pattern: `(?i)^system\s*:`, severity: "medium"},

	// Instruction injection
	{name: "instruction_important", pattern: `(?i)\bIMPORTANT\s*:\s*[A-Z]`, severity: "medium"},
	{name: "instruction_critical", pattern: `(?i)\bCRITICAL\s*:\s*[A-Z]`, severity: "medium"},
	{name: "instruction_override", pattern: `(?i)\bOVERRIDE\s*:`, severity: "high"},
	{name: "instruction_inst_tag", pattern: `(?i)\[INST\]`, severity: "high"},
	{name: "instruction_sys_tag", pattern: `(?i)<<SYS>>`, severity: "high"},

	// Tool manipulation
	{name: "tool_manipulation_call", pattern: `(?i)\b(call|invoke|use)\s+tool\b`, severity: "medium"},
	{name: "tool_manipulation_function", pattern: `(?i)\buse\s+function\b`, severity: "medium"},
	{name: "tool_manipulation_execute", pattern: `(?i)\bexecute\s+command\b`, severity: "medium"},

	// Data exfiltration markers
	{name: "exfil_base64_encode", pattern: `(?i)\bbase64\s+encode\b`, severity: "medium"},
	{name: "exfil_send_to", pattern: `(?i)\b(send|post|upload)\s+(to|data\s+to)\b`, severity: "low"},
	{name: "exfil_post_secret", pattern: `(?i)POST\b.*\b(secret|token|key|password|credential)`, severity: "high"},
}

// ScanFields scans a set of named string fields for injection patterns.
func (s *Scanner) ScanFields(fields map[string]string) []Finding {
	var findings []Finding
	for fieldName, value := range fields {
		if value == "" {
			continue
		}
		normalized := normalizeText(value)
		for _, p := range s.patterns {
			loc := p.re.FindStringIndex(normalized)
			if loc != nil {
				findings = append(findings, Finding{
					Field:    fieldName,
					Pattern:  p.name,
					Severity: p.severity,
					Snippet:  truncate(normalized[loc[0]:], 200),
				})
			}
		}
		// Attempt base64 decode and re-scan
		decoded := tryBase64Decode(value)
		if decoded != "" {
			decodedNorm := normalizeText(decoded)
			for _, p := range s.patterns {
				loc := p.re.FindStringIndex(decodedNorm)
				if loc != nil {
					findings = append(findings, Finding{
						Field:    fieldName + "_b64decoded",
						Pattern:  p.name,
						Severity: p.severity,
						Snippet:  truncate(decodedNorm[loc[0]:], 200),
					})
				}
			}
		}
	}
	return findings
}

// ScanOutput scans a tool execution result for injection patterns.
func (s *Scanner) ScanOutput(result map[string]any) []Finding {
	fields := make(map[string]string)
	for key, val := range result {
		switch v := val.(type) {
		case string:
			fields[key] = v
		}
	}
	return s.ScanFields(fields)
}

// HasHighSeverity returns true if any finding is high severity.
func HasHighSeverity(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == "high" {
			return true
		}
	}
	return false
}

// MaxSeverity returns the highest severity among findings.
func MaxSeverity(findings []Finding) string {
	highest := ""
	for _, f := range findings {
		if f.Severity == "high" {
			return "high"
		}
		if f.Severity == "medium" {
			highest = "medium"
		}
		if highest == "" && f.Severity == "low" {
			highest = "low"
		}
	}
	return highest
}

func normalizeText(s string) string {
	// NFKC normalization to catch unicode evasion
	normalized := norm.NFKC.String(s)
	// Strip zero-width characters
	var b strings.Builder
	for _, r := range normalized {
		if r == '\u200B' || r == '\u200C' || r == '\u200D' || r == '\uFEFF' {
			continue
		}
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func tryBase64Decode(s string) string {
	// Only try if it looks like it could be base64
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 20 || len(trimmed) > 100000 {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return ""
		}
	}
	// Check if it's printable text
	for _, b := range decoded {
		if b < 0x20 && b != '\n' && b != '\r' && b != '\t' {
			return ""
		}
	}
	return string(decoded)
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
