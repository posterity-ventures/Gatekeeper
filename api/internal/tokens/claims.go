package tokens

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"gatekeeper/api/internal/model"
)

type Claims struct {
	JTI             string       `json:"jti"`
	IAT             time.Time    `json:"iat"`
	EXP             time.Time    `json:"exp"`
	Nonce           string       `json:"nonce"`
	SessionID       string       `json:"session_id"`
	Scope           *model.Scope `json:"scope,omitempty"`
	ParentScopeHash string       `json:"parent_scope_hash,omitempty"`
}

func ClaimsFromToken(token model.Token) Claims {
	return Claims{
		JTI:             token.JTI,
		IAT:             token.IssuedAt,
		EXP:             token.ExpiresAt,
		Nonce:           token.Nonce,
		SessionID:       token.SessionID,
		Scope:           token.Scope,
		ParentScopeHash: token.ParentScopeHash,
	}
}

func ScopeHash(scope model.Scope) string {
	b, err := json.Marshal(scope)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func ScopeWithinEnvelope(scope model.Scope, envelope model.Scope) bool {
	if envelope.Tool != "" && scope.Tool != envelope.Tool {
		return false
	}
	switch envelope.Tool {
	case "shell.exec":
		if len(scope.CmdAllowlist) == 0 || len(envelope.CmdAllowlist) == 0 {
			return false
		}
		for _, cmd := range scope.CmdAllowlist {
			if !contains(envelope.CmdAllowlist, cmd) {
				return false
			}
		}
		return true
	case "fs.read", "fs.write", "fs.delete":
		if len(scope.Paths) == 0 || len(envelope.Paths) == 0 {
			return false
		}
		for _, child := range scope.Paths {
			if !pathWithinEnvelope(child, envelope.Paths) {
				return false
			}
		}
		return true
	case "net.fetch":
		if len(scope.Domains) == 0 || len(scope.Methods) == 0 {
			return false
		}
		for _, domain := range scope.Domains {
			if !containsFolded(envelope.Domains, domain) {
				return false
			}
		}
		for _, method := range scope.Methods {
			if !containsFolded(envelope.Methods, method) {
				return false
			}
		}
		if envelope.MaxBodyBytes > 0 && (scope.MaxBodyBytes <= 0 || scope.MaxBodyBytes > envelope.MaxBodyBytes) {
			return false
		}
		if envelope.MaxResponseBytes > 0 && (scope.MaxResponseBytes <= 0 || scope.MaxResponseBytes > envelope.MaxResponseBytes) {
			return false
		}
		return true
	default:
		return false
	}
}

func pathWithinEnvelope(child string, parents []string) bool {
	cleanChild := filepath.Clean(child)
	for _, parent := range parents {
		p := filepath.Clean(parent)
		if strings.HasSuffix(p, string(filepath.Separator)+"**") {
			base := strings.TrimSuffix(p, string(filepath.Separator)+"**")
			if cleanChild == base || strings.HasPrefix(cleanChild, base+string(filepath.Separator)) {
				return true
			}
			continue
		}
		if strings.Contains(p, "*") {
			if ok, _ := filepath.Match(p, cleanChild); ok {
				return true
			}
			continue
		}
		if cleanChild == p {
			return true
		}
	}
	return false
}
