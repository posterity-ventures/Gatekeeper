package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

const GatekeeperVersion = "v0.1.0"

type LoadResult struct {
	Config   PolicyConfig
	Metadata RulepackMetadata
	Hash     []byte
}

func LoadRulepack(rulepackDir, pubKeyPath string, unsafe bool) (*LoadResult, error) {
	metadataPath := filepath.Join(rulepackDir, "metadata.json")
	policyPath := filepath.Join(rulepackDir, "policy.yaml")
	signaturePath := filepath.Join(rulepackDir, "signature")

	metadataBytes, err := os.ReadFile(metadataPath)
	if err != nil {
		return nil, fmt.Errorf("read metadata: %w", err)
	}
	policyBytes, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	signatureBytes, err := os.ReadFile(signaturePath)
	if err != nil {
		return nil, fmt.Errorf("read signature: %w", err)
	}

	bundleHash := bundleHash(metadataBytes, policyBytes)

	if err := verifySignature(pubKeyPath, bundleHash, signatureBytes); err != nil {
		if !unsafe {
			return nil, err
		}
	}

	var metadata RulepackMetadata
	if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
		return nil, fmt.Errorf("parse metadata: %w", err)
	}
	if err := validateMinVersion(metadata.MinGatekeeperVersion); err != nil {
		return nil, err
	}

	var cfg PolicyConfig
	if err := yaml.Unmarshal(policyBytes, &cfg); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}

	return &LoadResult{Config: cfg, Metadata: metadata, Hash: bundleHash}, nil
}

func bundleHash(metadataBytes, policyBytes []byte) []byte {
	hash := sha256.New()
	_, _ = hash.Write(metadataBytes)
	_, _ = hash.Write(policyBytes)
	return hash.Sum(nil)
}

func verifySignature(pubKeyPath string, bundleHash []byte, signatureBytes []byte) error {
	pubKey, err := readPublicKey(pubKeyPath)
	if err != nil {
		return fmt.Errorf("read public key: %w", err)
	}
	sigRaw, err := decodeSignature(signatureBytes)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(pubKey, bundleHash, sigRaw) {
		return errors.New("rulepack signature verification failed")
	}
	return nil
}

func readPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid public key pem")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pubKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not ed25519 public key")
	}
	return pubKey, nil
}

func decodeSignature(signatureBytes []byte) ([]byte, error) {
	trimmed := bytesTrim(signatureBytes)
	if len(trimmed) == 0 {
		return nil, errors.New("empty signature")
	}
	decoded, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err == nil {
		return decoded, nil
	}
	return nil, fmt.Errorf("signature must be base64: %w", err)
}

func bytesTrim(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func validateMinVersion(minVersion string) error {
	if minVersion == "" {
		return nil
	}
	if !semver.IsValid(minVersion) {
		return fmt.Errorf("invalid min_gatekeeper_version: %s", minVersion)
	}
	if !semver.IsValid(GatekeeperVersion) {
		return fmt.Errorf("invalid gatekeeper version: %s", GatekeeperVersion)
	}
	if semver.Compare(GatekeeperVersion, minVersion) < 0 {
		return fmt.Errorf("gatekeeper version %s is below min %s", GatekeeperVersion, minVersion)
	}
	return nil
}
