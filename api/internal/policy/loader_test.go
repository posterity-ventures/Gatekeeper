package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRulepackSuccess(t *testing.T) {
	root := findRepoRoot(t)
	rulepackDir := filepath.Join(root, "rulepacks", "default")
	pubKey := filepath.Join(root, "rulepacks", "dev-pubkey", "public.pem")

	if _, err := LoadRulepack(rulepackDir, pubKey, false); err != nil {
		t.Fatalf("expected rulepack to load: %v", err)
	}
}

func TestLoadRulepackInvalidSignature(t *testing.T) {
	root := findRepoRoot(t)
	src := filepath.Join(root, "rulepacks", "default")
	pubKey := filepath.Join(root, "rulepacks", "dev-pubkey", "public.pem")

	tmpDir := t.TempDir()
	copyFile(t, filepath.Join(src, "metadata.json"), filepath.Join(tmpDir, "metadata.json"))
	copyFile(t, filepath.Join(src, "policy.yaml"), filepath.Join(tmpDir, "policy.yaml"))
	copyFile(t, filepath.Join(src, "signature"), filepath.Join(tmpDir, "signature"))

	f, err := os.OpenFile(filepath.Join(tmpDir, "policy.yaml"), os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatalf("open policy: %v", err)
	}
	_, _ = f.WriteString("\n# tamper")
	_ = f.Close()

	if _, err := LoadRulepack(tmpDir, pubKey, false); err == nil {
		t.Fatalf("expected signature validation to fail")
	}

	if _, err := LoadRulepack(tmpDir, pubKey, true); err != nil {
		t.Fatalf("expected unsafe load to succeed: %v", err)
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("repo root not found")
		}
		dir = parent
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, data, 0644); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}
