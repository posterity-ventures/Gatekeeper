package profiles

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveBuiltinProfiles(t *testing.T) {
	for _, name := range BuiltinNames() {
		if name == "custom" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			p, err := Resolve(name)
			if err != nil {
				t.Fatalf("Resolve(%q): %v", name, err)
			}
			if p.Name != name {
				t.Fatalf("expected name %q, got %q", name, p.Name)
			}
			if p.Description == "" {
				t.Fatal("expected non-empty description")
			}
		})
	}
}

func TestResolveEmptyName(t *testing.T) {
	_, err := Resolve("")
	if err == nil {
		t.Fatal("expected error for empty name")
	}
}

func TestResolveCustomReturnsError(t *testing.T) {
	_, err := Resolve("custom")
	if err == nil {
		t.Fatal("expected error for 'custom' profile")
	}
}

func TestResolveUnknownProfile(t *testing.T) {
	_, err := Resolve("nonexistent-profile-xyz")
	if err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestResolveFromLocalFile(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profileDir, 0755); err != nil {
		t.Fatal(err)
	}
	content := `
name: my-custom
description: A test profile
tools:
  fs.read:
    level: 2
trifecta_detection: true
`
	if err := os.WriteFile(filepath.Join(profileDir, "my-custom.yaml"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	// Change to temp dir so local path resolves
	oldWd, _ := os.Getwd()
	defer os.Chdir(oldWd)
	os.Chdir(dir)

	p, err := Resolve("my-custom")
	if err != nil {
		t.Fatalf("Resolve(my-custom): %v", err)
	}
	if p.Name != "my-custom" {
		t.Fatalf("expected name 'my-custom', got %q", p.Name)
	}
	if p.Description != "A test profile" {
		t.Fatalf("expected description 'A test profile', got %q", p.Description)
	}
	// Should have defaults applied
	if len(p.BlockedArgv0) == 0 {
		t.Fatal("expected default blocked argv0")
	}
}

func TestLoadProfileFile(t *testing.T) {
	dir := t.TempDir()
	content := `
name: test-load
description: Test loading
tools:
  shell.exec:
    level: 1
    constraints:
      allowed_argv0: ["ls", "cat"]
  fs.read:
    level: 2
git:
  commit: 1
  push: 0
  pr: 0
trifecta_detection: true
`
	path := filepath.Join(dir, "test.yaml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadProfileFile(path)
	if err != nil {
		t.Fatalf("LoadProfileFile: %v", err)
	}
	if p.Name != "test-load" {
		t.Fatalf("expected name 'test-load', got %q", p.Name)
	}
	if tp, ok := p.Tools["shell.exec"]; !ok || tp.Level != Restricted {
		t.Fatal("expected shell.exec Restricted")
	}
}

func TestListAvailable(t *testing.T) {
	list := ListAvailable()
	if len(list) != 8 {
		t.Fatalf("expected 8 profiles, got %d", len(list))
	}
	names := make(map[string]bool)
	for _, s := range list {
		names[s.Name] = true
		if !s.Builtin {
			t.Fatalf("expected builtin=true for %q", s.Name)
		}
	}
	for _, name := range BuiltinNames() {
		if !names[name] {
			t.Fatalf("missing profile %q in ListAvailable", name)
		}
	}
}
