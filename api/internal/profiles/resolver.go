package profiles

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Resolve looks up a profile by name. It checks:
// 1. Built-in profiles
// 2. ./profiles/{name}.yaml
// 3. ~/.gatekeeper/profiles/{name}.yaml
func Resolve(name string) (*Profile, error) {
	if name == "" {
		return nil, fmt.Errorf("empty profile name")
	}

	builtins := Builtins()
	if name == "custom" {
		return nil, fmt.Errorf("custom profile requires a file path; use --profile-file instead")
	}

	if p, ok := builtins[name]; ok {
		return &p, nil
	}

	// Try local profiles directory
	localPath := filepath.Join(".", "profiles", name+".yaml")
	if p, err := loadProfileFile(localPath); err == nil {
		return p, nil
	}

	// Try user home directory
	home, err := os.UserHomeDir()
	if err == nil {
		homePath := filepath.Join(home, ".gatekeeper", "profiles", name+".yaml")
		if p, err := loadProfileFile(homePath); err == nil {
			return p, nil
		}
	}

	return nil, fmt.Errorf("profile %q not found (checked builtins, ./profiles/, ~/.gatekeeper/profiles/)", name)
}

// LoadProfileFile loads a profile from a YAML file path.
func LoadProfileFile(path string) (*Profile, error) {
	return loadProfileFile(path)
}

func loadProfileFile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Profile
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse profile %s: %w", path, err)
	}
	// Apply defaults if not set
	if len(p.BlockedArgv0) == 0 {
		p.BlockedArgv0 = DefaultBlockedArgv0
	}
	if len(p.EscapeBinaries) == 0 {
		p.EscapeBinaries = DefaultEscapeBinaries
	}
	if len(p.BlockedPatterns) == 0 {
		p.BlockedPatterns = DefaultBlockedPatterns
	}
	if len(p.SensitivePaths) == 0 {
		p.SensitivePaths = DefaultSensitivePaths
	}
	return &p, nil
}

// ListAvailable returns all available profile names and descriptions.
func ListAvailable() []ProfileSummary {
	var result []ProfileSummary
	for _, name := range BuiltinNames() {
		p := Builtins()[name]
		result = append(result, ProfileSummary{
			Name:        p.Name,
			Description: p.Description,
			Builtin:     true,
		})
	}
	return result
}

// ProfileSummary is a short description of an available profile.
type ProfileSummary struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Builtin     bool   `json:"builtin"`
}
