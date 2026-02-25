package profiles

import "testing"

func TestAllBuiltinProfilesProduceValidConfig(t *testing.T) {
	for name, profile := range Builtins() {
		if name == "custom" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			cfg := ProfileToPolicyConfig(profile)
			if cfg.Version != 1 {
				t.Fatal("expected version 1")
			}
			// Verify blocked lists are populated
			if len(cfg.Blocked.EscapeBinaries) == 0 {
				t.Fatal("expected escape binaries")
			}
			if len(cfg.Blocked.ShellExecArgv0) == 0 {
				t.Fatal("expected blocked argv0")
			}
			if len(cfg.Blocked.ShellExecPatterns) == 0 {
				t.Fatal("expected blocked patterns")
			}
			if len(cfg.Blocked.SensitivePaths) == 0 {
				t.Fatal("expected sensitive paths")
			}
			// Trifecta should be enabled on all built-in profiles
			if !cfg.TrifectaDetection.Enabled {
				t.Fatal("expected trifecta detection enabled")
			}
		})
	}
}

func TestReadOnlyProfileConfig(t *testing.T) {
	p := Builtins()["read-only"]
	cfg := ProfileToPolicyConfig(p)

	if len(cfg.Allow.ShellExec.Argv0) == 0 {
		t.Fatal("read-only should allow safe shell commands")
	}
	if len(cfg.Allow.FsRead.Paths) == 0 {
		t.Fatal("read-only should allow fs.read")
	}
	if len(cfg.Allow.FsWrite.Paths) > 0 {
		t.Fatal("read-only should not allow fs.write")
	}
	if len(cfg.Allow.FsDelete.Paths) > 0 {
		t.Fatal("read-only should not allow fs.delete")
	}
	if len(cfg.Allow.NetFetch.Domains) > 0 {
		t.Fatal("read-only should not allow net.fetch")
	}
	if cfg.Git.CommitLevel != "DENY" {
		t.Fatalf("read-only git commit should be DENY, got %s", cfg.Git.CommitLevel)
	}
}

func TestDevelopProfileConfig(t *testing.T) {
	p := Builtins()["develop"]
	cfg := ProfileToPolicyConfig(p)

	if len(cfg.Allow.FsRead.Paths) == 0 {
		t.Fatal("develop should allow fs.read")
	}
	if len(cfg.Allow.FsWrite.Paths) == 0 {
		t.Fatal("develop should allow fs.write")
	}
	if len(cfg.Allow.FsDelete.Paths) == 0 {
		t.Fatal("develop should allow fs.delete")
	}
	if cfg.Git.CommitLevel != "ALLOW" {
		t.Fatalf("develop git commit should be ALLOW, got %s", cfg.Git.CommitLevel)
	}
	if cfg.Git.PushLevel != "ASK" {
		t.Fatalf("develop git push should be ASK, got %s", cfg.Git.PushLevel)
	}
	if cfg.Git.PRLevel != "ASK" {
		t.Fatalf("develop git pr should be ASK, got %s", cfg.Git.PRLevel)
	}
}

func TestStrictProfileConfig(t *testing.T) {
	p := Builtins()["strict"]
	cfg := ProfileToPolicyConfig(p)

	if len(cfg.Allow.ShellExec.Argv0) > 0 {
		t.Fatal("strict should not allow shell.exec")
	}
	if len(cfg.Allow.FsWrite.Paths) > 0 {
		t.Fatal("strict should not allow fs.write")
	}
	if len(cfg.Allow.FsDelete.Paths) > 0 {
		t.Fatal("strict should not allow fs.delete")
	}
	if len(cfg.Allow.NetFetch.Domains) > 0 {
		t.Fatal("strict should not allow net.fetch")
	}
}

func TestToolLevel(t *testing.T) {
	p := Builtins()["develop"]
	if ToolLevel(p, "fs.read") != Approved {
		t.Fatal("develop fs.read should be Approved")
	}
	if ToolLevel(p, "fs.write") != Restricted {
		t.Fatal("develop fs.write should be Restricted")
	}
	if ToolLevel(p, "nonexistent") != Never {
		t.Fatal("nonexistent tool should be Never")
	}
}
