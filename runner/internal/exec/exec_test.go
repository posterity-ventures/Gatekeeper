package exec

import "testing"

func TestRunShellRejectsEmptyAllowlist(t *testing.T) {
	_, err := RunShell(ShellRequest{
		Argv:         []string{"echo", "hi"},
		AllowedArgv0: []string{},
	})
	if err == nil {
		t.Fatalf("expected error for empty allowed_argv0")
	}
}

func TestRunShellRejectsNotAllowedArgv0(t *testing.T) {
	_, err := RunShell(ShellRequest{
		Argv:         []string{"echo", "hi"},
		AllowedArgv0: []string{"ls"},
	})
	if err == nil {
		t.Fatalf("expected error for argv0 not in allowed_argv0")
	}
}

func TestRunShellRejectsEscapeBinaryEvenIfAllowed(t *testing.T) {
	_, err := RunShell(ShellRequest{
		Argv:         []string{"bash", "-c", "echo hi"},
		AllowedArgv0: []string{"bash"},
	})
	if err == nil {
		t.Fatalf("expected error for escape binary")
	}
}
