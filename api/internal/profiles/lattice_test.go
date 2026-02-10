package profiles

import "testing"

func TestMeetCommutativity(t *testing.T) {
	levels := []PermissionLevel{Never, Restricted, Approved}
	for _, a := range levels {
		for _, b := range levels {
			if Meet(a, b) != Meet(b, a) {
				t.Fatalf("Meet(%v, %v) != Meet(%v, %v)", a, b, b, a)
			}
		}
	}
}

func TestMeetIdempotence(t *testing.T) {
	levels := []PermissionLevel{Never, Restricted, Approved}
	for _, a := range levels {
		if Meet(a, a) != a {
			t.Fatalf("Meet(%v, %v) != %v", a, a, a)
		}
	}
}

func TestMeetAssociativity(t *testing.T) {
	levels := []PermissionLevel{Never, Restricted, Approved}
	for _, a := range levels {
		for _, b := range levels {
			for _, c := range levels {
				if Meet(Meet(a, b), c) != Meet(a, Meet(b, c)) {
					t.Fatalf("Meet associativity failed for %v, %v, %v", a, b, c)
				}
			}
		}
	}
}

func TestJoinCommutativity(t *testing.T) {
	levels := []PermissionLevel{Never, Restricted, Approved}
	for _, a := range levels {
		for _, b := range levels {
			if Join(a, b) != Join(b, a) {
				t.Fatalf("Join(%v, %v) != Join(%v, %v)", a, b, b, a)
			}
		}
	}
}

func TestJoinIdempotence(t *testing.T) {
	levels := []PermissionLevel{Never, Restricted, Approved}
	for _, a := range levels {
		if Join(a, a) != a {
			t.Fatalf("Join(%v, %v) != %v", a, a, a)
		}
	}
}

func TestJoinAssociativity(t *testing.T) {
	levels := []PermissionLevel{Never, Restricted, Approved}
	for _, a := range levels {
		for _, b := range levels {
			for _, c := range levels {
				if Join(Join(a, b), c) != Join(a, Join(b, c)) {
					t.Fatalf("Join associativity failed for %v, %v, %v", a, b, c)
				}
			}
		}
	}
}

func TestMeetReturnsMinimum(t *testing.T) {
	if Meet(Never, Approved) != Never {
		t.Fatal("Meet(Never, Approved) should be Never")
	}
	if Meet(Restricted, Approved) != Restricted {
		t.Fatal("Meet(Restricted, Approved) should be Restricted")
	}
	if Meet(Restricted, Never) != Never {
		t.Fatal("Meet(Restricted, Never) should be Never")
	}
}

func TestJoinReturnsMaximum(t *testing.T) {
	if Join(Never, Approved) != Approved {
		t.Fatal("Join(Never, Approved) should be Approved")
	}
	if Join(Restricted, Approved) != Approved {
		t.Fatal("Join(Restricted, Approved) should be Approved")
	}
	if Join(Restricted, Never) != Restricted {
		t.Fatal("Join(Restricted, Never) should be Restricted")
	}
}

func TestDelegationMonotonicity(t *testing.T) {
	if !CanDelegate(Approved, Approved) {
		t.Fatal("Approved can delegate to Approved")
	}
	if !CanDelegate(Approved, Restricted) {
		t.Fatal("Approved can delegate to Restricted")
	}
	if !CanDelegate(Approved, Never) {
		t.Fatal("Approved can delegate to Never")
	}
	if !CanDelegate(Restricted, Restricted) {
		t.Fatal("Restricted can delegate to Restricted")
	}
	if !CanDelegate(Restricted, Never) {
		t.Fatal("Restricted can delegate to Never")
	}
	if CanDelegate(Restricted, Approved) {
		t.Fatal("Restricted cannot delegate to Approved")
	}
	if CanDelegate(Never, Restricted) {
		t.Fatal("Never cannot delegate to Restricted")
	}
	if CanDelegate(Never, Approved) {
		t.Fatal("Never cannot delegate to Approved")
	}
	if !CanDelegate(Never, Never) {
		t.Fatal("Never can delegate to Never")
	}
}

func TestLevelToDecision(t *testing.T) {
	tests := []struct {
		level    PermissionLevel
		expected string
	}{
		{Never, "DENY"},
		{Restricted, "ASK"},
		{Approved, "ALLOW"},
		{PermissionLevel(99), "DENY"},
	}
	for _, tt := range tests {
		if got := LevelToDecision(tt.level); got != tt.expected {
			t.Fatalf("LevelToDecision(%v) = %q, want %q", tt.level, got, tt.expected)
		}
	}
}

func TestDecisionToLevel(t *testing.T) {
	tests := []struct {
		decision string
		expected PermissionLevel
	}{
		{"ALLOW", Approved},
		{"ASK", Restricted},
		{"DENY", Never},
		{"UNKNOWN", Never},
	}
	for _, tt := range tests {
		if got := DecisionToLevel(tt.decision); got != tt.expected {
			t.Fatalf("DecisionToLevel(%q) = %v, want %v", tt.decision, got, tt.expected)
		}
	}
}

func TestPermissionLevelString(t *testing.T) {
	if Never.String() != "Never" {
		t.Fatal("Never.String() should be 'Never'")
	}
	if Restricted.String() != "Restricted" {
		t.Fatal("Restricted.String() should be 'Restricted'")
	}
	if Approved.String() != "Approved" {
		t.Fatal("Approved.String() should be 'Approved'")
	}
}
