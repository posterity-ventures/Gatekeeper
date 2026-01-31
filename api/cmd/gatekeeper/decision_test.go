package main

import "testing"

func TestShouldTokenOverride(t *testing.T) {
	if !shouldTokenOverride("ASK", "DISRUPTIVE") {
		t.Fatalf("expected ASK/DISRUPTIVE to be overridable")
	}
	if shouldTokenOverride("DENY", "SENSITIVE") {
		t.Fatalf("expected DENY/SENSITIVE to not be overridable")
	}
	if shouldTokenOverride("ASK", "BLOCKED") {
		t.Fatalf("expected ASK/BLOCKED to not be overridable")
	}
}
