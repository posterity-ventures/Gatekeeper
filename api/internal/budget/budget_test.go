package budget

import "testing"

func TestBudgetRecordAndExhaust(t *testing.T) {
	store := NewStore()
	b := store.GetOrInit("session-1", BudgetLimits{MaxCostUSD: 10.0})

	ok, _ := b.Record(3.0, 0, 0)
	if !ok {
		t.Fatal("expected budget not exceeded after $3")
	}
	if !b.HasRemaining() {
		t.Fatal("expected budget has remaining")
	}

	ok, _ = b.Record(5.0, 0, 0)
	if !ok {
		t.Fatal("expected budget not exceeded after $8")
	}

	ok, msg := b.Record(3.0, 0, 0)
	if ok {
		t.Fatal("expected budget exceeded after $11")
	}
	if msg == "" {
		t.Fatal("expected non-empty message")
	}
	if b.HasRemaining() {
		t.Fatal("expected budget exhausted")
	}
}

func TestBudgetTokenLimits(t *testing.T) {
	store := NewStore()
	b := store.GetOrInit("session-2", BudgetLimits{MaxInputTokens: 1000, MaxOutputTokens: 500})

	ok, _ := b.Record(0, 500, 200)
	if !ok {
		t.Fatal("expected budget not exceeded")
	}

	ok, _ = b.Record(0, 600, 100)
	if ok {
		t.Fatal("expected input token budget exceeded")
	}
}

func TestBudgetSummary(t *testing.T) {
	store := NewStore()
	b := store.GetOrInit("session-3", BudgetLimits{MaxCostUSD: 10.0})
	b.Record(3.5, 0, 0)

	s := b.Summary()
	if s.MaxCostUSD != 10.0 {
		t.Fatalf("expected max $10, got %.2f", s.MaxCostUSD)
	}
	if s.ConsumedCostUSD != 3.5 {
		t.Fatalf("expected consumed $3.50, got %.2f", s.ConsumedCostUSD)
	}
	if s.RemainingCostUSD != 6.5 {
		t.Fatalf("expected remaining $6.50, got %.2f", s.RemainingCostUSD)
	}
	if s.PercentUsed != 35.0 {
		t.Fatalf("expected 35%% used, got %.1f%%", s.PercentUsed)
	}
	if s.Exhausted {
		t.Fatal("expected not exhausted")
	}
}

func TestBudgetGetOrInitReturnsExisting(t *testing.T) {
	store := NewStore()
	b1 := store.GetOrInit("session-4", BudgetLimits{MaxCostUSD: 5.0})
	b1.Record(2.0, 0, 0)
	b2 := store.GetOrInit("session-4", BudgetLimits{MaxCostUSD: 100.0})
	if b1 != b2 {
		t.Fatal("expected same budget instance")
	}
	s := b2.Summary()
	if s.MaxCostUSD != 5.0 {
		t.Fatal("expected original max cost")
	}
}

func TestBudgetGetNonExistent(t *testing.T) {
	store := NewStore()
	b := store.Get("nonexistent")
	if b != nil {
		t.Fatal("expected nil for nonexistent session")
	}
}

func TestBudgetNoBudgetSet(t *testing.T) {
	store := NewStore()
	b := store.GetOrInit("session-5", BudgetLimits{})
	ok, _ := b.Record(100.0, 999999, 999999)
	if !ok {
		t.Fatal("expected no limit when no budget set")
	}
	if !b.HasRemaining() {
		t.Fatal("expected always remaining when no budget set")
	}
}
