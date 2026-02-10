package budget

import (
	"fmt"
	"sync"
)

// SessionBudget tracks consumption for a single session.
type SessionBudget struct {
	mu                                    sync.Mutex
	MaxCostUSD, ConsumedCostUSD           float64
	MaxInputTokens, ConsumedInputTokens   int64
	MaxOutputTokens, ConsumedOutputTokens int64
}

// BudgetLimits configures the budget caps for a session.
type BudgetLimits struct {
	MaxCostUSD      float64
	MaxInputTokens  int64
	MaxOutputTokens int64
}

// BudgetSummary is the API-facing budget status.
type BudgetSummary struct {
	MaxCostUSD         float64 `json:"max_cost_usd"`
	ConsumedCostUSD    float64 `json:"consumed_cost_usd"`
	RemainingCostUSD   float64 `json:"remaining_cost_usd"`
	MaxInputTokens     int64   `json:"max_input_tokens"`
	ConsumedInputTok   int64   `json:"consumed_input_tokens"`
	RemainingInputTok  int64   `json:"remaining_input_tokens"`
	MaxOutputTokens    int64   `json:"max_output_tokens"`
	ConsumedOutputTok  int64   `json:"consumed_output_tokens"`
	RemainingOutputTok int64   `json:"remaining_output_tokens"`
	PercentUsed        float64 `json:"percent_used"`
	Exhausted          bool    `json:"exhausted"`
}

// Store manages per-session budgets.
type Store struct {
	mu       sync.Mutex
	sessions map[string]*SessionBudget
}

// NewStore creates a new budget store.
func NewStore() *Store {
	return &Store{sessions: make(map[string]*SessionBudget)}
}

// GetOrInit returns the budget for a session, initializing it if needed.
func (s *Store) GetOrInit(sessionID string, limits BudgetLimits) *SessionBudget {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.sessions[sessionID]; ok {
		return b
	}
	b := &SessionBudget{
		MaxCostUSD:      limits.MaxCostUSD,
		MaxInputTokens:  limits.MaxInputTokens,
		MaxOutputTokens: limits.MaxOutputTokens,
	}
	s.sessions[sessionID] = b
	return b
}

// Get returns the budget for a session, or nil if not initialized.
func (s *Store) Get(sessionID string) *SessionBudget {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[sessionID]
}

// Record adds consumption and returns whether the budget is still within limits.
// If the budget is exceeded, returns false and an explanation string.
func (b *SessionBudget) Record(costUSD float64, inputTokens, outputTokens int64) (bool, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ConsumedCostUSD += costUSD
	b.ConsumedInputTokens += inputTokens
	b.ConsumedOutputTokens += outputTokens

	if b.MaxCostUSD > 0 && b.ConsumedCostUSD > b.MaxCostUSD {
		return false, fmt.Sprintf("cost budget exceeded: $%.2f of $%.2f", b.ConsumedCostUSD, b.MaxCostUSD)
	}
	if b.MaxInputTokens > 0 && b.ConsumedInputTokens > b.MaxInputTokens {
		return false, fmt.Sprintf("input token budget exceeded: %d of %d", b.ConsumedInputTokens, b.MaxInputTokens)
	}
	if b.MaxOutputTokens > 0 && b.ConsumedOutputTokens > b.MaxOutputTokens {
		return false, fmt.Sprintf("output token budget exceeded: %d of %d", b.ConsumedOutputTokens, b.MaxOutputTokens)
	}
	return true, ""
}

// HasRemaining returns true if the budget has not been exceeded.
func (b *SessionBudget) HasRemaining() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.MaxCostUSD > 0 && b.ConsumedCostUSD >= b.MaxCostUSD {
		return false
	}
	if b.MaxInputTokens > 0 && b.ConsumedInputTokens >= b.MaxInputTokens {
		return false
	}
	if b.MaxOutputTokens > 0 && b.ConsumedOutputTokens >= b.MaxOutputTokens {
		return false
	}
	return true
}

// Summary returns the current budget status for the API.
func (b *SessionBudget) Summary() BudgetSummary {
	b.mu.Lock()
	defer b.mu.Unlock()

	remainCost := b.MaxCostUSD - b.ConsumedCostUSD
	if remainCost < 0 {
		remainCost = 0
	}
	remainInput := b.MaxInputTokens - b.ConsumedInputTokens
	if remainInput < 0 {
		remainInput = 0
	}
	remainOutput := b.MaxOutputTokens - b.ConsumedOutputTokens
	if remainOutput < 0 {
		remainOutput = 0
	}

	var pctUsed float64
	if b.MaxCostUSD > 0 {
		pctUsed = (b.ConsumedCostUSD / b.MaxCostUSD) * 100
	} else if b.MaxInputTokens > 0 {
		pctUsed = (float64(b.ConsumedInputTokens) / float64(b.MaxInputTokens)) * 100
	} else if b.MaxOutputTokens > 0 {
		pctUsed = (float64(b.ConsumedOutputTokens) / float64(b.MaxOutputTokens)) * 100
	}
	if pctUsed > 100 {
		pctUsed = 100
	}

	exhausted := false
	if b.MaxCostUSD > 0 && b.ConsumedCostUSD >= b.MaxCostUSD {
		exhausted = true
	}
	if b.MaxInputTokens > 0 && b.ConsumedInputTokens >= b.MaxInputTokens {
		exhausted = true
	}
	if b.MaxOutputTokens > 0 && b.ConsumedOutputTokens >= b.MaxOutputTokens {
		exhausted = true
	}

	return BudgetSummary{
		MaxCostUSD:         b.MaxCostUSD,
		ConsumedCostUSD:    b.ConsumedCostUSD,
		RemainingCostUSD:   remainCost,
		MaxInputTokens:     b.MaxInputTokens,
		ConsumedInputTok:   b.ConsumedInputTokens,
		RemainingInputTok:  remainInput,
		MaxOutputTokens:    b.MaxOutputTokens,
		ConsumedOutputTok:  b.ConsumedOutputTokens,
		RemainingOutputTok: remainOutput,
		PercentUsed:        pctUsed,
		Exhausted:          exhausted,
	}
}
