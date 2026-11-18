package db

import "testing"

func TestApplyBudgetDefaults(t *testing.T) {
	SetGlobalTaskBudget(7200, 1800, 1, false)
	t.Cleanup(func() {
		SetGlobalTaskBudget(DefaultTaskTimeoutSeconds, DefaultNoResultSeconds, DefaultNoResultMinFindings, false)
	})

	// A caller that leaves everything at zero gets the platform defaults — no
	// task can be created with both clocks off.
	o := TaskCreateOptions{}
	applyBudgetDefaults(&o)
	if o.TimeoutSeconds != 7200 || o.NoResultSeconds != 1800 || o.NoResultMinFindings != 1 {
		t.Fatalf("defaults not applied: %+v", o)
	}
	// Explicit caller values win.
	explicit := TaskCreateOptions{TimeoutSeconds: 600, NoResultSeconds: 300, NoResultMinFindings: 3}
	applyBudgetDefaults(&explicit)
	if explicit.TimeoutSeconds != 600 || explicit.NoResultSeconds != 300 || explicit.NoResultMinFindings != 3 {
		t.Fatalf("explicit values overwritten: %+v", explicit)
	}
	// Unbounded runs need a deliberate opt-in.
	SetGlobalTaskBudget(0, 0, 1, true)
	unbounded := TaskCreateOptions{}
	applyBudgetDefaults(&unbounded)
	if unbounded.TimeoutSeconds != 0 || unbounded.NoResultSeconds != 0 {
		t.Fatalf("opt-in unbounded was overridden: %+v", unbounded)
	}
}

func TestLooksLikeQuotaExhausted(t *testing.T) {
	yes := []string{
		`openai: status 402: {"error":{"message":"Insufficient Balance (request_id: x)"}}`,
		"insufficient_quota",
		"余额不足",
	}
	for _, s := range yes {
		if !LooksLikeQuotaExhausted(s) {
			t.Fatalf("should be treated as exhausted: %q", s)
		}
	}
	no := []string{
		"429 too many requests",
		"status 500 internal server error",
		"context deadline exceeded",
	}
	for _, s := range no {
		if LooksLikeQuotaExhausted(s) {
			t.Fatalf("must NOT stop the task: %q", s)
		}
	}
}
