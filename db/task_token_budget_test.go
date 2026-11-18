package db

import "testing"

func TestApplyTokenBudgetDefaults(t *testing.T) {
	SetGlobalMaxInputTokens(12_000_000)
	t.Cleanup(func() { SetGlobalMaxInputTokens(DefaultMaxInputTokens) })

	o := TaskCreateOptions{}
	applyTokenBudgetDefaults(&o)
	if o.MaxInputTokens != 12_000_000 {
		t.Fatalf("platform cap not applied: %d", o.MaxInputTokens)
	}
	explicit := TaskCreateOptions{MaxInputTokens: 3_000_000}
	applyTokenBudgetDefaults(&explicit)
	if explicit.MaxInputTokens != 3_000_000 {
		t.Fatalf("explicit cap overwritten: %d", explicit.MaxInputTokens)
	}
	SetGlobalMaxInputTokens(0)
	off := TaskCreateOptions{}
	applyTokenBudgetDefaults(&off)
	if off.MaxInputTokens != 0 {
		t.Fatalf("operator-disabled cap was not honoured: %d", off.MaxInputTokens)
	}
}

func TestSetGlobalMaxInputTokensClampsNegative(t *testing.T) {
	t.Cleanup(func() { SetGlobalMaxInputTokens(DefaultMaxInputTokens) })
	SetGlobalMaxInputTokens(-5)
	if got := GlobalMaxInputTokens(); got != 0 {
		t.Fatalf("negative cap should clamp to 0, got %d", got)
	}
}
