package db

import (
	"context"
	"fmt"
	"testing"
)

func TestTokenBudgetCheckpoint(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("token budget", "spend cap", TaskCreateOptions{MaxInputTokens: 1000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	stored, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.MaxInputTokens != 1000 {
		t.Fatalf("max_input_tokens not persisted: %d", stored.MaxInputTokens)
	}

	for _, tok := range []int{400, 400} {
		if _, err := d.Exec(`INSERT INTO llm_usage(task_id, exploration_id, worker, input_tokens, ts)
			VALUES($1,$2,'worker',$3,now())`, fmt.Sprint(task.ID), fmt.Sprint(task.ExplorationID), tok); err != nil {
			t.Skipf("llm_usage insert unavailable (%v) — skipping", err)
		}
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID))
	})

	used, err := d.TaskInputTokens(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if used != 800 {
		t.Fatalf("input token sum: got %d want 800", used)
	}

	ctx := context.Background()
	stop, err := d.CheckTokenBudget(ctx, task.ID, used, stored.MaxInputTokens)
	if err != nil {
		t.Fatal(err)
	}
	if stop {
		t.Fatalf("800/1000 must not stop the task")
	}

	if _, err := d.Exec(`INSERT INTO llm_usage(task_id, exploration_id, worker, input_tokens, ts)
		VALUES($1,$2,'worker',300,now())`, fmt.Sprint(task.ID), fmt.Sprint(task.ExplorationID)); err != nil {
		t.Fatal(err)
	}
	used, err = d.TaskInputTokens(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	stop, err = d.CheckTokenBudget(ctx, task.ID, used, stored.MaxInputTokens)
	if err != nil {
		t.Fatal(err)
	}
	if !stop {
		t.Fatalf("1100/1000 must stop the task, got no stop")
	}
	var reason string
	if err := d.QueryRow(`SELECT stop_reason FROM tasks WHERE id=$1`, task.ID).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason != StopReasonTokenBudget {
		t.Fatalf("stop_reason: got %q want %q", reason, StopReasonTokenBudget)
	}
	again, err := d.CheckTokenBudget(ctx, task.ID, used, stored.MaxInputTokens)
	if err != nil {
		t.Fatal(err)
	}
	if again {
		t.Fatalf("second check must not claim the transition again")
	}
}

func TestTokenBudgetDisabledByZeroCap(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("no cap", "uncapped", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	stop, err := d.CheckTokenBudget(context.Background(), task.ID, 999_999_999, 0)
	if err != nil {
		t.Fatal(err)
	}
	if stop {
		t.Fatalf("cap 0 must never stop the task")
	}
}
