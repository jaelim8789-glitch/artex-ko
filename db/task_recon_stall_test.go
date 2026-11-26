package db

import (
	"context"
	"fmt"
	"testing"
)

func TestReconStalledFalseForSmallTrace(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("recon stall small", "probe", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	stalled, err := d.ReconStalled(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stalled {
		t.Fatal("a task with almost no recorded calls must never be called stalled")
	}
}

func TestReconStalledDetectsLookupOnly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("recon stall real", "probe", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_ = d.DeleteTask(task.ID)
	})
	if _, err := d.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID); err != nil {
		t.Skipf("activity cleanup unavailable (%v) — skipping", err)
	}

	insert := func(tool string, n int) {
		for i := 0; i < n; i++ {
			if _, err := d.Exec(`INSERT INTO activity(exploration_id, worker, kind, tool, summary)
				VALUES($1,'worker','tool_use',$2,'x')`, task.ExplorationID, tool); err != nil {
				t.Skipf("activity insert unavailable (%v) — skipping", err)
			}
		}
	}

	insert("list_assets", ReconWindowSize)
	stalled, err := d.ReconStalled(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stalled {
		t.Fatalf("%d lookup-only calls must read as stalled", ReconWindowSize)
	}

	insert("http_probe", 1)
	stalled, err = d.ReconStalled(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stalled {
		t.Fatal("one attack call inside the window must clear the stall")
	}
	ctx := context.Background()
	ok, err := d.StopTaskForReconStall(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("first stop transition must report true")
	}
	var reason string
	if err := d.QueryRow(`SELECT stop_reason FROM tasks WHERE id=$1`, task.ID).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason != StopReasonReconStall {
		t.Fatalf("stop_reason: got %q want %q", reason, StopReasonReconStall)
	}
	if fmt.Sprint(StopReasonReconStall) != "recon_stall" {
		t.Fatal("stop reason must stay a stable string the UI can render")
	}
}
