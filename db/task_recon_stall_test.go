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

// TestStopTaskForReconStallSkipsArchived pins the 2026-11-26 side effect: the
// stall stop rewrote stop_reason on archived tasks 280 and 862 because the
// startup rescan still hands them to the watchdog.
func TestStopTaskForReconStallSkipsArchived(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("recon stop archived", "probe", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	if _, err := d.Exec(`UPDATE tasks SET archived_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	archived, err := d.TaskArchived(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !archived {
		t.Fatal("task must read as archived")
	}
	ok, err := d.StopTaskForReconStall(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("an archived task must never be stopped for a recon stall")
	}
	var reason string
	if err := d.QueryRow(`SELECT stop_reason FROM tasks WHERE id=$1`, task.ID).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason != "" {
		t.Fatalf("archived task stop_reason must stay untouched, got %q", reason)
	}
}

// TestReconStalledReproduces902 is the regression for the 2026-11-26 false stop:
// task 902 produced 8 findings and bench 8/10 through http_probe and
// report_finding, yet was stopped as recon_stall. Its real working mix must
// never read as stalled.
func TestReconStalledReproduces902(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("recon stall 902 regression", "probe", nil, 0, 0)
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

	// The tail of 902's real trace, newest last: mostly Bash/Write plus a lookup.
	for _, tool := range []string{"Bash", "list_assets", "Write", "Bash", "traffic_search", "Write", "Bash"} {
		insert(tool, 1)
	}
	insert("report_finding", 3)
	insert("http_probe", 3)
	insert("Bash", 26)

	stalled, err := d.ReconStalled(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stalled {
		t.Fatal("a task that is calling Bash/Write/http_probe/report_finding must never be called stalled")
	}
}

// TestReconStalledIgnoresNonToolRows keeps the window honest: result/text/round
// rows must not fill it and hide a real stall.
func TestReconStalledIgnoresNonToolRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("recon stall row kinds", "probe", nil, 0, 0)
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

	for i := 0; i < ReconWindowSize; i++ {
		if _, err := d.Exec(`INSERT INTO activity(exploration_id, worker, kind, tool, summary)
			VALUES($1,'worker','tool_use','list_assets','x')`, task.ExplorationID); err != nil {
			t.Skipf("activity insert unavailable (%v) — skipping", err)
		}
	}
	for i := 0; i < ReconWindowSize*2; i++ {
		if _, err := d.Exec(`INSERT INTO activity(exploration_id, worker, kind, summary)
			VALUES($1,'worker','result','y')`, task.ExplorationID); err != nil {
			t.Skipf("activity insert unavailable (%v) — skipping", err)
		}
	}

	stalled, err := d.ReconStalled(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stalled {
		t.Fatal("result rows must not hide a lookup-only stall")
	}
}
