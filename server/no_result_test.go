package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestCheckNoResultCheckpointRealDB pins the checkpoint semantics end to end:
// a task below the bar stops once, and the stamp makes the decision one-shot
// (a later finding cannot silently un-stop a persisted stop).
func TestCheckNoResultCheckpointRealDB(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("no-result test", "no-result test goal", db.TaskCreateOptions{
		NoResultSeconds: 60, NoResultMinFindings: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})

	count, stop, checked, err := d.CheckNoResultCheckpoint(t.Context(), task.ID, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 || !stop || checked == nil {
		t.Fatalf("task below the bar must stop: count=%d stop=%v checked=%v", count, stop, checked)
	}
	if _, again, _, err := d.CheckNoResultCheckpoint(t.Context(), task.ID, 2, ""); err != nil || again {
		t.Fatalf("checkpoint must not re-fire after the stamp: again=%v err=%v", again, err)
	}
}
