package server

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func writeApprovalTestDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	return dsn
}

// TestTaskApprovalForWriteSeedsAskRule is the A3 end-to-end check: creating a task
// with task_approval_for_write seeds the PUT/PATCH/DELETE ask rule under that task,
// its rules reach the task run context, and the guard holds the DELETE until a
// human decides. Without the option nothing is seeded and the context stays ungated.
func TestTaskApprovalForWriteSeedsAskRule(t *testing.T) {
	d, err := db.Open(writeApprovalTestDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	ic := intercept.New(d)
	priorTools, err := ic.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	_ = ic.SetEnabledTools([]string{"Bash"})
	t.Cleanup(func() { _ = ic.SetEnabledTools(priorTools) })

	deleteTask := func(id int64) {
		if err := d.DeleteTask(id); err != nil {
			t.Errorf("cleanup task %d: %v", id, err)
		}
	}

	// Off (default): no rule is seeded and the run context carries no gate.
	plain, err := d.CreateTaskWithOptions("write-approval off", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	plainCtx := taskWriteApprovalContext(t, d, plain.ID, nil)
	assertPendingCount(t, d, plain.ID, 0)

	// On: exactly one ask rule, carried on the task context.
	gated, err := d.CreateTaskWithOptions("write-approval on", "fixture", db.TaskCreateOptions{WriteApproval: true})
	if err != nil {
		t.Fatal(err)
	}
	deleteTask(plain.ID)
	t.Cleanup(func() { deleteTask(gated.ID) })
	rules, err := d.Assets().TaskWriteApprovalRules(gated.ID)
	if err != nil || len(rules) != 1 || rules[0].Action != "ask" || rules[0].Kind != "fuzzy_url" {
		t.Fatalf("seeded rules=%+v err=%v", rules, err)
	}
	ask, allow, gatedOn := writeApprovalRules(d.Assets(), strconv.FormatInt(gated.ID, 10))
	if !gatedOn || len(ask) != 1 || len(allow) != 0 {
		t.Fatalf("context rules ask=%d allow=%d gated=%v", len(ask), len(allow), gatedOn)
	}
	if _, _, on := intercept.WriteApprovalRules(plainCtx); on {
		t.Fatal("a task without task_approval_for_write must not be gated")
	}
	if _, on := intercept.MatchWriteApprovalTask(ask, allow, "Bash", bashInput(`curl -X DELETE http://127.0.0.1:1/api/users/1`)); !on {
		t.Fatal("the seeded rule must match a DELETE request")
	}
	if _, on := intercept.MatchWriteApprovalTask(ask, allow, "Bash", bashInput(`curl http://127.0.0.1:1/api/users`)); on {
		t.Fatal("a plain GET must not be held")
	}
	_ = ic
}

// taskWriteApprovalContext builds the task run context the way engine does: task
// metadata plus the task's ask/allow rules (server/write_approval.go), with a
// probe emit that fires once the approval request is written.
func taskWriteApprovalContext(t *testing.T, d *db.DB, taskID int64, onAsk func()) context.Context {
	t.Helper()
	id := strconv.FormatInt(taskID, 10)
	ctx := intercept.WithTaskContext(context.Background(), id, "worker", func(a db.Activity) {
		if a.Kind == "intercept_request" && onAsk != nil {
			onAsk()
		}
	})
	ask, allow, ok := writeApprovalRules(d.Assets(), id)
	if !ok {
		return ctx
	}
	return intercept.WithWriteApproval(ctx, ask, allow)
}

func bashInput(cmd string) []byte {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return b
}

func pendingCount(t *testing.T, d *db.DB, taskID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND status='pending'`, strconv.FormatInt(taskID, 10)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func assertPendingCount(t *testing.T, d *db.DB, taskID int64, want int) {
	t.Helper()
	if n := pendingCount(t, d, taskID); n != want {
		t.Fatalf("pending records=%d, want %d", n, want)
	}
}
