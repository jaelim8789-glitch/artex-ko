package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func serveResume(t *testing.T, s *Server, taskID string) (int, map[string]any) {
	t.Helper()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskID+"/resume", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil && rec.Body.Len() > 0 {
		t.Fatalf("bad response body %q: %v", rec.Body.String(), err)
	}
	return rec.Code, body
}

func intentStates(t *testing.T, store *db.ExplorationStore) map[int64]string {
	t.Helper()
	nodes, err := store.ListByKind(db.KindIntent, 1000)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		out[n.ID] = n.State
	}
	return out
}

// The resume path must reopen blocked AND exhausted intents (an LLM chain outage
// leaves exhausted rows behind, which rerun-blocked ignores) while a human
// 'stopped' intent and a finished 'done' intent stay untouched. Facts the failed
// run already produced must survive the reopen.
func TestTaskResumeReopensBlockedAndExhaustedOnly(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("resume ledger", "resume blocked and exhausted intents", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
			t.Errorf("cleanup task %s: %v", task.ID, err)
		}
	}()

	addIntent := func(summary, state string) int64 {
		t.Helper()
		id, err := task.Store.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SetIntentState(id, state); err != nil {
			t.Fatal(err)
		}
		return id
	}
	blockedID := addIntent("blocked by network", "blocked")
	if err := task.Store.SetIntentBlockedReason(blockedID, "network_unavailable"); err != nil {
		t.Fatal(err)
	}
	exhaustedID := addIntent("exhausted chain", "exhausted")
	stoppedID := addIntent("paused by human", "stopped")
	doneID := addIntent("already finished", "done")
	factID, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "kept observation"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(doneID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, nil)
	code, body := serveResume(t, s, task.ID)
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%v", code, body)
	}
	if reopened, _ := body["reopened"].(float64); reopened != 2 {
		t.Fatalf("reopened=%v, want 2 (blocked+exhausted): %v", body["reopened"], body)
	}

	states := intentStates(t, task.Store)
	want := map[int64]string{
		blockedID:   "open",
		exhaustedID: "open",
		stoppedID:   "stopped",
		doneID:      "done",
	}
	for id, state := range want {
		if states[id] != state {
			t.Fatalf("intent %d state=%q, want %q (all=%v)", id, states[id], state, states)
		}
	}
	blockedNode, err := task.Store.GetNode(blockedID)
	if err != nil || blockedNode == nil || blockedNode.BlockedReason != "" {
		t.Fatalf("reopened intent kept a stale blocked reason: %+v err=%v", blockedNode, err)
	}
	if fact, err := task.Store.GetNode(factID); err != nil || fact == nil || fact.State == "deleted" {
		t.Fatalf("fact produced before resume was lost: %+v err=%v", fact, err)
	}
	if yields, err := task.Store.FactsYielded(doneID); err != nil || len(yields) != 1 || yields[0] != factID {
		t.Fatalf("yields edge for the finished intent was lost: %v err=%v", yields, err)
	}
}

// Nothing to resume must be a no-op 200 rather than a revival of the task.
func TestTaskResumeNoopWhenNothingReopenable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("resume empty", "only a finished intent", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
			t.Errorf("cleanup task %s: %v", task.ID, err)
		}
	}()
	id, err := task.Store.AddIntent(map[string]any{"summary": "done work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(id, "done"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, nil)
	code, body := serveResume(t, s, task.ID)
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%v", code, body)
	}
	if reopened, _ := body["reopened"].(float64); reopened != 0 {
		t.Fatalf("reopened=%v, want 0", body["reopened"])
	}
	if queued, _ := body["queued"].(bool); queued {
		t.Fatalf("a no-op resume queued the task: %v", body)
	}
}

// A stale task id must 404 instead of touching another task's intents.
func TestTaskResumeUnknownTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	code, _ := serveResume(t, s, "999999999")
	if code != http.StatusNotFound {
		t.Fatalf("status=%d, want 404", code)
	}
}
