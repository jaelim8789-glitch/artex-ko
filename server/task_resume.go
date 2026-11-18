package server

import (
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// resumeBlockedExhausted reopens every intent left in 'blocked' or 'exhausted'
// (both mean "stopped by an error, not finished") and revives the task so a
// worker re-claims them. Kept as the sibling of rerunBlocked, which only covers
// 'blocked': batch retry after a chain quota outage leaves exhausted intents
// behind, and per-intent rerun means clicking every single one.
// Kept graph writes (facts/findings/assets) and each worker transcript stay, so
// the rerun continues instead of restarting. Deliberately 'stopped' is NOT
// included: that is a human pause/cancel, not a retryable failure.
func (s *Server) resumeBlockedExhausted(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, errTaskDeletingIntentRerun)
		return
	}
	defer s.engine.decInflight(t.ID)
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" || intent.State == "exhausted" {
			copy := *intent
			before = append(before, &copy)
		}
	}
	n, err := t.Store.ReopenBlockedExhaustedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked/exhausted intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s 이어하기: blocked/exhausted 의도 %d건 재개", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}
