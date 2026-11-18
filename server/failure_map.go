package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// maxFailureMapIntents is how many unfinished intents one failure map names in
// its "unfinished directions" column; the newest are kept.
const maxFailureMapIntents = 300

// failureMapDTO is GET /api/tasks/{id}/failure-map. It answers, for the next
// task's planner, "which paths were blocked, what was tried, what is left":
//
//   - paths: every path that answered 403/404 with the ladder rungs evidenced
//     and the concrete remaining forms (agent.BuildBypassFailureMap — the same
//     gate logic as bypass_debt).
//   - unfinished_intents: intents that ended without a confirmed result, so a
//     next task knows which directions were never closed.
//
// verified=false means the recorded traffic could not be read; paths is then
// empty and note says why — it must never read as "nothing was blocked".
type failureMapDTO struct {
	TaskID            string                `json:"task_id"`
	Verified          bool                  `json:"verified"`
	Note              string                `json:"note,omitempty"`
	Summary           failureMapSummary     `json:"summary"`
	Paths             []agent.BypassPath    `json:"paths"`
	UnfinishedIntents []failureMapIntentDTO `json:"unfinished_intents"`
	Limits            failureMapLimits      `json:"limits"`
}

type failureMapSummary struct {
	BlockedPaths int `json:"blocked_paths"`
	OpenPaths    int `json:"open_paths"`
	ClosedPaths  int `json:"closed_paths"`
	Forbidden    int `json:"status_403"`
	NotFound     int `json:"status_404"`
	Unfinished   int `json:"unfinished_intents"`
}

type failureMapIntentDTO struct {
	ID            int64  `json:"id"`
	State         string `json:"state"`
	Summary       string `json:"summary"`
	BlockedReason string `json:"blocked_reason,omitempty"`
}

type failureMapLimits struct {
	PerHostSearch int `json:"per_host_search"`
	RequiredSteps int `json:"required_steps"`
	VariantBudget int `json:"variant_budget"`
	IntentsRead   int `json:"intents_read"`
}

func failureMapLimitsOf() failureMapLimits {
	return failureMapLimits{
		PerHostSearch: maxBypassSearch,
		RequiredSteps: agent.BypassRequiredSteps,
		VariantBudget: agent.BypassVariantBudget,
		IntentsRead:   maxFailureMapIntents,
	}
}

// failureMapOf builds the map from the task's recorded traffic. Both the API
// and the report section read through here, so they can never disagree.
func (s *Server) failureMapOf(t *Task, taskID int64) failureMapDTO {
	dto := failureMapDTO{
		TaskID:            t.ID,
		Paths:             []agent.BypassPath{},
		UnfinishedIntents: []failureMapIntentDTO{},
		Limits:            failureMapLimitsOf(),
	}
	if s.m == nil || s.m.Traffic() == nil || !s.m.TrafficEnabled() {
		dto.Note = errTrafficOff.Error()
		return dto
	}
	ts := agent.NewToolSet(t.Store, "failure-map")
	ts.SetTaskID(taskID)
	ts.SetBypassResolver(s.bypassOutcomes)
	fm, verified, _, note := ts.BypassFailureMap()
	dto.Verified, dto.Note = verified, note
	if fm.Paths != nil {
		dto.Paths = fm.Paths
	}
	dto.UnfinishedIntents = failureMapUnfinishedIntents(t)
	dto.Summary = failureMapSummaryOf(dto.Paths, dto.UnfinishedIntents)
	return dto
}

func failureMapSummaryOf(paths []agent.BypassPath, unfinished []failureMapIntentDTO) failureMapSummary {
	sum := failureMapSummary{BlockedPaths: len(paths), Unfinished: len(unfinished)}
	for _, p := range paths {
		if p.Closed {
			sum.ClosedPaths++
		} else {
			sum.OpenPaths++
		}
		for _, st := range p.Statuses {
			switch st.Status {
			case http.StatusForbidden:
				sum.Forbidden += st.Count
			case http.StatusNotFound:
				sum.NotFound += st.Count
			}
		}
	}
	return sum
}

// failureMapUnfinishedIntents lists intents that ended without a confirmed
// result (blocked / exhausted / stopped), newest first. A read failure yields an
// empty list: the blocked paths are the deliverable, this column is context.
func failureMapUnfinishedIntents(t *Task) []failureMapIntentDTO {
	out := []failureMapIntentDTO{}
	nodes, err := t.Store.ListByKind(db.KindIntent, 5000)
	if err != nil {
		return out
	}
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
	for _, n := range nodes {
		if n == nil || (n.State != "blocked" && n.State != "exhausted" && n.State != "stopped") {
			continue
		}
		out = append(out, failureMapIntentDTO{
			ID: n.ID, State: n.State, Summary: failureMapIntentSummary(n), BlockedReason: n.BlockedReason,
		})
		if len(out) >= maxFailureMapIntents {
			break
		}
	}
	return out
}

// failureMapIntentSummary reads the intent payload's summary field.
func failureMapIntentSummary(n *db.Node) string {
	var p struct {
		Summary string `json:"summary"`
	}
	if len(n.Payload) > 0 {
		_ = json.Unmarshal(n.Payload, &p)
	}
	return strings.TrimSpace(p.Summary)
}

// failureMapReportRows converts the map into the report section's rows.
func failureMapReportRows(dto failureMapDTO) (rows []report.FailureMapRow, verified bool, note string) {
	for _, p := range dto.Paths {
		statuses := make([]string, 0, len(p.Statuses))
		for _, st := range p.Statuses {
			statuses = append(statuses, fmt.Sprintf("%d×%d", st.Status, st.Count))
		}
		rows = append(rows, report.FailureMapRow{
			Path:      p.Path,
			Statuses:  strings.Join(statuses, ", "),
			StepsDone: p.Steps,
			Remaining: p.Remaining,
			Closed:    p.Closed,
		})
	}
	return rows, dto.Verified, dto.Note
}

// taskFailureMap serves GET /api/tasks/{id}/failure-map.
func (s *Server) taskFailureMap(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, s.failureMapOf(t, taskID))
}
