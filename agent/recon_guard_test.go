package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func reconStep(tool, detail string) db.Activity {
	return db.Activity{Kind: "tool_use", Tool: tool, Summary: firstLine(tool+" "+detail, 200), Detail: detail}
}

// reconCalls is assessRecon's input as the planner round reads it: a recorded step
// becomes a call, and a lookup carries the target it was aimed at.
func reconCalls(steps ...db.Activity) []reconCall {
	var out []reconCall
	for _, st := range steps {
		if st.Kind != "tool_use" || st.Tool == "" || st.IsError {
			continue
		}
		call := reconCall{Tool: st.Tool}
		if reconLookupTools[st.Tool] {
			call.Target = reconTargetOf(st.Tool, st.Detail)
		}
		out = append(out, call)
	}
	return out
}

// (a) 27 lookups and 0 attack calls on one asset MUST warn (#289 pattern).
func TestReconRepeatFiresOnLookupOnlyTrace(t *testing.T) {
	var steps []db.Activity
	for i := 0; i < 27; i++ {
		steps = append(steps, reconStep("traffic_search", `{"host":"107.172.96.177:8082","contains":"api"}`))
	}
	got := assessRecon(reconCalls(steps...))
	if !got.PhasedIn || got.Lookups != 27 {
		t.Fatalf("lookups = %d (phased_in=%v), want 27", got.Lookups, got.PhasedIn)
	}
	if len(got.Repeats) != 1 || got.Repeats[0].Target != "107.172.96.177:8082" || got.Repeats[0].Count != 27 {
		t.Fatalf("repeats = %+v, want one target with 27 lookups", got.Repeats)
	}
	if got.Repeats[0].Tool != "traffic_search" {
		t.Fatalf("last tool = %q, want traffic_search", got.Repeats[0].Tool)
	}
	block := renderReconRepeatBlock(got)
	if !strings.Contains(block, "107.172.96.177:8082") || !strings.Contains(block, "27회") || !strings.Contains(block, "http_probe") {
		t.Fatalf("planner warning must name the target, the count and an attack tool: %q", block)
	}
}

// (b) A single lookup is normal recon: no warning.
func TestReconRepeatIgnoresSingleLookup(t *testing.T) {
	got := assessRecon(reconCalls(
		reconStep("traffic_search", `{"host":"10.0.0.5"}`),
	))
	if len(got.Repeats) != 0 {
		t.Fatalf("one lookup must not repeat: %+v", got.Repeats)
	}
	if block := renderReconRepeatBlock(got); block != "" {
		t.Fatalf("no repeat, no warning block: %q", block)
	}
}

// (c) An attack call BEFORE the repeat does not cover it: from the first lookup
// onward only lookups were recorded, so the stall is still reported.
func TestReconRepeatFiresWhenAttackComesBeforeRepeat(t *testing.T) {
	got := assessRecon(reconCalls(
		reconStep("http_probe", `{"paths":["/"]}`),
		reconStep("traffic_search", `{"host":"a.example"}`),
		reconStep("traffic_search", `{"host":"a.example"}`),
	))
	if len(got.Repeats) != 1 || got.Repeats[0].Count != 2 {
		t.Fatalf("lookups after the last attack call must warn: %+v", got.Repeats)
	}
}

// (d) An attack call after the repeat started clears the warning.
func TestReconRepeatClearsAfterAttackTool(t *testing.T) {
	got := assessRecon(reconCalls(
		reconStep("traffic_search", `{"host":"a.example"}`),
		reconStep("traffic_search", `{"host":"a.example"}`),
		reconStep("traffic_get", `{"id":"x"}`),
		reconStep("http_probe", `{"paths":["/login"]}`),
		reconStep("traffic_search", `{"host":"a.example"}`),
	))
	if len(got.Repeats) != 0 {
		t.Fatalf("attack after the repeat must clear it: %+v", got.Repeats)
	}
	if block := renderReconRepeatBlock(got); block != "" {
		t.Fatalf("cleared repeat must add no block: %q", block)
	}
}

// (e) Lookups on different assets do not add up: each target is counted alone.
func TestReconRepeatCountsPerTarget(t *testing.T) {
	got := assessRecon(reconCalls(
		reconStep("traffic_search", `{"host":"a.example"}`),
		reconStep("traffic_search", `{"host":"b.example"}`),
		reconStep("list_assets", `{"dsl":"c.example"}`),
	))
	if len(got.Repeats) != 0 {
		t.Fatalf("one lookup per target must not repeat: %+v", got.Repeats)
	}
}

// (f) The host key folds scheme, path, query and a default port.
func TestReconTargetFoldsHostForms(t *testing.T) {
	for _, in := range []string{
		`{"host":"http://10.1.2.3:8082/api/login?x=1"}`,
		`{"host":"10.1.2.3:8082"}`,
		`{"host":"HTTP://10.1.2.3:8082/"}`,
	} {
		if got := reconTargetOf("traffic_search", in); got != "10.1.2.3:8082" {
			t.Fatalf("reconTargetOf(%s) = %q, want 10.1.2.3:8082", in, got)
		}
	}
	if got := reconTargetOf("traffic_search", `{"host":"https://a.example/login"}`); got != "a.example" {
		t.Fatalf("default ports must fold: %q", got)
	}
	if got := reconTargetOf("traffic_get", `{"id":"abc"}`); got != "" {
		t.Fatalf("a flow id is not a target: %q", got)
	}
	if got := reconTargetOf("list_assets", `{"dsl":"port==8082 AND technology=nginx"}`); got != "port==8082 and technology=nginx" {
		t.Fatalf("asset dsl is the lookup target: %q", got)
	}
}

// (g) The round block is empty when the read fails — a failed read is never turned
// into a warning on its own.
func TestReconRoundBlockSilentWithoutStore(t *testing.T) {
	if block := reconRoundBlock(NewToolSet(nil, "planner")); block != "" {
		t.Fatalf("no store must add no block: %q", block)
	}
}

// (h) The tool reports the verdict and never blocks anything; with no store it
// answers verified=false instead of an empty "no repeat".
func TestReconGuardToolWithoutStore(t *testing.T) {
	plain := NewToolSet(nil, "planner")
	res, err := plain.reconGuardTool().Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "任务上下文") {
		t.Fatalf("nil store must refuse: %q", res.Flatten())
	}
}

// (i) The guard's tool list must match the lookup tools that actually exist: a
// renamed traffic tool would otherwise silently stop counting.
func TestReconLookupToolNamesMatchToolCatalog(t *testing.T) {
	names := reconLookupToolNames()
	for _, want := range []string{"list_assets", "traffic_search", "traffic_get"} {
		found := false
		for _, n := range names {
			if n == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("lookup tool %q missing from %v", want, names)
		}
	}
	if len(reconAttackTools) == 0 || reconAttackTools[0] != "http_probe" {
		t.Fatalf("warning must point at http_probe first, got %v", reconAttackTools)
	}
}

// (j) No repeat means no block: the planner round gets no recon warning.
func TestReconRoundWarningEmptyWithoutRepeatInPlannerInput(t *testing.T) {
	if block := renderReconRepeatBlock(reconAssessment{}); block != "" {
		t.Fatalf("no repeat must add nothing to the planner input: %q", block)
	}
}
