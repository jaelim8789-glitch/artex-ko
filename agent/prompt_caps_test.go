package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// applySnapshotCaps is the pure (DB-free) version of graphOverviewData's capping
// pass: per-summary rune cap + per-list rune budget + the *_omitted notice. It
// exists so the prompt-size measurement is reproducible without PostgreSQL.
func applySnapshotCaps(data map[string]any) map[string]any {
	capList := func(key, what, how string, runes int) {
		list, ok := data[key].([]map[string]any)
		if !ok {
			return
		}
		for _, m := range list {
			for f, v := range m {
				m[f] = capSummaryRunes(v)
			}
		}
		kept, dropped := capOverviewItems(list, 0, runes)
		data[key] = kept
		if n := omittedNotice(dropped, what, how); n != "" {
			data[key+"_omitted"] = n
		}
	}
	// intents share one budget, in the same order as graphOverviewData; a slice is
	// reserved for recent_done so disk-bound dedup never gets starved.
	budget := plannerPromptIntentsRunes - plannerPromptRecentRunes
	capList("running_intents", " running 意图", "node_detail(id)", budget)
	cost, _ := overviewListRunes(data["running_intents"].([]map[string]any))
	budget -= cost
	capList("open_intents", " open 意图", "node_detail(id)", budget)
	capList("recent_done_intents", " 已结束意图", "node_detail(id)", plannerPromptRecentRunes)
	capList("recent_facts", " 事实（recent_facts 只给最新一窗）", "list_facts", plannerPromptFactsRunes)
	capList("finding_list", " 漏洞（finding_list 只给最新一窗）", "list_findings", plannerPromptFindingRunes)
	capList("goals", " 目标（本轮态势只带前几条）", "list_goals / node_detail(id)", plannerPromptGoalsRunes)
	capList("hints", " 战略提示（hints）", "node_detail(id)", plannerPromptHintsRunes)
	return data
}

// snapshotNoCaps strips every cap from a snapshot: the *_omitted notice fields,
// the per-summary rune cap, and the per-list rune budget. It reproduces the
// pre-cap payload from the capped one (same entries, same order), so the
// before/after prompt length below is measured on ONE fixture — the only thing
// varying is the capping policy.
func snapshotNoCaps(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		if strings.HasSuffix(k, "_omitted") {
			continue
		}
		list, ok := v.([]map[string]any)
		if !ok {
			out[k] = v
			continue
		}
		raw := make([]map[string]any, 0, len(list))
		for _, m := range list {
			cp := make(map[string]any, len(m))
			for mk, mv := range m {
				if s, ok := mv.(string); ok {
					cp[mk] = strings.TrimSuffix(s, "…")
					continue
				}
				cp[mk] = mv
			}
			raw = append(raw, cp)
		}
		out[k] = raw
	}
	return out
}

// fakeLongTaskSnapshot builds a DB-free graph_overview-shaped snapshot that looks
// like a long-running engagement: item counts at the real caps (facts 200 → window
// 20, findings 40 → window 10, intents 60 → 30 open + 12 recent_done, goals 20,
// hints 15) with real-world-sized summaries (a worker fact summary measured at
// ~400 runes in our transcripts).
func fakeLongTaskSnapshot(summaryRunes int) map[string]any {
	mk := func(n int, tag, state string) []map[string]any {
		out := make([]map[string]any, 0, min(n, 20))
		for i := 0; i < n; i++ {
			s := fmt.Sprintf("%s-%d ", tag, i)
			if r := summaryRunes - len([]rune(s)); r > 0 {
				s += strings.Repeat("长摘要测试内容。", r/8+1)
			}
			if len([]rune(s)) > summaryRunes {
				s = string([]rune(s)[:summaryRunes])
			}
			out = append(out, map[string]any{"id": i + 1, "state": state, "summary": s})
		}
		return out
	}
	return map[string]any{
		"recent_facts":        mk(20, "fact", "confirmed"),
		"finding_list":        mk(10, "finding", "confirmed"),
		"open_intents":        mk(30, "open-intent", "open"),
		"running_intents":     []map[string]any{},
		"recent_done_intents": mk(12, "done-intent", "done"),
		"goals":               mk(5, "goal", "open"),
		"hints":               mk(5, "hint", "open"),
		"frontier_open":       30,
		"done_intents_total":  900,
		"facts":               200,
		"findings_total":      40,
	}
}

// TestGraphOverviewCapsPromptSize measures the per-round prompt block before vs
// after the cap policy (issue #137: the same oversized snapshot was re-sent every
// planner round / worker run). DB-free so it runs in any environment.
func TestGraphOverviewCapsPromptSize(t *testing.T) {
	for _, summaryRunes := range []int{400, 1_200} {
		raw := fakeLongTaskSnapshot(summaryRunes)
		capped := applySnapshotCaps(fakeLongTaskSnapshot(summaryRunes))

		before := len([]rune(renderGraphOverview(raw)))
		after := len([]rune(renderGraphOverview(capped)))
		t.Logf("요약 %4d rune 고정 | 정책 전 %6d rune (~%5.1f킬로토큰) → 정책 후 %5d rune (~%4.1f킬로토큰) | %.1f%% 감소",
			summaryRunes, before, float64(before)/3/1000, after, float64(after)/3/1000,
			100*(1-float64(after)/float64(before)))

		if after >= before {
			t.Fatalf("capped snapshot must be smaller: before=%d after=%d", before, after)
		}
		// Ceiling = per-list budgets + the fixed framing/non-list fields.
		ceiling := plannerPromptIntentsRunes + plannerPromptFactsRunes + plannerPromptFindingRunes +
			plannerPromptGoalsRunes + plannerPromptHintsRunes + 4_000
		if after > ceiling {
			t.Fatalf("capped planner snapshot %d runes exceeds ceiling %d", after, ceiling)
		}
		// Every list that had more entries than fit must say how many it cut.
		for _, k := range []string{"recent_facts", "finding_list", "open_intents", "recent_done_intents"} {
			notice, ok := capped[k+"_omitted"].(string)
			if !ok || !strings.Contains(notice, "省略") {
				t.Fatalf("%s must carry an explicit omission notice, got %#v", k, capped[k+"_omitted"])
			}
			if len(capped[k].([]map[string]any)) == 0 {
				t.Fatalf("%s kept window must not be empty", k)
			}
		}
		if notice, _ := capped["recent_facts_omitted"].(string); !strings.Contains(notice, "list_facts") {
			t.Fatalf("recent_facts notice must name list_facts: %q", notice)
		}
		if notice, _ := capped["finding_list_omitted"].(string); !strings.Contains(notice, "list_findings") {
			t.Fatalf("finding_list notice must name list_findings: %q", notice)
		}
		// Summaries are rune-capped (valid UTF-8, ellipsis marks the cut).
		for _, f := range capped["recent_facts"].([]map[string]any) {
			s, _ := f["summary"].(string)
			if r := []rune(s); len(r) > plannerPromptSummaryRunes+1 || r[len(r)-1] != '…' {
				t.Fatalf("fact summary not rune-capped: %d runes", len(r))
			}
		}
		// Worker launch message = same snapshot; it must also carry the "cuts are
		// announced" hint.
		workerMsg := renderWorkerGraphOverview(applySnapshotCaps(fakeLongTaskSnapshot(summaryRunes)))
		if !strings.Contains(workerMsg, "*_omitted") || !strings.Contains(workerMsg, "共省略") {
			t.Fatalf("worker overview must tell the model cuts are announced")
		}
	}
}

// TestGraphOverviewShortTaskHasNoOmissionNotice pins the no-regression side: a
// snapshot whose lists all fit under the caps must look exactly like before — no
// *_omitted keys, no ellipsis.
func TestGraphOverviewShortTaskHasNoOmissionNotice(t *testing.T) {
	data := map[string]any{
		"recent_facts":        []map[string]any{{"id": 1, "state": "confirmed", "summary": "short fact"}},
		"open_intents":        []map[string]any{{"id": 2, "state": "open", "summary": "short intent"}},
		"recent_done_intents": []map[string]any{},
		"finding_list":        []map[string]any{},
		"running_intents":     []map[string]any{},
		"goals":               []map[string]any{{"id": 3, "state": "open", "text": "short goal"}},
		"hints":               []map[string]any{},
	}
	capped := applySnapshotCaps(data)
	for k := range capped {
		if strings.HasSuffix(k, "_omitted") {
			t.Fatalf("short task must not emit %s", k)
		}
	}
	raw, _ := json.Marshal(capped["recent_facts"])
	if !strings.Contains(string(raw), "short fact") || strings.Contains(string(raw), "…") {
		t.Fatalf("short fact summary must be untouched: %s", raw)
	}
	_ = db.KindFact // keep the db import (fixture parity with the DB-backed tests)
}
