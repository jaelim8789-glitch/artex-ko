package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Recon guard (docs/TODO-LEDGER.md B2): on task #289 a worker spent its whole run
// on lookup tools — 27 calls, 0 attack tools — because "정찰 반복 금지" existed
// only as prompt text. This file makes the repeat checkable from what was
// ACTUALLY recorded in the work's trace, and warns the planner round.
//
// It only WARNS: nothing is blocked and no tool call is refused (the ledger's
// "강제는 하지 않고 경고만" — refusing lookups would push workers into payloads
// before they have read the form). The warning names the asset, the lookup count
// and the first attack tool to use instead.

// reconLookupTools are the read-only lookup tools a worker calls to look at what
// was already captured. Names match the host traffic tools (traffic.Tools) and
// the agent's own asset tools.
var reconLookupTools = map[string]bool{
	"traffic_search": true, "traffic_get": true, "traffic_blob": true,
	"list_assets": true, "list_untested_assets": true,
}

// reconAttackTools are the tools that put a request with an input on the wire.
// The warning points at the first one so "go attack" is actionable.
var reconAttackTools = []string{
	"http_probe", "jwt_attack", "sourcemap_hunt", "auth_session", "credential_extract",
}

// reconRepeatThreshold is how many lookups against ONE target before the round is
// warned: the first lookup informs, the second is already a repeat.
const reconRepeatThreshold = 2

// reconMaxReported bounds how many repeated targets one warning names.
const reconMaxReported = 5

// reconCall is one recorded lookup: the tool and the target it was aimed at.
type reconCall struct {
	Tool   string
	Target string
}

// reconRepeat is one target looked up reconRepeatThreshold+ times without a
// single attack tool call recorded after the repeat started.
type reconRepeat struct {
	Target string `json:"target"`
	Tool   string `json:"last_tool"`
	Count  int    `json:"lookups"`
	Since  int64  `json:"first_step_id"`
}

// reconAssessment is the guard's verdict for one work: lookups per target, and
// the targets that repeat without an attack call.
type reconAssessment struct {
	Lookups  int
	Repeats  []reconRepeat
	PhasedIn bool
}

// reconTargetOf extracts the asset a lookup was aimed at: the traffic tools key
// on host, the asset tools on dsl/type (or the ids they fetch). Empty input
// yields "" (counted under an unknown target, never grouped with a host).
func reconTargetOf(tool, input string) string {
	var a struct {
		Host string `json:"host"`
		DSL  string `json:"dsl"`
		Type string `json:"type"`
	}
	_ = json.Unmarshal([]byte(input), &a)
	switch tool {
	case "traffic_search", "traffic_get", "traffic_blob":
		if h := strings.ToLower(strings.TrimSpace(a.Host)); h != "" {
			return reconHost(h)
		}
	case "list_assets":
		if d := strings.TrimSpace(a.DSL); d != "" {
			return reconHost(d)
		}
		if t := strings.TrimSpace(a.Type); t != "" {
			return reconHost(t)
		}
	case "list_untested_assets":
		if t := strings.TrimSpace(a.Type); t != "" {
			return reconHost(t)
		}
	}
	return ""
}

// reconHost folds a host argument to the key lookups are counted under: scheme,
// path, query and a default port are dropped, so "http://IP:8082/login" and
// "IP:8082" are one target.
func reconHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	for _, p := range []string{":80", ":443"} {
		h = strings.TrimSuffix(h, p)
	}
	return h
}

// assessRecon builds the verdict from one work's recorded steps. Call slices are
// counted per target in recorded order; a target is reported when its lookups
// reach reconRepeatThreshold and no attack tool was matched after its first
// lookup — once the worker starts sending requests, the repeat is no longer a
// recon stall.
func assessRecon(calls []reconCall) reconAssessment {
	counts := map[string]int{}
	first := map[string]int{}
	lastTool := map[string]string{}
	var order []string
	for i, c := range calls {
		if c.Target == "" {
			continue
		}
		if counts[c.Target] == 0 {
			first[c.Target] = i
			order = append(order, c.Target)
		}
		counts[c.Target]++
		lastTool[c.Target] = c.Tool
	}
	out := reconAssessment{Lookups: len(calls)}
	for _, t := range order {
		if counts[t] < reconRepeatThreshold {
			continue
		}
		attacked := false
		for _, c := range calls[first[t]:] {
			if !reconLookupTools[c.Tool] {
				attacked = true
				break
			}
		}
		if attacked {
			continue
		}
		out.Repeats = append(out.Repeats, reconRepeat{Target: t, Tool: lastTool[t], Count: counts[t]})
	}
	sort.SliceStable(out.Repeats, func(i, j int) bool { return out.Repeats[i].Target < out.Repeats[j].Target })
	out.PhasedIn = len(calls) > 0
	return out
}

// recentWorkCalls reads the recorded tool calls of one work (oldest first). Lookups
// name the target they were aimed at; every other tool call is the attack side, so
// "did it attack after the second lookup" is judged from the trace and never from a
// fact summary.
func recentWorkCalls(ts *db.ExplorationStore, intentID int64) ([]reconCall, error) {
	acts, err := ts.ActivityTrace(intentID, 0)
	if err != nil {
		return nil, err
	}
	out := make([]reconCall, 0, len(acts))
	for i := range acts {
		if acts[i].Kind != "tool_use" || acts[i].Tool == "" || acts[i].IsError {
			continue
		}
		call := reconCall{Tool: acts[i].Tool}
		name := acts[i].Tool
		if i := strings.LastIndex(name, "__"); i >= 0 {
			name = name[i+2:]
		}
		if reconLookupTools[name] {
			call.Target = reconTargetOf(name, acts[i].Detail)
		}
		out = append(out, call)
	}
	return out, nil
}

// reconGuard is the per-round read: the recorded lookups of every work still
// running, folded into one assessment. A read error is returned, not hidden: a
// failed read must not read as "no repeat".
func (t *ToolSet) reconGuard() (reconAssessment, error) {
	if t.ts == nil {
		return reconAssessment{}, fmt.Errorf("recon guard: 探索图 없음")
	}
	intents, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
	if err != nil {
		return reconAssessment{}, err
	}
	var calls []reconCall
	for _, in := range intents {
		if in.State != "running" {
			continue
		}
		got, err := recentWorkCalls(t.ts, in.ID)
		if err != nil {
			return reconAssessment{}, err
		}
		calls = append(calls, got...)
	}
	return assessRecon(calls), nil
}

// recon_guard exposes the verdict as a read-only tool, so a round that missed
// the warning can re-read it.
func (t *ToolSet) reconGuardTool() actool.CoreTool {
	return t.readExpTool("recon_guard",
		"실행 중인 work 의 【녹화된 실행 기록】만으로 정찰(조회) 반복 여부를 판정합니다: 어떤 자산에 조회 도구(traffic_search/traffic_get/traffic_blob/list_assets/list_untested_assets)를 두 번 이상 쓰고 그 뒤에 공격 도구 호출이 하나도 없으면 반복으로 봅니다. 추측하지 않으며 아무것도 막지 않습니다(경고 전용). JSON: {verified, lookups, repeats:[{target,last_tool,lookups}], attack_tools}. repeats 가 비어 있지 않으면 그 자산은 조회를 멈추고 입력 지점에 payload 를 보내는 새 의도를 내십시오.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			assessment, err := t.reconGuard()
			if err != nil {
				return jsonResult(map[string]any{"verified": false, "lookups": 0, "repeats": []any{}, "note": err.Error()})
			}
			repeats := assessment.Repeats
			if repeats == nil {
				repeats = []reconRepeat{}
			}
			out := map[string]any{
				"verified": true, "lookups": assessment.Lookups,
				"repeat_threshold": reconRepeatThreshold,
				"repeats":          repeats,
				"lookup_tools":     reconLookupToolNames(),
				"attack_tools":     append([]string(nil), reconAttackTools...),
				"guidance":         "repeats 항목은 같은 자산을 조회만 반복한 work 입니다. planner: 그 work 에 steer_work 로 조회를 멈추고 공격 도구로 넘어가라고 지시하십시오. 강제 차단은 없습니다.",
			}
			if len(repeats) > reconMaxReported {
				out["repeats"] = repeats[:reconMaxReported]
				out["repeats_omitted"] = len(repeats) - reconMaxReported
			}
			return jsonResult(out)
		})
}

// reconLookupToolNames lists the lookup tools (sorted, for tool output).
func reconLookupToolNames() []string {
	names := make([]string, 0, len(reconLookupTools))
	for n := range reconLookupTools {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// renderReconRepeatBlock is the planner's round warning: a code-owned block
// naming the assets that were only looked up again. Empty when nothing repeats —
// the wording above the forced rule in planner's prompt is no longer the only
// guard.
func renderReconRepeatBlock(assessment reconAssessment) string {
	if len(assessment.Repeats) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n【정찰 게이트(코드 판정, 실행 기록 기준)】실행 중인 work 가 같은 자산을 조회 도구로만 %d회 이상 반복했습니다(%d회 경고 기준, 공격 도구 호출 0회). 정찰은 이미 끝난 것으로 봅니다 — 조회를 더 지시하지 말고, 아래 자산에 실제 payload 를 보내는 next 의도를 내십시오(또는 steer_work 로 조회 중단을 지시):",
		reconRepeatThreshold, reconRepeatThreshold)
	for i, r := range assessment.Repeats {
		if i >= reconMaxReported {
			fmt.Fprintf(&b, "\n- (및 %d건 더 — recon_guard 로 확인)", len(assessment.Repeats)-reconMaxReported)
			break
		}
		fmt.Fprintf(&b, "\n- %s — 조회 %d회(마지막 %s), 공격 도구 호출 없음", r.Target, r.Count, r.Tool)
	}
	b.WriteString("\n- 공격 도구 예: " + strings.Join(reconAttackTools, " / "))
	return b.String()
}

// reconRoundBlock is the per-round part: empty when there is no repeat, when the
// trace cannot be read, or when no work is running.
func reconRoundBlock(tsx *ToolSet) string {
	assessment, err := tsx.reconGuard()
	if err != nil {
		return ""
	}
	return renderReconRepeatBlock(assessment)
}
