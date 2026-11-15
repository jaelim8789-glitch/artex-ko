package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/detect"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func itoa64(v int64) string { return strconv.FormatInt(v, 10) }

// DetectionCheckOpts configures the detection_check tool.
//
// The tool answers "would the target's own detectors have noticed what this task
// already sent?" by running the fork's detections/ corpus (Sigma + Suricata +
// indicators, see package detect) over the task's recorded traffic. Pure local
// matching: no request leaves the process.
type DetectionCheckOpts struct {
	Enabled bool
	// CorpusDir is the detections/ tree (default <repo>/detections).
	CorpusDir string
}

// DefaultDetectionCorpusDir is where the corpus sits relative to the working
// directory a `go run`/`go build` artex starts from.
const DefaultDetectionCorpusDir = "detections"

// detectionNoisyThreshold is the hit count above which a task's traffic counts
// as noisy. Any single hit already means a signature fired, so the verdict is
// noisy as soon as one rule (or several) matched — the threshold exists only to
// keep the wording stable if it is ever raised.
const detectionNoisyThreshold = 1

// DetectionExchange is one recorded request reduced to what detect.Match reads.
// server supplies it from the traffic store (see server/detection_check.go), so
// the agent package stays independent of the traffic store's SQLite layout.
type DetectionExchange struct {
	ID  string
	TS  int64
	URL string
	Raw string // raw request text (request line + heads + body prefix)
}

// RunDetectionCheck evaluates exchanges against the corpus at corpusDir and
// returns the JSON-ready result. A missing corpus is reported, not fatal.
func RunDetectionCheck(corpusDir string, exchanges []DetectionExchange) map[string]any {
	if strings.TrimSpace(corpusDir) == "" {
		corpusDir = DefaultDetectionCorpusDir
	}
	rules := detect.LoadCached(filepath.Clean(corpusDir))
	out := map[string]any{
		"evaluated":    len(exchanges),
		"hits":         []any{},
		"verdict":      "quiet",
		"rules_loaded": len(rules.Rules),
	}
	if w := rules.Warned; len(w) > 0 {
		out["warnings"] = w
	}
	if len(rules.Rules) == 0 && len(rules.Iocs) == 0 {
		out["note"] = "탐지 코퍼스(detections/)를 읽지 못했습니다. 조용함은 검증되지 않은 상태입니다."
		return out
	}
	hits := make([]any, 0, 8)
	// Per-rule tally so the guidance can name what fired most, not just once.
	byRule := map[string]int{}
	for _, ex := range exchanges {
		e := detect.Exchange{ID: ex.ID, TS: ex.TS, URL: ex.URL, Raw: ex.Raw}
		for _, h := range detect.Match(rules, e) {
			item := map[string]any{
				"rule_id":    h.RuleID,
				"matched_at": h.MatchedAt,
				"url":        h.URL,
			}
			if h.Severity != "" {
				item["severity"] = h.Severity
			}
			if h.Title != "" {
				item["title"] = h.Title
			}
			if h.Source != "" {
				item["source"] = h.Source
			}
			if len(h.RuleRefs) > 0 {
				item["indicator_refs"] = h.RuleRefs
			}
			if h.Exchange != "" {
				item["exchange_id"] = h.Exchange
			}
			hits = append(hits, item)
			byRule[h.RuleID]++
		}
	}
	out["hits"] = hits
	if len(hits) >= detectionNoisyThreshold {
		out["verdict"] = "noisy"
		out["hit_rules"] = byRule
		out["guidance"] = detectionGuidance(byRule)
	}
	return out
}

// detectionGuidance tells the worker what to change. It is instruction, not
// decoration: a noisy verdict must change the next requests, or the check is
// wasted tokens.
func detectionGuidance(byRule map[string]int) string {
	parts := make([]string, 0, len(byRule))
	for id, n := range byRule {
		parts = append(parts, fmt.Sprintf("%s×%d", id, n))
	}
	return "탐지가 잡혔습니다(" + strings.Join(parts, ", ") + "). 같은 요청을 반복하지 말고 더 조용한 접근으로 바꾸십시오: " +
		"① 요청 속도 낮추기(연속 요청 사이 지연, 병렬 축소, 큰 스캔은 나눠서), " +
		"② 경로·파라미터 분산(같은 디렉터리 연속 열거 회피, 다른 진입면으로 우회), " +
		"③ User-Agent 등 식별 가능한 고정 헤더 변경, " +
		"④ 고위험 요청(파괴적 명령·대량 열거)은 근거를 먼저 확인한 뒤 최소 횟수로만. " +
		"verdict=quiet 는 '탐지 안 됨'이 아니라 '적재된 규칙에 걸리지 않음'일 뿐이므로 안전을 뜻하지 않습니다."
}

// ScaffoldDetectionCheckTool returns the detection_check CoreTool. resolve
// supplies the exchanges for a task id (server side reads the recording proxy's
// store); a nil resolver or a read error is reported as a tool error.
func ScaffoldDetectionCheckTool(o DetectionCheckOpts, resolve func(taskID int64) ([]DetectionExchange, error)) actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id": map[string]any{
				"type":        "integer",
				"description": "확인할 작업 id(정수). 비우면 현재 작업.",
			},
			"limit": map[string]any{
				"type":        "integer",
				"description": "평가할 최근 HTTP exchange 수(기본 200, 최대 1000).",
			},
		},
	}
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var a struct {
			TaskID *int64 `json:"task_id"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Text("detection_check: 인자를 해석할 수 없습니다: " + err.Error()), nil
		}
		taskID := int64(0)
		current := RunInfoFrom(ctx).TaskID
		if a.TaskID != nil && *a.TaskID > 0 {
			// Cross-task isolation: a worker may only inspect the task it is
			// running for. Reading another engagement's recorded traffic would
			// leak that engagement's targets to this one.
			if current > 0 && *a.TaskID != current {
				return actool.Errorf("detection_check: 다른 작업(task " + itoa64(*a.TaskID) + ")의 트래픽은 확인할 수 없습니다. 현재 작업은 " + itoa64(current) + " 입니다"), nil
			}
			taskID = *a.TaskID
		} else if current > 0 {
			taskID = current
		}
		if taskID <= 0 {
			return actool.Errorf("detection_check: task_id 가 없고 현재 작업도 확인할 수 없습니다"), nil
		}
		if resolve == nil {
			return actool.Errorf("detection_check: 이 실행 환경에서는 녹화 트래픽을 읽을 수 없습니다(녹화 꺼짐 또는 호스트 미연결)"), nil
		}
		exchanges, err := resolve(taskID)
		if err != nil {
			return actool.Errorf("detection_check: 트래픽 읽기 실패: " + err.Error()), nil
		}
		limit := detect.ClampLimit(a.Limit)
		if len(exchanges) > limit {
			exchanges = exchanges[:limit]
		}
		res := RunDetectionCheck(o.CorpusDir, exchanges)
		res["task_id"] = taskID
		return jsonResult(res)
	}
	return actool.Build(actool.Spec{
		Name: "detection_check",
		Description: "이 작업이 이미 보낸 HTTP 트래픽(녹화 프록시 기록)을 로컬 detections/ 탐지 규칙(Sigma·Suricata·지표)으로 평가해 " +
			"탐지되었는지 스스로 판단합니다. JSON: {evaluated, hits:[{rule_id,severity,matched_at,url}], verdict:\"quiet\"|\"noisy\"}. " +
			"verdict=noisy 면 guidance 의 조용한 접근(속도↓·경로 분산·헤더 변경)으로 전략을 바꾸십시오. " +
			"네트워크 호출은 하지 않으며, quiet 는 적재된 규칙에 안 걸렸다는 뜻일 뿐 안전 보증이 아닙니다.",
		Schema:   schema,
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}
