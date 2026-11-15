package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/detect"
	actool "github.com/Autumn-27/norma/tool"
)

// settingDetectionCheckEnabled gates the detection_check tool (default on: it is
// a read-only, local evaluation of traffic the platform already recorded, and it
// has no side effect on targets).
const settingDetectionCheckEnabled = "detection_check_enabled"

// detectionCheckEnabled reports whether workers get the tool.
func (s *Server) detectionCheckEnabled() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	return s.m.pg.GetBool(settingDetectionCheckEnabled, true)
}

// detectionCheckOpts resolves the tool configuration; nil = not offered.
func (s *Server) detectionCheckOpts() *agent.DetectionCheckOpts {
	if !s.detectionCheckEnabled() {
		return nil
	}
	return &agent.DetectionCheckOpts{Enabled: true, CorpusDir: agent.DefaultDetectionCorpusDir}
}

// detectionExchanges reads the most recent recorded HTTP exchanges for a task:
// the recording proxy rows for this task's hosts, newest first, with the raw
// request (heads + a bounded body prefix) as detect.Match sees it.
//
// Task → hosts uses the same asset linkage the scan allow-list and task deletion
// use (task_ids ∪ exploration anchors), so the tool can never evaluate traffic of
// a host the task never touched.
func (s *Server) detectionExchanges(taskID int64) ([]agent.DetectionExchange, error) {
	if s == nil || s.m == nil {
		return nil, fmt.Errorf("서버가 초기화되지 않았습니다")
	}
	tr := s.m.Traffic()
	if tr == nil || !s.m.TrafficEnabled() {
		return nil, fmt.Errorf("트래픽 녹화가 꺼져 있어 평가할 exchange 가 없습니다")
	}
	pg := s.m.PG()
	if pg == nil {
		return nil, fmt.Errorf("DB 가 초기화되지 않았습니다")
	}
	as := s.m.Assets()
	if as == nil {
		return nil, fmt.Errorf("자산 저장소가 초기화되지 않았습니다")
	}
	task, err := pg.GetTask(taskID)
	if err != nil || task == nil {
		return nil, fmt.Errorf("작업 %d 를 찾을 수 없습니다", taskID)
	}
	scope, err := as.ScopeTargets(taskID)
	if err != nil {
		return nil, err
	}
	hosts, err := as.HostsByTask(taskID)
	if err != nil {
		return nil, err
	}
	wanted := detectionHostSet(scope, hosts)
	recorded, err := tr.Hosts()
	if err != nil {
		return nil, err
	}
	var out []agent.DetectionExchange
	for _, hc := range recorded {
		if !recordedHostMatches(wanted, hc.Host) {
			continue
		}
		metas, err := tr.Search(hc.Host, 0, maxDetectionSearch)
		if err != nil {
			return nil, err
		}
		for _, m := range metas {
			req, _, err := tr.Get(m.ID)
			if err != nil {
				continue // a row without a readable body is not evaluable
			}
			out = append(out, agent.DetectionExchange{ID: m.ID, TS: m.TS, URL: m.URL, Raw: req})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	return out, nil
}

// maxDetectionSearch is the per-host page size searched (traffic.Search caps at
// 500); the tool's own limit trims further.
const maxDetectionSearch = 200

// detectionHostSet builds the keys a recorded host may match: its full host:port
// form and its bare hostname, for every scan target and asset host of the task.
func detectionHostSet(scope, hosts []string) map[string]bool {
	set := map[string]bool{}
	for _, v := range append(append([]string{}, scope...), hosts...) {
		for _, k := range detectionHostKeys(v) {
			set[k] = true
		}
	}
	return set
}

// detectionHostKeys returns the comparison keys for one host/URL: the full
// host:port and, for an IPv6 bracket literal or host:port, the bare hostname.
// The recorded index keeps "host" without scheme or path.
func detectionHostKeys(raw string) []string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, "@"); i >= 0 {
		v = v[i+1:]
	}
	if v == "" {
		return nil
	}
	keys := []string{v}
	if strings.HasPrefix(v, "[") {
		if i := strings.Index(v, "]"); i > 0 {
			keys = append(keys, v[:i+1])
		}
		return keys
	}
	if i := strings.LastIndex(v, ":"); i > 0 {
		keys = append(keys, v[:i])
	}
	return keys
}

// recordedHostMatches reports whether a recorded host belongs to the task set.
func recordedHostMatches(wanted map[string]bool, recorded string) bool {
	for _, k := range detectionHostKeys(recorded) {
		if wanted[k] {
			return true
		}
	}
	return false
}

// toolDetectionCheck exposes detection_check as a host tool so the setting can
// turn it off and every bound agent evaluates traffic through the same code path.
// task_id defaults to the calling task (RunInfo), which is what a worker wants.
func (s *Server) toolDetectionCheck() actool.CoreTool {
	run := func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if !s.detectionCheckEnabled() {
			return actool.Text("detection_check: 설정에서 비활성화되어 있습니다(detection_check_enabled=false)."), nil
		}
		var a struct {
			TaskID *int64 `json:"task_id"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Text("detection_check: 인자를 해석할 수 없습니다: " + err.Error()), nil
		}
		taskID := int64(0)
		if a.TaskID != nil && *a.TaskID > 0 {
			taskID = *a.TaskID
		} else if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
			taskID = ri.TaskID
		}
		if taskID <= 0 {
			return actool.Errorf("detection_check: task_id 가 없고 현재 작업도 확인할 수 없습니다"), nil
		}
		exchanges, err := s.detectionExchanges(taskID)
		if err != nil {
			return actool.Errorf("detection_check: " + err.Error()), nil
		}
		limit := detect.ClampLimit(a.Limit)
		if len(exchanges) > limit {
			exchanges = exchanges[:limit]
		}
		res := agent.RunDetectionCheck(agent.DefaultDetectionCorpusDir, exchanges)
		res["task_id"] = taskID
		return jsonResult(res)
	}
	return roTool("detection_check",
		"이 작업이 이미 보낸 HTTP 트래픽(녹화 프록시 기록)을 로컬 detections/ 탐지 규칙(Sigma·Suricata·지표)으로 평가해 "+
			"탐지되었는지 스스로 판단합니다. JSON: {evaluated, hits:[{rule_id,severity,matched_at,url}], verdict:\"quiet\"|\"noisy\"}. "+
			"verdict=noisy 면 guidance 대로 조용한 접근(속도↓·경로 분산·헤더 변경)으로 바꾸십시오. "+
			"네트워크 호출은 하지 않으며, quiet 는 적재된 규칙에 안 걸렸다는 뜻일 뿐 안전 보증이 아닙니다.",
		objSchema(map[string]any{
			"task_id": map[string]any{"type": "integer", "description": "확인할 작업 id(정수). 비우면 현재 작업."},
			"limit":   map[string]any{"type": "integer", "description": "평가할 최근 HTTP exchange 수(기본 200, 최대 1000)."},
		}), run)
}
