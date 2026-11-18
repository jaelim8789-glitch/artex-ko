package server

import (
	"fmt"
	"sort"

	"github.com/Autumn-27/artex/agent"
)

// Bypass gate errors. Each one means "the recorded state cannot be verified",
// which the agent side reports as verified=false — never as "no debt".
var (
	errServerNotReady = fmt.Errorf("서버가 초기화되지 않았습니다")
	errTrafficOff     = fmt.Errorf("트래픽 녹화가 꺼져 있어 우회 시도 기록을 확인할 수 없습니다")
	errAssetsNotReady = fmt.Errorf("자산 저장소가 초기화되지 않았습니다")
)

// bypassOutcomes reads the task's recorded HTTP requests so the agent-side
// bypass gate can judge whether the 5-step ladder was actually tried. Scope is
// the same task → host linkage detectionExchanges uses (task scope ∪ task asset
// hosts), so the gate can never see traffic of a host the task never touched.
//
// Only the recent page per host is read (maxBypassSearch), not the whole
// history: the ladder is judged on what the task recently sent, and an old
// request must not keep a path "done" forever. Rows are returned newest first.
func (s *Server) bypassOutcomes(taskID int64) ([]agent.BypassOutcome, error) {
	if s == nil || s.m == nil {
		return nil, errServerNotReady
	}
	tr := s.m.Traffic()
	if tr == nil || !s.m.TrafficEnabled() {
		return nil, errTrafficOff
	}
	as := s.m.Assets()
	if as == nil {
		return nil, errAssetsNotReady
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
	var out []agent.BypassOutcome
	for _, hc := range recorded {
		if !recordedHostMatches(wanted, hc.Host) {
			continue
		}
		metas, err := tr.Search(hc.Host, 0, maxBypassSearch)
		if err != nil {
			return nil, err
		}
		for _, m := range metas {
			req, _, err := tr.Get(m.ID)
			if err != nil {
				continue // a row without a readable request is not evaluable
			}
			if o, ok := agent.ParseBypassOutcome(req, m.Status); ok {
				o.TS = m.TS
				out = append(out, o)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	return out, nil
}

// maxBypassSearch is the per-host page size read for the ladder check.
const maxBypassSearch = 200
