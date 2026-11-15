package server

import "github.com/Autumn-27/artex/agent"

// Bash scope enforcement: a worker's Bash command may only reach hosts inside
// the task's authorized assets. On by default; bash_scope_enforce=false restores
// the old behavior (no check at all).
const settingBashScopeEnforce = "bash_scope_enforce"

func (s *Server) bashScopeEnforce() bool {
	return s.m.pg.GetBool(settingBashScopeEnforce, true)
}

// bashScopeTargets resolves the allow-list for one task. It rebuilds from the
// task's assets on every call so assets discovered mid-run widen the scope
// without an agent rebuild. Fail closed: an empty list denies every extracted
// host.
func (s *Server) bashScopeTargets(taskID int64) func() []string {
	return func() []string {
		if s.m.assets == nil {
			return nil
		}
		ts, err := s.m.assets.ScopeTargets(taskID)
		if err != nil {
			return nil
		}
		return ts
	}
}

// workerSafetyHooks wires the global switches into a per-task worker: the halt
// switch and the tool rate limit are resolved per tool call, so an operator's
// settings change applies to a running worker on its next call.
func (s *Server) workerSafetyHooks(wk *agent.Worker) {
	wk.SetGlobalScanHalt(s.globalScanHalt)
	wk.SetToolRateLimit(s.toolRateLimitPerMin)
}
