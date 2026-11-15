package server

import "github.com/Autumn-27/artex/agent"

// plannerSafetyHooks applies the global halt switch to the planner. The planner
// is not a scan target, but it runs Bash and WebFetch, and a halt is
// platform-wide: leaving it unguarded would let a stopped engagement keep
// reaching the network through planning shortcuts. The tool rate limit is
// deliberately not applied — it exists to pace scanning, not planning.
func (s *Server) plannerSafetyHooks(pl *agent.Planner) {
	pl.SetGlobalScanHalt(s.globalScanHalt)
}

// mainAgentSafetyHooks mirrors plannerSafetyHooks for the human-interface agent.
func (s *Server) mainAgentSafetyHooks(m *agent.MainAgent) {
	m.SetGlobalScanHalt(s.globalScanHalt)
}
