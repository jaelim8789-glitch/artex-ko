package server

import (
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// wireFindingCrossCheck connects the agent-side cross-model check (idea C) to the
// server's provider cache.
//
// The agent layer owns the prompt and the verdict parsing; it only asks the host
// for a reviewer profile and a provider. Both hooks are nil-safe in the agent
// package, so leaving this unwired degrades to "cross-check never runs" rather
// than a panic — which is exactly how it looked before this wiring existed: the
// switch was on, the code compiled, and no reviewer was ever called.
func (s *Server) wireFindingCrossCheck() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	agent.FindingCrossCheckReviewer = func() (db.CrossCheckProfile, bool) {
		p, ok, err := pg.PickCrossCheckProfile()
		if err != nil || !ok || p == nil {
			return db.CrossCheckProfile{}, false
		}
		return *p, true
	}
	agent.FindingCrossCheckProvider = func(p db.CrossCheckProfile) (llm.Provider, int, bool) {
		prov, cfg, ok := s.providerForProfile(p.ID)
		if !ok {
			return nil, 0, false
		}
		return prov, cfg.MaxTokens, true
	}
}
