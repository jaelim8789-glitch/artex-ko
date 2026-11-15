package server

import (
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// settingScopeProxyAllow is the operator-maintained list of egress relays that
// the scope check may pass through (`curl -x host:port`). Comma/space separated.
// Empty keeps the strict fail-closed behaviour: every host must be in scope.
const settingScopeProxyAllow = "scope_proxy_allow"

// installProxyAllowList pushes the configured relays into the agent package.
// The resolver re-reads the setting per check, so a change applies to running
// workers on their next command.
func (s *Server) installProxyAllowList() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	pg := s.m.PG()
	agent.SetProxyAllowList(func() []string {
		v, _, _ := pg.GetSetting(settingScopeProxyAllow)
		return splitProxyAllow(v)
	})
}

// splitProxyAllow splits a comma/semicolon/whitespace separated list.
func splitProxyAllow(raw string) []string {
	fields := make([]string, 0, 8)
	cur := make([]rune, 0, 16)
	flush := func() {
		if len(cur) > 0 {
			fields = append(fields, string(cur))
			cur = cur[:0]
		}
	}
	for _, r := range raw {
		switch r {
		case ',', ';', '\n', '\r', '\t', ' ':
			flush()
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return fields
}

// scopeProxyAllowValue returns the stored allow-list for GET /api/settings.
func scopeProxyAllowValue(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingScopeProxyAllow)
	return v
}

// applyScopeProxyAllow persists a new allow-list and re-installs the resolver.
func (s *Server) applyScopeProxyAllow(v *string) error {
	if v == nil || s == nil || s.m == nil || s.m.PG() == nil {
		return nil
	}
	if err := s.m.PG().SetSetting(settingScopeProxyAllow, *v); err != nil {
		return err
	}
	s.installProxyAllowList()
	return nil
}
