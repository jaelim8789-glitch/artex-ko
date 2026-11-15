package agent

// Planner safety wiring. The planner runs Bash and WebFetch during its optional
// start-of-engagement probe, so the platform-wide halt switch has to reach it
// too — otherwise a halted engagement could keep reaching the network through
// the planning path while every worker is frozen.
//
// The tool rate limit is deliberately NOT applied here: it exists to pace
// scanning, and the planner's occasional read should not spend that budget.

// halted reports whether the platform-wide halt switch is on.
func (p *Planner) halted() bool {
	return p.scanHalted != nil && p.scanHalted()
}

// MainAgent halt wiring (same rationale as the planner: it is a human-interface
// agent, but it can still run Bash/WebFetch on an operator's behalf).

// halted reports whether the platform-wide halt switch is on.
func (m *MainAgent) halted() bool {
	return m.scanHalted != nil && m.scanHalted()
}
