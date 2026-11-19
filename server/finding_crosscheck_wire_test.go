package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The cross-model check (idea C) used to look "done" while doing nothing: the
// switch existed, the agent layer compiled, but the host never installed the
// reviewer/provider hooks, so a finding with the switch ON never reached a
// second model. This pins the wiring itself.
func TestWireFindingCrossCheckInstallsHooks(t *testing.T) {
	prevReviewer := agent.FindingCrossCheckReviewer
	prevProvider := agent.FindingCrossCheckProvider
	t.Cleanup(func() {
		agent.FindingCrossCheckReviewer = prevReviewer
		agent.FindingCrossCheckProvider = prevProvider
	})

	pg := testPGForCrossCheck(t)
	s := &Server{m: &Manager{pg: pg}}
	s.wireFindingCrossCheck()
	if agent.FindingCrossCheckReviewer == nil {
		t.Fatal("reviewer hook not installed: with the switch on, no reviewer would ever be picked")
	}
	if agent.FindingCrossCheckProvider == nil {
		t.Fatal("provider hook not installed: a picked reviewer would have no provider")
	}
	// The reviewer must never pick the active profile — a model cannot cross-check
	// itself just because it wears a different name.
	if p, ok := agent.FindingCrossCheckReviewer(); ok {
		active, _ := pg.ActiveProfile()
		if active != nil && p.ID == active.ID {
			t.Fatalf("reviewer picked the active profile (%d): that is not a cross-check", p.ID)
		}
	}
}

func TestWireFindingCrossCheckNilServerIsSafe(t *testing.T) {
	var s *Server
	s.wireFindingCrossCheck()
}

func testPGForCrossCheck(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}
