package agent

import (
	"strings"
	"testing"
)

func TestShellRulesCoversMeasuredFailures(t *testing.T) {
	got := shellRulesText()
	if got == "" {
		t.Fatal("shellRules is empty")
	}
	// Each assertion maps to one failure class counted in activity(1,177 errors):
	// 348 hook blocks (unknown:command-substitution / non-IP targets),
	// 96 PowerShell parameter-binding errors, 79 inline-python tracebacks.
	for _, want := range []string{"out.html", "G2.OUT", "$(...)", "python -c", "list_assets", "traffic_search"} {
		if !strings.Contains(got, want) {
			t.Fatalf("shellRules missing %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "\n- "); n > 4 {
		t.Fatalf("shellRules grew too long: %d rules (%d chars)", n, len(got))
	}
	if len(got) > 700 {
		t.Fatalf("shellRules too long: %d chars", len(got))
	}
}
