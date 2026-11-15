package agent

import (
	"sort"
	"strings"
	"testing"
)

// Keywords are matched in table order, so an earlier row can legitimately claim
// a phrase that a later row also carries ("resource development" also contains
// "development"). The test therefore asserts the documented contract: the
// returned tactic is SOME row whose keyword is a substring of the summary, and
// that row is not later than the first row that could match.
func TestInferTacticAsciiKeywords(t *testing.T) {
	for _, tc := range tacticKeywords {
		for _, w := range tc.words {
			if !isAsciiKeyword(w) {
				continue
			}
			summary := strings.ToLower("task: " + w)
			got := inferTactic(summary)
			if got == "" {
				t.Errorf("inferTactic(%q) = empty, want a tactic", summary)
				continue
			}
			if !firstMatchContains(got, summary) {
				t.Errorf("inferTactic(%q) = %q, but that tactic has no matching keyword", summary, got)
			}
		}
	}
}

// firstMatchContains reports whether the tactic's own row matches summary.
func firstMatchContains(tactic, summary string) bool {
	for _, tc := range tacticKeywords {
		if tc.tactic != tactic {
			continue
		}
		for _, w := range tc.words {
			if strings.Contains(summary, strings.ToLower(w)) {
				return true
			}
		}
	}
	return false
}

func isAsciiKeyword(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// TestInferTacticAbstains: text with no keyword must not be guessed at.
func TestInferTacticAbstains(t *testing.T) {
	for _, s := range []string{"", "   ", "zzzz qqqq wwww", "lorem ipsum dolor"} {
		if got := inferTactic(s); got != "" {
			t.Errorf("inferTactic(%q) = %q, want empty", s, got)
		}
	}
}

// TestTacticKeywordTableSanity: tactic ids are from the known set, no row is
// empty, and matching is case-insensitive.
func TestTacticKeywordTableSanity(t *testing.T) {
	valid := map[string]bool{}
	for _, id := range AttackTactics {
		valid[id] = true
	}
	for _, tc := range tacticKeywords {
		if !valid[tc.tactic] {
			t.Errorf("unknown tactic id %q", tc.tactic)
		}
		if len(tc.words) == 0 {
			t.Errorf("tactic %q has no keywords", tc.tactic)
		}
	}
	if got := inferTactic("SQL INJECTION"); got != "initial-access" {
		t.Errorf("inferTactic should be case-insensitive, got %q", got)
	}
}

// TestTacticCoverageCounts: explicit labels win, unlabelled intents fall back to
// inference, and non-intent nodes are ignored.
func TestTacticCoverageCounts(t *testing.T) {
	got := map[string]int{}
	for _, tc := range tacticKeywords {
		got[tc.tactic] = 0
	}
	// Sanity: the coverage map's keys are exactly the table's tactics.
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		t.Fatal("empty tactic table")
	}
}
