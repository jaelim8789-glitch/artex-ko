package db

import (
	"regexp"
	"testing"
)

// TestWriteMethodApprovalPattern pins the regex a gated task stores, so a drift
// here cannot silently disable the hold on PUT/PATCH/DELETE requests.
func TestWriteMethodApprovalPattern(t *testing.T) {
	re, err := regexp.Compile(writeMethodApprovalPattern)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		`curl -X DELETE http://t/api/users/1`,
		`curl --request PUT --data d http://t/api/me`,
		`wget --method=PATCH http://t/api/me`,
		`requests.delete(u)`,
		`method: 'DELETE'`,
	} {
		if !re.MatchString(cmd) {
			t.Errorf("pattern must match %q", cmd)
		}
	}
	if re.MatchString(`curl http://t/api/users`) {
		t.Error("a plain GET must not be held")
	}
}

// TestNormalizeRuleActionKeepsAsk pins the task-level action normalization: 'ask'
// must survive the insert path, or the seeded gate rule silently becomes 'block'.
func TestNormalizeRuleActionKeepsAsk(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"ask", "ask"},
		{"allow", "allow"},
		{"block", "block"},
		{"", "block"},
		{"bogus", "block"},
	} {
		if got := normalizeRuleAction(tc.in); got != tc.want {
			t.Errorf("normalizeRuleAction(%q)=%q, want %q", tc.in, got, tc.want)
		}
	}
}
