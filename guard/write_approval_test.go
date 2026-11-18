package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// askRule is the row db.SeedTaskWriteApprovalRules inserts under a gated task.
// The pattern literal mirrors db.writeMethodApprovalPattern (an unexported const
// pinned by db's TestWriteMethodApprovalPattern).
func askRule() db.AssetInterceptRule {
	return db.AssetInterceptRule{
		ID: 1, Enabled: true, Action: "ask", Kind: "fuzzy_url",
		Pattern: `(?i)\b(?:curl|wget|xh)\b[^|\n&;"]{0,300}(?:\s-X\s*|\s--request[=\s]+|\s--method[=\s]+)\W{0,2}(?:PUT|PATCH|DELETE)\b|\b(?:requests|httpx|aiohttp|urllib\.request)\.(?:put|patch|delete)\s*\(|session\.(?:put|patch|delete)\s*\(|client\.(?:put|patch|delete)\s*\(|axios\.(?:put|patch|delete)\s*\(|method\s*[:=]\s*['"](?:PUT|PATCH|DELETE)['"]`,
	}
}

func bashInput(t *testing.T, cmd string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"command": cmd})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// preToolUseOn runs the guard's real PreToolUse hook for one Bash call.
func preToolUseOn(g *Guard, ctx context.Context, cmd string) (blocked bool, message string) {
	input, _ := json.Marshal(map[string]string{"command": cmd})
	blocked, message, _ = g.Hooks().PreToolUse(ctx, "Bash", input)
	return blocked, message
}

// TestWriteApprovalGateOffByDefault pins the default: a task created without
// task_approval_for_write has no ask rule, so nothing is carried on ctx and a
// DELETE request is never held.
func TestWriteApprovalGateOffByDefault(t *testing.T) {
	ctx := intercept.WithTaskContext(context.Background(), "42", "worker", nil)
	ask, allow, gated := intercept.WriteApprovalRules(ctx)
	if gated || ask != nil || allow != nil {
		t.Fatalf("gate must be off by default: gated=%v ask=%v allow=%v", gated, ask, allow)
	}
	if _, matched := intercept.MatchWriteApprovalTask(nil, nil, "Bash", bashInput(t, `curl -X DELETE http://t/api/users/1`)); matched {
		t.Fatal("no ask rules must not match")
	}
	g := NewWithInterceptor(nil)
	if blocked, _ := preToolUseOn(g, ctx, `curl -X DELETE http://t/api/users/1`); blocked {
		t.Fatal("gate must be off by default")
	}
}

// TestWriteApprovalMatchesWriteMethods pins which requests the gate holds: the
// three destructive methods as curl/HTTP-client write calls, and nothing else.
func TestWriteApprovalMatchesWriteMethods(t *testing.T) {
	rules := []db.AssetInterceptRule{askRule()}
	for _, tc := range []struct {
		name string
		want bool
		cmd  string
	}{
		{"curl delete", true, `curl -X DELETE http://t/api/users/1`},
		{"curl --request put", true, `curl --request PUT --data '{"role":"admin"}' http://t/api/me`},
		{"curl -X PATCH", true, `curl -X PATCH http://t/api/me -d '{"a":1}'`},
		{"wget --method", true, `wget --method=DELETE http://t/api/users/1`},
		{"python requests.delete", true, `python3 -c "import requests; requests.delete('http://t/api/users/1')"`},
		{"session.put", true, `python3 -c "session.put(u, json=d)"`},
		{"axios.delete", true, `node -e "axios.delete(u)"`},
		{"js method DELETE", true, `fetch(u, {method: 'DELETE'})`},
		{"plain GET", false, `curl http://t/api/users`},
		{"POST login", false, `curl -X POST -d 'u=a&p=b' http://t/login`},
		{"state-changing PUT by name only", false, `echo PUT`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, matched := intercept.MatchWriteApprovalTask(rules, nil, "Bash", bashInput(t, tc.cmd))
			if matched != tc.want {
				t.Fatalf("MatchWriteApprovalTask(%q)=%v, want %v", tc.cmd, matched, tc.want)
			}
		})
	}
}

// TestWriteApprovalAllowRuleException pins the task allow rule as an exception:
// a URL the operator whitelisted for the task is left to the asset gate instead
// of being held for approval.
func TestWriteApprovalAllowRuleException(t *testing.T) {
	allow := []db.AssetInterceptRule{{
		ID: 2, Enabled: true, Action: "allow", Kind: "exact_url",
		Pattern: `(?i)http://lab\.local/cleanup`,
	}}
	input := bashInput(t, `curl -X DELETE http://lab.local/cleanup`)
	if _, matched := intercept.MatchWriteApprovalTask(nil, allow, "Bash", input); matched {
		t.Fatal("an allowed URL must not be held")
	}
	if _, matched := intercept.MatchWriteApprovalTask([]db.AssetInterceptRule{askRule()}, allow, "Bash", bashInput(t, `curl -X DELETE http://lab.local/users`)); !matched {
		t.Fatal("an unlisted URL must still be held")
	}
}

// TestWriteApprovalDisabledAskRuleIgnored pins enabled=false: a switched-off ask
// rule holds nothing.
func TestWriteApprovalDisabledAskRuleIgnored(t *testing.T) {
	r := askRule()
	r.Enabled = false
	if _, matched := intercept.MatchWriteApprovalTask([]db.AssetInterceptRule{r}, nil, "Bash", bashInput(t, `curl -X DELETE http://t/api/users/1`)); matched {
		t.Fatal("a disabled ask rule must not match")
	}
}
