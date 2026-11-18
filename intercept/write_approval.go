package intercept

import (
	"context"
	"regexp"

	"github.com/Autumn-27/artex/db"
)

// writeApprovalRuleName labels the synthetic ask Decision the task-level write
// gate builds. It is not a row: a task owns the gate through its
// task_approval_for_write option, seeded at creation by db.SeedTaskWriteApprovalRules.
const writeApprovalRuleName = "task_approval_for_write"

const writeApprovalMessage = "태스크가 쓰기 요청 승인을 켜 두었습니다. 이 파괴적 요청(PUT/PATCH/DELETE)을 실행하려면 사람 승인이 필요합니다."

// writeApprovalCtxKey carries the task's ask/allow rules. The caller that owns the
// task (server/engine.go) loads them once and puts them on the run context, because
// the task Guard does not reach the global interceptor.
const writeApprovalCtxKey ctxKey = 2

type writeApprovalRuleSet struct {
	ask   []db.AssetInterceptRule
	allow []db.AssetInterceptRule
}

// WithWriteApproval returns ctx carrying the task's write-approval rules. With no
// ask rules it returns ctx unchanged, so the gate stays off (default).
func WithWriteApproval(ctx context.Context, ask, allow []db.AssetInterceptRule) context.Context {
	if len(ask) == 0 {
		return ctx
	}
	return context.WithValue(ctx, writeApprovalCtxKey, writeApprovalRuleSet{ask: ask, allow: allow})
}

// WriteApprovalRules returns the task's ask/allow rules carried by ctx. gated is
// false when the task did not enable the gate.
func WriteApprovalRules(ctx context.Context) (ask, allow []db.AssetInterceptRule, gated bool) {
	set, ok := ctx.Value(writeApprovalCtxKey).(writeApprovalRuleSet)
	if !ok || len(set.ask) == 0 {
		return nil, nil, false
	}
	return set.ask, set.allow, true
}

// MatchWriteApprovalTask reports whether a tool call is a write request the task's
// gate holds. An exception — a URL the task explicitly allows — leaves the call to
// the existing asset gate instead. Both lists are evaluated by the same rule engine
// as the seeded rules (inputStrings + ruleMatches), so nested/decoded values are
// covered. Returns the ask Decision to hand to HandleAsk.
func MatchWriteApprovalTask(ask, allow []db.AssetInterceptRule, toolName string, input []byte) (Decision, bool) {
	values := inputStrings(input)
	if anyRuleMatches(allow, toolName, input, values) {
		return Decision{}, false
	}
	for _, r := range ask {
		cr, ok := compileTaskRule(r)
		if ok && ruleMatches(cr, toolName, input, values) {
			return Decision{
				Action: "ask", RuleName: writeApprovalRuleName, RuleID: r.ID,
				Message: writeApprovalMessage,
			}, true
		}
	}
	return Decision{}, false
}

func anyRuleMatches(rules []db.AssetInterceptRule, toolName string, input []byte, values []string) bool {
	for _, r := range rules {
		if cr, ok := compileTaskRule(r); ok && ruleMatches(cr, toolName, input, values) {
			return true
		}
	}
	return false
}

// compileTaskRule turns a task rule into the compiled form the matcher expects,
// skipping disabled rows and bad regexes (as loadLocked does).
func compileTaskRule(r db.AssetInterceptRule) (compiledRule, bool) {
	if !r.Enabled {
		return compiledRule{}, false
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return compiledRule{}, false
	}
	return compiledRule{
		InterceptRule: db.InterceptRule{
			ID: r.ID, Enabled: true, Action: r.Action,
			MatchTarget: "tool_input", MatchType: "regex", Pattern: r.Pattern,
		},
		re: re,
	}, true
}
