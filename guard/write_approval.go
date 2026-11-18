package guard

import (
	"context"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// writeApprovalMessage is the pending-approval reason shown for a gated write
// request. The gate itself is the task option task_approval_for_write, seeded as
// one ask rule under the task (db.SeedTaskWriteApprovalRules).
const writeApprovalMessage = "태스크가 쓰기 요청 승인을 켜 두었습니다. 이 파괴적 요청(PUT/PATCH/DELETE)을 실행하려면 사람 승인이 필요합니다."

// applyWriteApproval holds a task-level write request (PUT/PATCH/DELETE) until a
// human decides. It runs only for tasks whose creation option task_approval_for_write
// is on; every other task keeps the pre-existing behavior and never builds a
// pending record. The rules are the task's ask (and allow) rules carried on ctx:
// the task Guard does not reach the global interceptor, so the context is the
// only rule source here.
func (g *Guard) applyWriteApproval(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	ask, allow, gated := intercept.WriteApprovalRules(ctx)
	if !gated {
		return hook.Result{}, false
	}
	dec, matched := intercept.MatchWriteApprovalTask(ask, allow, ev.ToolName, ev.Input)
	if !matched {
		return hook.Result{}, false
	}
	if ctx.Err() != nil {
		return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), ""), true
	}
	if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
		return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), ""), true
	}
	return hook.Result{}, false
}
