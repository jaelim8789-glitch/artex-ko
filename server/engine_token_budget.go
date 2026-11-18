package server

import (
	"context"
	"log"
	"time"
)

// tokenBudgetPollInterval is how often the cost checkpoint sums llm_usage.
// Token spend is visible immediately, so a minute is fine-grained enough to
// stop an expensive task long before its time budget would.
const tokenBudgetPollInterval = 60 * time.Second

// startTokenBudgetCoordinator launches the "stop when the token cap is hit"
// watchdog for one task. It is a no-op unless the task has a cap, so every
// existing task keeps its current behaviour.
func (e *Engine) startTokenBudgetCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.MaxInputTokens <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.tokenBudgetStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) { e.tokenBudgetCoordinator(loopCtx, t) })
}

// tokenBudgetCoordinator stops the task once its recorded input tokens cross
// the cap. It runs through the same settle path the deadline uses, so facts are
// still written back before the run ends.
func (e *Engine) tokenBudgetCoordinator(ctx context.Context, t *Task) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		if sleepCtx(ctx, tokenBudgetPollInterval) {
			return
		}
		id := mustParseTaskID(t.ID)
		if id <= 0 {
			return
		}
		used, err := e.m.pg.TaskInputTokens(id)
		if err != nil {
			log.Printf("[token-budget] task %s 토큰 합계 조회 실패: %v", t.ID, err)
			continue
		}
		stop, err := e.m.pg.CheckTokenBudget(ctx, id, used, t.MaxInputTokens)
		if err != nil {
			log.Printf("[token-budget] task %s 예산 체크 실패: %v", t.ID, err)
			continue
		}
		if !stop {
			continue
		}
		e.settleTask(ctx, t)
		return
	}
}
