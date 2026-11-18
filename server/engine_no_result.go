package server

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
)

// noResultPollInterval is how often the idle checkpoint looks at a running task.
const noResultPollInterval = 30 * time.Second

// startNoResultCoordinator launches the "stop when idle" watchdog for one task
// (upstream #133). It is a no-op unless the task enabled a window
// (no_result_seconds > 0), so every existing task keeps its current behaviour.
//
// The clock is runtime, not wall-clock: first_run_at is the start and the last
// qualifying finding's created_at resets it. A task that has produced nothing
// for the window is stopped through the same settle path the deadline uses, so
// facts are still written back before the run ends.
func (e *Engine) startNoResultCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.NoResultSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.noResultStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) { e.noResultCoordinator(loopCtx, t) })
}

// noResultCoordinator stops the task once it has gone a full window without a
// new qualifying finding.
func (e *Engine) noResultCoordinator(ctx context.Context, t *Task) {
	window := time.Duration(t.NoResultSeconds) * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		if sleepCtx(ctx, noResultPollInterval) {
			return
		}
		id := mustParseTaskID(t.ID)
		if id <= 0 {
			return
		}
		last, started, err := e.m.pg.LastQualifyingFindingAt(id, t.NoResultMinSeverity)
		if err != nil {
			log.Printf("[no-result] task %s 마지막 finding 조회 실패: %v", t.ID, err)
			continue
		}
		base := started
		if last.After(base) {
			base = last
		}
		if base.IsZero() {
			base = time.Now() // task not yet stamped: count from now, not from epoch
			e.m.pg.StampFirstRunIfEmpty(id)
			continue
		}
		if time.Since(base) < window {
			continue
		}
		count, stop, _, err := e.m.pg.CheckNoResultCheckpoint(ctx, id, t.NoResultMinFindings, t.NoResultMinSeverity)
		if err != nil {
			log.Printf("[no-result] task %s 체크포인트 실패: %v", t.ID, err)
			continue
		}
		if !stop {
			log.Printf("[no-result] task %s 창 경과했으나 qualifying finding %d건 확인, 계속", t.ID, count)
			return
		}
		log.Printf("[no-result] task %s %s 동안 신규 finding 없음 → 중단(no_result)", t.ID, window)
		e.settleTask(ctx, t)
		return
	}
}

var _ = db.StopReasonNoResult
