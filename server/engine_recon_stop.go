package server

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// reconStopPollInterval is how often the stall checkpoint reads activity. No
// model call is involved — it is one SQL count over the last N tool calls.
const reconStopPollInterval = 2 * time.Minute

// startReconStopCoordinator launches the F7-B watchdog for one task. It is a
// no-op unless the operator turned recon_stop_enabled on, so the default
// behaviour (A안 wall only) is unchanged.
func (e *Engine) startReconStopCoordinator(ctx context.Context, t *Task) {
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.reconStopStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) { e.reconStopCoordinator(loopCtx, t) })
}

// reconStopCoordinator stops the task once its recorded tool calls show
// lookup-only work for several consecutive polls. It runs through the same
// settle path the deadline uses, so facts are still written back.
func (e *Engine) reconStopCoordinator(ctx context.Context, t *Task) {
	gate := agent.NewReconStopGate()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		if sleepCtx(ctx, reconStopPollInterval) {
			return
		}
		if !agent.ReconStopOn() {
			continue
		}
		id := mustParseTaskID(t.ID)
		if id <= 0 {
			return
		}
		archived, err := e.m.pg.TaskArchived(id)
		if err != nil {
			log.Printf("[recon-stop] task %s 보관 여부 조회 실패: %v", t.ID, err)
			continue
		}
		if archived {
			// Archived tasks are kept for the UI; they are not running work.
			return
		}
		stalled, err := e.m.pg.ReconStalled(id)
		if err != nil {
			log.Printf("[recon-stop] task %s 정찰 판정 조회 실패: %v", t.ID, err)
			continue
		}
		repeats := 0
		if stalled {
			repeats = 1
		}
		stop, streak := gate.Observe(repeats)
		if !stop {
			continue
		}
		if _, err := e.m.pg.StopTaskForReconStall(ctx, id); err != nil {
			log.Printf("[recon-stop] task %s 정지 사유 기록 실패: %v", t.ID, err)
			continue
		}
		log.Printf("[recon-stop] task %s 정찰만 %d라운드 반복 → 중단(recon_stall)", t.ID, streak)
		e.settleTask(ctx, t)
		return
	}
}
