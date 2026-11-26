package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// StopReasonNoResult marks a task the engine stopped because it went too long
// without producing a qualifying finding (upstream #133).
const StopReasonNoResult = "no_result"

// StopReasonReconStall marks a task the engine stopped because its recent tool
// calls were lookup-only (F7-B, recon_stop_enabled).
const StopReasonReconStall = "recon_stall"

// NoResultOptions is the per-task "stop when idle" checkpoint. Zero seconds means
// the checkpoint is off, so existing tasks behave exactly as before.
type NoResultOptions struct {
	Seconds     int
	MinFindings int
	MinSeverity string
}

// NormalizeNoResult raises the idle window to the 60s floor and defaults the
// finding requirement to 1 when a checkpoint is enabled.
func (o *NoResultOptions) Normalize() error {
	if o.Seconds < 0 {
		o.Seconds = 0
	} else if o.Seconds > 0 && o.Seconds < 60 {
		o.Seconds = 60
	}
	if o.MinFindings < 1 {
		o.MinFindings = 1
	}
	switch o.MinSeverity {
	case "", "low", "medium", "high", "critical":
		return nil
	}
	return fmt.Errorf("no_result_min_severity 가 올바르지 않습니다: %q", o.MinSeverity)
}

const countQualifyingFindingsSQL = `SELECT count(*) FROM findings
 WHERE task_id=$1 AND status<>'false_positive'
   AND ($2='' OR array_position(ARRAY['low','medium','high','critical'],severity)
             >= array_position(ARRAY['low','medium','high','critical'],$2))`

// CountQualifyingFindings counts the task's non-false-positive findings at or
// above minSeverity ("" = any severity).
func (d *DB) CountQualifyingFindings(taskID int64, minSeverity string) (int, error) {
	o := NoResultOptions{MinSeverity: minSeverity}
	if err := o.Normalize(); err != nil {
		return 0, err
	}
	var n int
	err := d.QueryRow(countQualifyingFindingsSQL, taskID, minSeverity).Scan(&n)
	return n, err
}

// LastQualifyingFindingAt returns when the task last produced a qualifying
// finding, plus its first_run_at (zero time when either is unset).
func (d *DB) LastQualifyingFindingAt(taskID int64, minSeverity string) (last time.Time, started time.Time, err error) {
	o := NoResultOptions{MinSeverity: minSeverity}
	if err = o.Normalize(); err != nil {
		return
	}
	var lastNull, startNull sql.NullTime
	if err = d.QueryRow(`SELECT max(created_at) FROM findings
 WHERE task_id=$1 AND status<>'false_positive'
   AND ($2='' OR array_position(ARRAY['low','medium','high','critical'],severity)
             >= array_position(ARRAY['low','medium','high','critical'],$2))`,
		taskID, minSeverity).Scan(&lastNull); err != nil {
		return
	}
	if err = d.QueryRow(`SELECT first_run_at FROM tasks WHERE id=$1`, taskID).Scan(&startNull); err != nil {
		return
	}
	if lastNull.Valid {
		last = lastNull.Time
	}
	if startNull.Valid {
		started = startNull.Time
	}
	return
}

// StampFirstRunIfEmpty sets first_run_at when it is still NULL, so the idle
// clock has an anchor even for tasks created before any run was stamped.
func (d *DB) StampFirstRunIfEmpty(taskID int64) {
	_, _ = d.Exec(`UPDATE tasks SET first_run_at=now() WHERE id=$1 AND first_run_at IS NULL`, taskID)
}

// finding committed just before cannot be lost to a stop decision made from a
// stale count. It returns stop=true when the task has fewer than minFindings
// qualifying findings. checked is the stamp written; nil means no decision was
// made (already decided, finished, or not found).
func (d *DB) CheckNoResultCheckpoint(ctx context.Context, taskID int64, minFindings int, minSeverity string) (count int, stop bool, checked *time.Time, err error) {
	o := NoResultOptions{MinFindings: minFindings, MinSeverity: minSeverity}
	if err = o.Normalize(); err != nil {
		return
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var status string
	var previous sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT status, no_result_checked_at FROM tasks
 WHERE id=$1 AND archived_at IS NULL FOR UPDATE`, taskID).Scan(&status, &previous)
	if err == sql.ErrNoRows {
		return 0, false, nil, nil
	}
	if err != nil {
		return 0, false, nil, err
	}
	if previous.Valid || status == "done" || status == "failed" || status == "timeout" {
		return 0, false, nil, nil
	}
	// Separate statement in READ COMMITTED: takes a fresh snapshot after any
	// finding transaction that held the task lock has committed.
	if err = tx.QueryRowContext(ctx, countQualifyingFindingsSQL, taskID, minSeverity).Scan(&count); err != nil {
		return 0, false, nil, err
	}
	stop = count < o.MinFindings
	var at time.Time
	if err = tx.QueryRowContext(ctx, `UPDATE tasks SET no_result_checked_at=clock_timestamp(),
 stop_reason=CASE WHEN $2 THEN $3 ELSE '' END WHERE id=$1
 RETURNING no_result_checked_at`, taskID, stop, StopReasonNoResult).Scan(&at); err != nil {
		return 0, false, nil, err
	}
	if err = tx.Commit(); err != nil {
		return 0, false, nil, err
	}
	return count, stop, &at, nil
}
