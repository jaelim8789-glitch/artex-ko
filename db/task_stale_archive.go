package db

import "time"

// ArchiveStaleTasks archives tasks that have been finished for a while so a
// server restart does not resurrect their loops. Measured harm: two tasks created
// on 11-15 were re-driven after a restart and burned $10.54 on a premium model
// before anyone noticed.
//
// Selection is deliberately narrow: finished (done/failed/timeout), not yet
// archived, and untouched for olderThan. Running/paused tasks are never touched —
// an operator may still be working on them.
func (d *DB) ArchiveStaleTasks(olderThan time.Duration) (int, error) {
	if olderThan <= 0 {
		return 0, nil
	}
	cutoff := time.Now().Add(-olderThan)
	res, err := d.Exec(`UPDATE tasks SET archived_at=now()
 WHERE archived_at IS NULL
   AND status IN ('done','failed','timeout')
   AND COALESCE(completed_at, updated_at) < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
