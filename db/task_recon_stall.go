package db

import (
	"context"
	"database/sql"
	"errors"
)

// F7-B: 정찰만 반복하는 태스크를 자동 정지하기 위한 판정 쿼리.
//
// 이 쿼리는 **두 가지를 틀리면 안 된다**(2026-11-26 실측으로 둘 다 확인):
//
//  1. "공격 도구 없음"은 **명시적 공격 도구 목록**이 아니라, "조회 도구가 아닌
//     도구 호출이 있었는가"로 판정해야 한다. 태스크 902 는 http_probe 7회 +
//     report_finding 10회로 bench 8/10 을 냈는데도 조회만 한 것으로 오판돼
//     정지됐다. 실제 worker 호출 이름은 조회 도구가 **아닌** 것이 대부분이다.
//
//  2. 최근 N건을 단순히 자르면 안 된다. 902 의 마지막 40건은
//     `Bash, add_intent, Write, …, record_fact` 였고 조회 도구는 1건뿐이었다.
//     도구 호출 뒤에 따라붙는 `result`/`text`/`round` 행까지 세면 창이 오염되고,
//     창이 "도구 호출만으로" 채워졌는지도 따로 봐야 한다.
//
// 그래서 판정은 다음 3조건을 모두 만족할 때만 참이다:
//   - 최근 도구 호출이 충분히 많다(ReconWindowSize 이상)
//   - 그 창 안에 조회 도구가 있다
//   - 그 창 안에 조회 도구가 아닌 호출이 하나도 없다

// ReconWindowSize is how many of the most recent tool calls the stall
// judgement looks at.
const ReconWindowSize = 40

// reconLookupToolSQL lists the lookup tools. Kept in sync with
// agent.reconLookupTools (the agent package cannot be imported here).
const reconLookupToolSQL = `('list_assets','list_untested_assets','traffic_search','traffic_get','traffic_blob')`

// ReconStalled reports whether the task's most recent ReconWindowSize tool
// calls are ALL lookups. Anything that is not a lookup — http_probe,
// report_finding, Bash, Write — counts as progress and clears the verdict.
func (d *DB) ReconStalled(taskID int64) (bool, error) {
	var lookups, others, total int
	err := d.QueryRow(`
WITH calls AS (
  SELECT lower(coalesce(a.tool,'')) AS tool
  FROM activity a
  JOIN tasks t ON t.exploration_id = a.exploration_id
  WHERE t.id = $1 AND a.kind = 'tool_use' AND coalesce(a.tool,'') <> ''
  ORDER BY a.id DESC
  LIMIT $2
)
SELECT
  count(*) FILTER (WHERE tool IN `+reconLookupToolSQL+`),
  count(*) FILTER (WHERE tool NOT IN `+reconLookupToolSQL+`),
  count(*)
FROM calls`, taskID, ReconWindowSize).Scan(&lookups, &others, &total)
	if err != nil {
		return false, err
	}
	if total < ReconWindowSize {
		return false, nil
	}
	return lookups > 0 && others == 0, nil
}

// TaskArchived reports whether the task is archived. Archived tasks are kept
// for the UI only: they are not running work, so no watchdog may police them
// (2026-11-26: the stall stop rewrote an archived task's stop_reason).
func (d *DB) TaskArchived(taskID int64) (bool, error) {
	var archived bool
	err := d.QueryRow(`SELECT archived_at IS NOT NULL FROM tasks WHERE id=$1`, taskID).Scan(&archived)
	if err != nil {
		return false, err
	}
	return archived, nil
}

// StopTaskForReconStall records the stall stop reason once. Returns true only for
// the call that made the transition, so the coordinator settles the task once.
// Archived tasks are never stopped.
func (d *DB) StopTaskForReconStall(ctx context.Context, taskID int64) (bool, error) {
	var id int64
	err := d.QueryRowContext(ctx, `UPDATE tasks SET stop_reason=$2
 WHERE id=$1 AND archived_at IS NULL AND (stop_reason='' OR stop_reason<>$2)
 RETURNING id`, taskID, StopReasonReconStall).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return id > 0, nil
}
