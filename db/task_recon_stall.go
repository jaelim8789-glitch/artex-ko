package db

import "context"

// F7-B: 정찰만 반복하는 태스크를 자동 정지하기 위한 판정 쿼리.
//
// A안(agent/recon_wall.go)은 work 안에서 같은 조회를 막는다. B안은 그래도
// 조회만 반복하는 태스크를 멈춘다. 여기서는 "지금 이 태스크가 정찰만 반복 중인가"만
// 기록(activity)으로 판정한다 — 모델 호출 없음.
//
// 판정: 최근 window 회의 도구 호출 중 조회 도구(list_assets 등)만 있고
// 공격 도구가 0회면 정찰 지속으로 본다.

// ReconWindowSize is how many of the most recent tool calls the stall
// judgement looks at.
const ReconWindowSize = 40

// reconLookupToolSQL lists the lookup tools (kept in sync with
// agent.reconLookupTools; the agent package cannot be imported from db).
const reconLookupToolSQL = `('list_assets','list_untested_assets','traffic_search','traffic_get','traffic_blob')`

// reconAttackToolSQL lists the tools that put an input on the wire.
const reconAttackToolSQL = `('http_probe','jwt_attack','sourcemap_hunt','auth_session','credential_extract','nuclei_scan','port_scan')`

// ReconStalled reports whether the task's most recent ReconWindowSize tool calls
// contain lookups but no attack tool call. A task with too few recorded calls is
// never reported as stalled (it may simply be starting).
func (d *DB) ReconStalled(taskID int64) (bool, error) {
	var lookups, attacks, total int
	err := d.QueryRow(`
WITH recent AS (
  SELECT a.tool, a.is_error
  FROM activity a
  JOIN tasks t ON t.exploration_id = a.exploration_id
  WHERE t.id = $1 AND a.kind = 'tool_use'
  ORDER BY a.id DESC
  LIMIT $2
)
SELECT
  count(*) FILTER (WHERE lower(coalesce(tool,'')) IN `+reconLookupToolSQL+`),
  count(*) FILTER (WHERE lower(coalesce(tool,'')) IN `+reconAttackToolSQL+`),
  count(*)
FROM recent`, taskID, ReconWindowSize).Scan(&lookups, &attacks, &total)
	if err != nil {
		return false, err
	}
	if total < ReconWindowSize/2 {
		return false, nil
	}
	return lookups > 0 && attacks == 0, nil
}

// StopTaskForReconStall records the stall stop reason once. Returns true only for
// the call that made the transition, so the coordinator settles the task once.
func (d *DB) StopTaskForReconStall(ctx context.Context, taskID int64) (bool, error) {
	var id int64
	err := d.QueryRowContext(ctx, `UPDATE tasks SET stop_reason=$2
 WHERE id=$1 AND (stop_reason='' OR stop_reason<>$2)
 RETURNING id`, taskID, StopReasonReconStall).Scan(&id)
	if err != nil {
		return false, err
	}
	return id > 0, nil
}
