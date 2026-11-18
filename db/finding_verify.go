package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// B4: finding 오탐 자동 처리.
//
// 결정론 재확인의 결론은 findings.verification(jsonb)에 그대로 저장된다. 여기서는
// 그 결론에 재확인 횟수(attempts)와 연속 실패 횟수(failed_streak)를 덧붙이고,
// 연속 실패가 임계에 닿으면 status 를 false_positive 로 자동 전환한다. 자동
// 전환은 운영자 스위치(finding_verify_auto_fp)가 켜져 있을 때만 한다.
const (
	// DefaultAutoFalsePositiveAttempts 는 failed 2회 연속이면 오탐으로 본다는
	// 기본 임계다(upgrade-plan B4).
	DefaultAutoFalsePositiveAttempts = 2

	// verifyFailedStreakKey 는 연속 failed 횟수를 담는 verification 키다.
	verifyFailedStreakKey = "failed_streak"
	// verifyAttemptsKey 는 지금까지의 재확인 횟수를 담는 verification 키다.
	verifyAttemptsKey = "attempts"
)

// FindingVerificationRecord 는 db 레이어가 읽고 갱신하는 verification 상태다.
// 나머지 키(verdict/reason/url 등)는 agent 쪽 FindingVerification 이 채운다.
type FindingVerificationRecord struct {
	Verdict      string `json:"verdict"`
	Attempts     int    `json:"attempts"`
	FailedStreak int    `json:"failed_streak"`
}

// ApplyFindingVerification 은 재확인 결론을 findings.verification 에 남기고
// attempts/failed_streak 를 갱신한다. verdict == "failed" 이고 autoFP 가 켜져
// 있고 연속 실패가 임계 이상이면, 대기 상태(pending)에 한해 status 를
// false_positive 로 함께 전환한다(같은 트랜잭션, 알림 이벤트도 같은 규칙).
//
// 반환: 저장 후의 verification 레코드, 오탐 자동 전환 여부, 오류.
// 존재하지 않는 finding 은 오류가 아니라 no-op 이다(도중에 삭제될 수 있음).
func (d *DB) ApplyFindingVerification(ctx context.Context, findingID int64, verification string, autoFP bool, threshold int) (FindingVerificationRecord, bool, error) {
	var rec FindingVerificationRecord
	if findingID <= 0 || verification == "" {
		return rec, false, nil
	}
	if threshold < 1 {
		threshold = DefaultAutoFalsePositiveAttempts
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return rec, false, err
	}
	defer tx.Rollback()

	var status, prevJSON string
	err = tx.QueryRowContext(ctx, `SELECT status, COALESCE(verification::text, '') FROM findings WHERE id=$1 FOR UPDATE`, findingID).
		Scan(&status, &prevJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, err
	}
	var prev FindingVerificationRecord
	_ = json.Unmarshal([]byte(prevJSON), &prev)
	var doc map[string]any
	_ = json.Unmarshal([]byte(verification), &doc)
	if doc == nil {
		doc = map[string]any{}
	}
	rec.Verdict, _ = doc["verdict"].(string)
	rec.Attempts = prev.Attempts + 1
	if rec.Verdict == "failed" {
		rec.FailedStreak = prev.FailedStreak + 1
	} else {
		rec.FailedStreak = 0
	}
	doc[verifyAttemptsKey] = rec.Attempts
	doc[verifyFailedStreakKey] = rec.FailedStreak
	raw, err := json.Marshal(doc)
	if err != nil {
		return rec, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET verification=$2::jsonb WHERE id=$1`, findingID, string(raw)); err != nil {
		return rec, false, err
	}

	// 자동 전환은 운영자 담당 영역을 덮지 않는다: 아직 아무도 판정하지 않은
	// 대기(pending) 상태만 바꾼다. 이미 사람이 처리한 행은 두고 본다.
	flipped := false
	if autoFP && rec.Verdict == "failed" && rec.FailedStreak >= threshold && status == FindingPending {
		var changed bool
		if _, _, changed, _, err = SetFindingStatusTx(ctx, tx, findingID, FindingFalsePositive); err != nil {
			return rec, false, err
		}
		flipped = changed
	}
	if err := tx.Commit(); err != nil {
		return rec, false, err
	}
	return rec, flipped, nil
}
