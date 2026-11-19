package db

import "encoding/json"

// C: 두 모델 대조 검증.
//
// report_finding 이 finding 을 기록한 직후, 활성 프로필과 다른 프로필에게 기존
// evidence 를 보여 주고 "이거 진짜 취약점이야?" 를 물어 교차 확인한다. 결론은
// B4 의 ApplyFindingVerification 로 그대로 저장된다(attempts/failed_streak 포함).
// 여기서는 그 앞단 — 대조 모델 고르기와 검증 기록에 남길 JSON 만들기 — 만 맡는다.

const (
	// CrossCheckVerdictConfirmed/Refuted/Inconclusive 는 대조 모델의 판정이다.
	// 재확인이 failed 처럼 연속 실패를 세는 판정은 refuted 하나뿐이다.
	CrossCheckVerdictConfirmed    = "confirmed"
	CrossCheckVerdictRefuted      = "refuted"
	CrossCheckVerdictInconclusive = "inconclusive"

	// crossCheckFailedVerdict 는 B4 의 과거 계약("failed" = 재확인 불일치)을 쓰는
	// 값이다. ApplyFindingVerification 은 failed 만 연속 실패로 세므로, 대조 모델의
	// 부정 판정은 이 값으로 넘겨야 오탐 자동 전환과 같은 경로를 탄다.
	crossCheckFailedVerdict = "failed"

	// crossCheckSourceKey 는 verification JSON 에서 이 기록이 대조 검증임을 표시한다.
	crossCheckSourceKey = "source"
	crossCheckSource    = "cross_check"
)

// CrossCheckProfile 는 대조용으로 고른 프로필이다. APIKey 는 여기 없다 —
// 호출자는 ID 로 다시 읽어 프로필 캐시(providerForProfile)를 거친다.
type CrossCheckProfile struct {
	ID          int64
	Name        string
	Model       string
	IsDefault   bool
	PoolExclude bool
}

// PickCrossCheckProfile 은 대조에 쓸 (활성 프로필과 다른) 프로필을 고른다.
//
// api_key 가 있는 프로필만 후보이고, 활성 프로필과 모델 이름이 같은 후보는
// 뺀다 — 같은 모델은 다른 이름을 달아도 독립된 시각이 아니다. 활성 프로필
// 자체가 없으면 "다른 프로필"이라는 조건을 확인할 수 없으므로 고르지 않는다.
// 남은 후보가 없으면 ok=false (추측해서 아무거나 부르지 않는다).
func (d *DB) PickCrossCheckProfile() (*CrossCheckProfile, bool, error) {
	active, err := d.ActiveProfile()
	if err != nil {
		return nil, false, err
	}
	if active == nil {
		return nil, false, nil
	}
	rows, err := d.Query(`SELECT id, name, model, is_default, pool_exclude FROM llm_profiles
WHERE COALESCE(api_key,'') <> ''
  AND id <> $1
  AND lower(trim(model)) <> lower(trim($2))
ORDER BY is_default DESC, priority DESC, id ASC`, active.ID, active.Model)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var p CrossCheckProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.Model, &p.IsDefault, &p.PoolExclude); err != nil {
			return nil, false, err
		}
		return &p, true, nil
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return nil, false, nil
}

// BuildCrossCheckVerification 은 대조 모델의 판정을 ApplyFindingVerification 이
// 받는 JSON 으로 만든다. verdict 는 confirmed/refuted/inconclusive 만 들어오며,
// 그 밖의 값은 inconclusive 로 본다(모델이 다른 단어를 뱉어도 오탐 전환에
// 영향이 없도록). refuted 는 B4 가 연속 실패로 세는 "failed" 로 내려보내고
// 원래 판정은 cross_check 로 남긴다. reviewer 는 호출한 프로필 이름과 모델이다.
func BuildCrossCheckVerification(verdict, reason, reviewer string) string {
	v := verdict
	switch v {
	case CrossCheckVerdictConfirmed, CrossCheckVerdictRefuted:
	default:
		v = CrossCheckVerdictInconclusive
	}
	doc := map[string]any{
		"verdict":           v,
		"reason":            reason,
		"reviewer":          reviewer,
		crossCheckSourceKey: crossCheckSource,
	}
	if v == CrossCheckVerdictRefuted {
		doc["verdict"] = crossCheckFailedVerdict
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	return string(raw)
}
