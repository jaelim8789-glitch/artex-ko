package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// C: 두 모델 대조 검증. report_finding 직후, 결정론 재확인(B4)과 별개로 활성
// 프로필과 다른 프로필에게 finding 본문을 보여 주고 판정을 받는다. 결론은
// db.ApplyFindingVerification 으로 저장되어 B4 의 attempts/failed_streak 규칙을
// 그대로 따른다. finding 1건당 1회만 부르고, 실패해도 finding 은 건드리지 않는다.

// FindingCrossCheckEnabled is supplied by the host (settings key
// finding_cross_check_enabled, default off). nil = off.
var FindingCrossCheckEnabled func() bool

// FindingCrossCheckReviewer resolves the profile a cross-check should ask: a
// profile different from the active one. nil = unavailable (the cross-check then
// skips and logs why).
var FindingCrossCheckReviewer func() (db.CrossCheckProfile, bool)

// FindingCrossCheckProvider builds the provider for the reviewer the host picked,
// plus that profile's output cap. nil = unavailable.
var FindingCrossCheckProvider func(db.CrossCheckProfile) (llm.Provider, int, bool)

const (
	// crossCheckTimeout caps one review call so a slow reviewer can't hold the
	// report_finding tool call open.
	crossCheckTimeout = 60 * time.Second
	// crossCheckMaxTokens is the output budget for the verdict + one reason line.
	crossCheckMaxTokens = 600
	// crossCheckMaxEvidence bounds how much evidence we forward to the reviewer.
	crossCheckMaxEvidence = 6000
	// crossCheckMaxSummary bounds the summary we forward.
	crossCheckMaxSummary = 2000
)

var crossCheckSystemPrompt = []string{
	"당신은 웹·네트워크 모의해킹 결과의 교차 검증자입니다. 다른 모델이 에이전트를 통해 수집한 finding 을 받습니다.",
	"목표는 허위·과장 finding 을 걸러 내는 것입니다. 전달된 근거만으로 진짜 취약점이 재현 가능하고 그 심각도를 정당화하는지 냉정하게 판단하세요.",
	"추측으로 확정하지 마세요. 근거가 부족하면 inconclusive 를 고르세요.",
	"답변은 아래 형식의 JSON 하나만 출력하세요. 설명 문장이나 마크다운 코드블록은 쓰지 마세요.",
	`{"verdict":"confirmed|refuted|inconclusive","reason":"한국어 두세 문장"}`,
	"confirmed: 전달된 증거가 주장된 취약점의 존재를 뒷받침한다. refuted: 증거가 취약점을 뒷받침하지 못하거나, 응답이 취약점이라 볼 수 없는 일반 동작이다. inconclusive: 근거가 부족해 판단할 수 없다.",
}

// crossCheckReport is what the reviewer sees: the finding's own fields only —
// no task context, no traffic the evidence didn't already quote.
type crossCheckReport struct {
	VulnClass string `json:"vuln_class"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
}

func findingCrossCheckEnabled() bool {
	return FindingCrossCheckEnabled != nil && FindingCrossCheckEnabled()
}

// crossCheckFinding asks the reviewer for a second opinion and, when it got
// one, saves it through B4's ApplyFindingVerification. It returns nil when the
// cross-check didn't run or had nothing to say, so the report keeps its shape.
func (t *ToolSet) crossCheckFinding(ctx context.Context, recorded *db.RecordedFinding, in db.RecordFindingInput) *FindingVerification {
	if recorded == nil || recorded.FindingID <= 0 || t.ts == nil {
		return nil
	}
	if FindingCrossCheckReviewer == nil || FindingCrossCheckProvider == nil {
		scopeGuardLogf("[finding-crosscheck] 대조 검증 미배선: finding=%d 건너뜀", recorded.FindingID)
		return nil
	}
	reviewer, ok := FindingCrossCheckReviewer()
	if !ok {
		scopeGuardLogf("[finding-crosscheck] 대조 모델 없음: 활성 프로필과 다른 api_key 보유 프로필이 없어 finding=%d 대조를 건너뜀", recorded.FindingID)
		return nil
	}
	prov, maxTokens, ok := FindingCrossCheckProvider(reviewer)
	if !ok || prov == nil {
		scopeGuardLogf("[finding-crosscheck] 대조 provider 생성 실패 profile=%q(%d): finding=%d 건너뜀", reviewer.Name, reviewer.ID, recorded.FindingID)
		return nil
	}
	d, err := t.ts.DB()
	if err != nil {
		scopeGuardLogf("[finding-crosscheck] DB 조회 실패 finding=%d: %v", recorded.FindingID, err)
		return nil
	}

	cctx, cancel := context.WithTimeout(ctx, crossCheckTimeout)
	defer cancel()
	verdict, reason, err := runCrossCheckReview(cctx, prov, maxTokens, in)
	if err != nil {
		scopeGuardLogf("[finding-crosscheck] 대조 호출 실패 finding=%d reviewer=%q: %v", recorded.FindingID, reviewer.Name, err)
		return nil
	}
	reviewerLabel := reviewer.Name + " / " + reviewer.Model
	raw := db.BuildCrossCheckVerification(verdict, reason, reviewerLabel)
	if _, _, err := d.ApplyFindingVerification(ctx, recorded.FindingID, raw, findingAutoFalsePositiveEnabled(), db.DefaultAutoFalsePositiveAttempts); err != nil {
		scopeGuardLogf("[finding-crosscheck] 저장 실패 finding=%d: %v", recorded.FindingID, err)
		return nil
	}
	scopeGuardLogf("[finding-crosscheck] finding=%d reviewer=%q verdict=%s", recorded.FindingID, reviewerLabel, verdict)
	return &FindingVerification{Verdict: verdict, Reason: reason + " (대조 모델: " + reviewerLabel + ")"}
}

// runCrossCheckReview sends one completion and parses the JSON verdict.
func runCrossCheckReview(ctx context.Context, prov llm.Provider, maxTokens int, in db.RecordFindingInput) (string, string, error) {
	if maxTokens <= 0 || maxTokens > crossCheckMaxTokens {
		maxTokens = crossCheckMaxTokens
	}
	body, _ := json.Marshal(crossCheckReport{
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Summary:   abbreviate(in.Summary, crossCheckMaxSummary),
		Evidence:  abbreviate(in.Evidence, crossCheckMaxEvidence),
	})
	req := llm.CompletionRequest{
		System:    crossCheckSystemPrompt,
		Messages:  []llm.Message{llm.UserText("아래 finding 을 검증해 JSON 으로 답하세요.\n" + string(body))},
		MaxTokens: maxTokens,
	}
	msg, _, _, err := prov.Complete(ctx, req)
	if err != nil {
		return "", "", err
	}
	var sb strings.Builder
	for _, b := range msg.Content {
		if b.Type == llm.BlockText {
			sb.WriteString(b.Text)
		}
	}
	verdict, reason := parseCrossCheckAnswer(sb.String())
	return verdict, reason, nil
}

// parseCrossCheckAnswer pulls {"verdict","reason"} out of the model's reply,
// tolerating a fenced code block or surrounding prose. Anything unreadable is
// inconclusive — never refuted — so a garbled answer can't flip a finding.
func parseCrossCheckAnswer(text string) (string, string) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return db.CrossCheckVerdictInconclusive, "대조 모델이 빈 응답을 돌려줬습니다"
	}
	if i := strings.Index(raw, "{"); i >= 0 {
		if j := strings.LastIndex(raw, "}"); j > i {
			raw = raw[i : j+1]
		}
	}
	var doc struct {
		Verdict string `json:"verdict"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return db.CrossCheckVerdictInconclusive, "대조 모델 응답을 해석할 수 없습니다: " + abbreviate(strings.TrimSpace(text), 120)
	}
	verdict := strings.ToLower(strings.TrimSpace(doc.Verdict))
	switch verdict {
	case db.CrossCheckVerdictConfirmed, db.CrossCheckVerdictRefuted, db.CrossCheckVerdictInconclusive:
	default:
		verdict = db.CrossCheckVerdictInconclusive
	}
	reason := strings.TrimSpace(doc.Reason)
	if reason == "" {
		reason = "대조 모델이 사유를 남기지 않았습니다"
	}
	return verdict, abbreviate(reason, 500)
}
