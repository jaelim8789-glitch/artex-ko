package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestFindingCrossCheckParseAnswer(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain", `{"verdict":"confirmed","reason":"재현됨"}`, db.CrossCheckVerdictConfirmed},
		{"refuted", `{"verdict":"refuted","reason":"일반 200 응답"}`, db.CrossCheckVerdictRefuted},
		{"fenced", "```json\n{\"verdict\":\"inconclusive\",\"reason\":\"근거 부족\"}\n```", db.CrossCheckVerdictInconclusive},
		{"prose around", `판단 결과: {"verdict":"Confirmed","reason":"ok"} 이상입니다.`, db.CrossCheckVerdictConfirmed},
		{"unknown word", `{"verdict":"probably","reason":"음"}`, db.CrossCheckVerdictInconclusive},
		{"empty", ``, db.CrossCheckVerdictInconclusive},
		{"not json", `confirmed`, db.CrossCheckVerdictInconclusive},
	}
	for _, c := range cases {
		verdict, reason := parseCrossCheckAnswer(c.in)
		if verdict != c.want {
			t.Fatalf("%s: verdict=%q want %q", c.name, verdict, c.want)
		}
		if reason == "" {
			t.Fatalf("%s: empty reason", c.name)
		}
	}
}

// 스위치가 꺼져 있거나 대조 모델 배선이 없으면 아무 것도 하지 않고 nil 을 돌려준다.
func TestFindingCrossCheckDisabledAndUnwired(t *testing.T) {
	prevOn, prevRev, prevProv := FindingCrossCheckEnabled, FindingCrossCheckReviewer, FindingCrossCheckProvider
	t.Cleanup(func() {
		FindingCrossCheckEnabled, FindingCrossCheckReviewer, FindingCrossCheckProvider = prevOn, prevRev, prevProv
	})
	FindingCrossCheckEnabled, FindingCrossCheckReviewer, FindingCrossCheckProvider = nil, nil, nil
	if findingCrossCheckEnabled() {
		t.Fatal("nil switch must be off")
	}
	on := true
	FindingCrossCheckEnabled = func() bool { return on }
	if !findingCrossCheckEnabled() {
		t.Fatal("switch on must report enabled")
	}
	var ts ToolSet
	recorded := &db.RecordedFinding{FindingID: 1}
	if got := ts.crossCheckFinding(t.Context(), recorded, db.RecordFindingInput{}); got != nil {
		t.Fatalf("unwired cross-check must return nil, got %+v", got)
	}
	if got := ts.crossCheckFinding(t.Context(), nil, db.RecordFindingInput{}); got != nil {
		t.Fatalf("nil finding must return nil, got %+v", got)
	}
	FindingCrossCheckReviewer = func() (db.CrossCheckProfile, bool) { return db.CrossCheckProfile{}, false }
	FindingCrossCheckProvider = func(db.CrossCheckProfile) (llm.Provider, int, bool) { return nil, 0, false }
	if got := ts.crossCheckFinding(t.Context(), recorded, db.RecordFindingInput{}); got != nil {
		t.Fatalf("no reviewer profile must return nil, got %+v", got)
	}
}
