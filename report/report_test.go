package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func testFinding(t *testing.T, id int64, name, severity string, extra map[string]any) *db.Node {
	t.Helper()
	m := map[string]any{"name": name, "severity": severity, "summary": name + " 요약"}
	for k, v := range extra {
		m[k] = v
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("payload 직렬화 실패: %v", err)
	}
	return &db.Node{ID: id, Kind: db.KindFinding, Payload: raw}
}

func testIntent(id int64, summary string) *db.Node {
	raw, _ := json.Marshal(map[string]any{"summary": summary})
	return &db.Node{ID: id, Kind: db.KindIntent, Payload: raw}
}

func TestReportExecSummaryAndCoverage(t *testing.T) {
	out := Markdown(Input{
		Title:       "확장 보고서",
		Goal:        "전수 점검",
		GeneratedAt: time.Date(2026, 11, 15, 9, 0, 0, 0, time.UTC),
		AssetCounts: map[string]int{"host": 2, "url": 7},
		Findings: []*db.Node{
			testFinding(t, 10, "SQL 주입", "critical", map[string]any{"asset_ids": []int64{3}}),
			testFinding(t, 11, "정보 노출", "low", nil),
		},
		AssetLabels: map[int64]string{3: "api.demo.local/login"},
	})
	for _, want := range []string{
		"## 목차",
		"1. [요약](#요약)",
		"2. [자산 커버리지](#자산-커버리지)",
		"3. [공격 경로](#공격-경로)",
		"## 요약",
		"| 심각도 | 개수 |",
		"| 심각 | 1 |",
		"| 낮음 | 1 |",
		"**총평**: 심각 등급",
		"## 자산 커버리지",
		"| 자산 유형 | 개수 |",
		"| 합계 | 9 |",
		"취약점이 지목한 자산: **1/2**건",
		"- **대상 자산**: api.demo.local/login",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("보고서에 %q 가 없다:\n%s", want, out)
		}
	}
	if r, ok := containsHan(out); ok {
		t.Fatalf("확장 보고서에 중국어 한자 %q 가 남아 있다", string(r))
	}
}

func TestReportEmptyVerdict(t *testing.T) {
	out := Markdown(Input{Title: "빈 작업", GeneratedAt: time.Now()})
	for _, want := range []string{
		"## 자산 커버리지",
		"_등록된 자산이 없습니다._",
		"_탐색 그래프에서 의도→발견 경로를 확인하지 못했습니다._",
		"이번 탐색에서 확인된 취약점이 없습니다",
		"_이번에 확인된 취약점이 없습니다._",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("빈 보고서에 %q 가 없다:\n%s", want, out)
		}
	}
	if strings.Contains(out, "4. [취약점]") {
		t.Errorf("취약점 0건인데 목차에 취약점 항목이 있다")
	}
}

func TestReportAttackPathAndRepro(t *testing.T) {
	out := Markdown(Input{
		Title:       "체인",
		GeneratedAt: time.Date(2026, 11, 15, 9, 0, 0, 0, time.UTC),
		Findings: []*db.Node{
			testFinding(t, 20, "인증 우회", "high", map[string]any{"curl-command": "curl -s $(cat /tmp/u)"}),
			testFinding(t, 21, "디렉터리 노출", "medium", nil),
		},
		Nodes: []*db.Node{testIntent(5, "로그인 흐름 점검"), testIntent(6, "정적 자원 점검")},
		Edges: []db.Edge{
			{From: 5, Rel: db.RelYields, To: 20},
			{From: 6, Rel: db.RelYields, To: 21},
			{From: 5, Rel: db.RelYields, To: 99}, // 발견이 아닌 노드는 무시
		},
	})
	for _, want := range []string{
		"## 공격 경로",
		"**의도 #5** 로그인 흐름 점검 → 발견 1건",
		"**의도 #6** 정적 자원 점검 → 발견 1건",
		"발견 노드 #20",
		"**재현 절차:**",
		"```bash",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("보고서에 %q 가 없다:\n%s", want, out)
		}
	}
	if strings.Contains(out, "#99") {
		t.Errorf("finding 이 아닌 에지 대상이 공격 경로에 섞였다")
	}
	if strings.Count(out, "**재현 절차:**") != 1 {
		t.Errorf("curl 이 없는 발견에도 재현 절차가 출력됐다:\n%s", out)
	}
}
