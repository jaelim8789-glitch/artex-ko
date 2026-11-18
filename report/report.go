// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node

	// Following fields are optional and additive (older callers keep working).
	// Edges are the exploration edges of the task (intent --yields--> fact/finding).
	Edges []db.Edge
	// Nodes are intent/fact nodes referenced by Edges. Summary is read from each
	// node's payload "summary"; only intent nodes are used for the attack-path
	// section, other kinds are ignored.
	Nodes []*db.Node
	// AssetLabels maps asset id → human label. Used to name the assets a finding
	// points at (finding payload "asset_ids").
	AssetLabels map[int64]string
	// FailureMap is the task's blocked-path map (ledger C1): which paths answered
	// 403/404, the bypass rungs tried and what is left for the next task.
	// FailureMapVerified=false means the recorded traffic could not be read, so
	// an empty map must not read as "nothing was blocked".
	FailureMap         []FailureMapRow
	FailureMapVerified bool
	FailureMapNote     string
}

// FailureMapRow is one blocked path rendered in the report's failure-map table.
type FailureMapRow struct {
	Path      string
	Statuses  string
	StepsDone []string
	Remaining []string
	Closed    bool
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	Curl      string
	AssetIDs  []int64
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string  `json:"vulnclass"`
		Name      string  `json:"name"`
		Severity  string  `json:"severity"`
		Summary   string  `json:"summary"`
		Curl      string  `json:"curl-command"`
		AssetIDs  []int64 `json:"asset_ids"`
		Evidence  struct {
			PoC  string `json:"poc"`
			Curl string `json:"curl-command"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	poc := p.Evidence.PoC
	curl := p.Curl
	if curl == "" {
		curl = p.Evidence.Curl
	}
	return findingView{
		VulnClass: p.VulnClass,
		Name:      p.Name,
		Severity:  p.Severity,
		Summary:   p.Summary,
		PoC:       poc,
		Curl:      curl,
		AssetIDs:  p.AssetIDs,
	}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// sevCounts 는 심각도별 개수를 센다. sevRank 에 없는 값은 info 로 묶는다.
func sevCounts(fs []findingView) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		key := strings.ToLower(strings.TrimSpace(f.Severity))
		if _, ok := sevRank[key]; !ok || key == "" {
			key = "info"
		}
		out[key]++
	}
	return out
}

// verdict 는 보고서 총평 한 줄을 만든다.
func verdict(counts map[string]int, total int) string {
	switch {
	case total == 0:
		return "이번 탐색에서 확인된 취약점이 없습니다. 자산 노출면은 점검되었으나 추가 심화 탐색을 권장합니다."
	case counts["critical"] > 0:
		return fmt.Sprintf("심각 등급 취약점 %d건이 확인되어 즉시 조치가 필요합니다.", counts["critical"])
	case counts["high"] > 0:
		return fmt.Sprintf("높음 등급 취약점 %d건이 확인되어 우선 조치를 권장합니다.", counts["high"])
	default:
		return fmt.Sprintf("중간 이하 등급 취약점 %d건이 확인되었습니다.", total)
	}
}

// assetCount 는 자산 id → 라벨 매핑에서 라벨을 찾고, 없으면 `#id` 로 표기한다.
func assetLabel(labels map[int64]string, id int64) string {
	if l := strings.TrimSpace(labels[id]); l != "" {
		return l
	}
	return fmt.Sprintf("#%d", id)
}

// nodeSummary 는 노드 payload 의 summary 필드를 꺼낸다.
func nodeSummary(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return strings.TrimSpace(p.Summary)
}

// intentChain 은 에지(src intent --yields--> dst finding)로 의도→발견 체인을 만든다.
type intentChain struct {
	IntentID   int64
	IntentText string
	FindingIDs []int64
}

// chains 는 Edges 에서 rel=yields 이고 dst 가 finding 인 경로를 의도별로 묶어
// 정렬된 목록을 돌려준다. Intents 순서는 첫 등장 순, 내부 finding id 오름차순.
func chains(edges []db.Edge, nodes []*db.Node, findingIDs map[int64]bool) []intentChain {
	texts := map[int64]string{}
	for _, n := range nodes {
		if n != nil && n.Kind == db.KindIntent {
			texts[n.ID] = nodeSummary(n)
		}
	}
	idx := map[int64]int{}
	var out []intentChain
	for _, e := range edges {
		if e.Rel != db.RelYields || !findingIDs[e.To] {
			continue
		}
		i, ok := idx[e.From]
		if !ok {
			i = len(out)
			idx[e.From] = i
			out = append(out, intentChain{IntentID: e.From, IntentText: texts[e.From]})
		}
		out[i].FindingIDs = append(out[i].FindingIDs, e.To)
	}
	for i := range out {
		sort.Slice(out[i].FindingIDs, func(a, b int) bool { return out[i].FindingIDs[a] < out[i].FindingIDs[b] })
	}
	return out
}

// Markdown renders the report.
func Markdown(in Input) string {
	fs := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		fs = append(fs, parseFinding(n))
	}
	sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
	counts := sevCounts(fs)

	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)

	var b strings.Builder
	fmt.Fprintf(&b, "# 침투 테스트 보고서: %s\n\n", nz(in.Title, "이름 없는 작업"))

	// TOC
	b.WriteString("## 목차\n\n")
	b.WriteString("1. [요약](#요약)\n")
	b.WriteString("2. [자산 커버리지](#자산-커버리지)\n")
	b.WriteString("3. [공격 경로](#공격-경로)\n")
	b.WriteString("4. [실패 지도](#실패-지도)\n")
	if len(fs) > 0 {
		b.WriteString("5. [취약점](#취약점)\n\n")
	} else {
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "- **작업 목표**: %s\n", nz(in.Goal, "(지정되지 않음)"))
	fmt.Fprintf(&b, "- **생성 시각**: %s\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// 1. Executive summary
	b.WriteString("\n## 요약\n\n")
	b.WriteString("- 확인된 취약점: **")
	fmt.Fprintf(&b, "%d**건\n", len(fs))
	b.WriteString("- 자산: ")
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n### 심각도별 집계\n\n")
	b.WriteString("| 심각도 | 개수 |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "심각"}, {"high", "높음"}, {"medium", "중간"}, {"low", "낮음"}, {"info", "정보"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	fmt.Fprintf(&b, "\n**총평**: %s\n", verdict(counts, len(fs)))

	// 2. Asset coverage
	b.WriteString("\n## 자산 커버리지\n\n")
	if len(types) == 0 {
		b.WriteString("_등록된 자산이 없습니다._\n")
	} else {
		b.WriteString("| 자산 유형 | 개수 |\n| --- | --- |\n")
		total := 0
		for _, t := range types {
			total += in.AssetCounts[t]
			fmt.Fprintf(&b, "| %s | %d |\n", t, in.AssetCounts[t])
		}
		fmt.Fprintf(&b, "| 합계 | %d |\n", total)
	}
	if len(fs) > 0 {
		linked := 0
		for _, f := range fs {
			if len(f.AssetIDs) > 0 {
				linked++
			}
		}
		fmt.Fprintf(&b, "\n취약점이 지목한 자산: **%d/%d**건.\n", linked, len(fs))
	}

	// 3. Attack path
	b.WriteString("\n## 공격 경로\n\n")
	findingIDs := map[int64]bool{}
	for _, n := range in.Findings {
		if n != nil {
			findingIDs[n.ID] = true
		}
	}
	cs := chains(in.Edges, in.Nodes, findingIDs)
	if len(cs) == 0 {
		b.WriteString("_탐색 그래프에서 의도→발견 경로를 확인하지 못했습니다._\n")
	} else {
		fmt.Fprintf(&b, "총 %d개의 탐색 의도가 취약점 %d건을 산출했습니다.\n\n", len(cs), len(findingIDs))
		for i, c := range cs {
			fmt.Fprintf(&b, "%d. **의도 #%d** %s → 발견 %d건\n", i+1, c.IntentID, nz(c.IntentText, "(설명 없음)"), len(c.FindingIDs))
			for _, id := range c.FindingIDs {
				fmt.Fprintf(&b, "   - 발견 노드 #%d\n", id)
			}
		}
	}

	// 4. Failure map (ledger C1): blocked paths, tried bypass steps, what is left.
	b.WriteString("\n## 실패 지도\n\n")
	b.WriteString("다음 작업이 처음부터 다시 시도하지 않도록, 차단(403/404)된 경로와 시도한 우회 단계, 남은 단계를 기록합니다.\n\n")
	switch {
	case !in.FailureMapVerified:
		fmt.Fprintf(&b, "_차단 경로를 검증할 수 없습니다: %s_\n", nz(in.FailureMapNote, "녹화 트래픽을 읽지 못했습니다"))
	case len(in.FailureMap) == 0:
		b.WriteString("_녹화된 요청에서 403/404 로 차단된 경로가 없습니다._\n")
	default:
		b.WriteString("| 경로 | 상태 | 시도한 단계 | 남은 단계 |\n| --- | --- | --- | --- |\n")
		for _, r := range in.FailureMap {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				mdCell(r.Path), nz(mdCell(r.Statuses), "-"), mdCell(nz(strings.Join(r.StepsDone, ", "), "없음")), mdCell(failureMapRemaining(r)))
		}
	}

	// 5. Findings detail
	b.WriteString("\n## 취약점\n\n")
	if len(fs) == 0 {
		b.WriteString("_이번에 확인된 취약점이 없습니다._\n\n")
	} else {
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "미분류")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if len(f.AssetIDs) > 0 {
				labels := make([]string, 0, len(f.AssetIDs))
				for _, id := range f.AssetIDs {
					labels = append(labels, assetLabel(in.AssetLabels, id))
				}
				fmt.Fprintf(&b, "- **대상 자산**: %s\n\n", strings.Join(labels, ", "))
			}
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / 증거:**\n\n```\n%s\n```\n\n", f.PoC)
			}
			if f.Curl != "" {
				fmt.Fprintf(&b, "**재현 절차:**\n\n```bash\n%s\n```\n\n", strings.TrimSpace(f.Curl))
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

// mdCell escapes a value so it cannot break the table's cell separators.
func mdCell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(strings.TrimSpace(s))
}

// failureMapRemaining renders the row's "left" column: the concrete forms never
// sent while the ladder is open, or the reason it closed.
func failureMapRemaining(r FailureMapRow) string {
	if r.Closed {
		return "없음(닫힘)"
	}
	if len(r.Remaining) == 0 {
		return "남은 단계 기록 없음"
	}
	return strings.Join(r.Remaining, "; ")
}
