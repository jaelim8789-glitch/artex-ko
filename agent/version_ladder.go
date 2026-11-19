package agent

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// B5: 버전 → CVE → PoC 사다리.
//
// The planner can already call deepseek_search, but it had no reason to: nothing
// told it which product/version it had seen, so "search for CVEs" never fired.
// This block supplies the missing trigger — it surfaces observed version strings
// from the graph and names the exact ladder to walk (fingerprint → CVE search →
// nuclei tag scan or manual verification intent).
//
// The ladder is advisory: it must never fabricate a CVE. deepseek_search is what
// confirms a mapping, and a fact recorded from it is still "inferred" until a
// request proves exploitability.

// maxVersionHints bounds how many version strings one round surfaces.
const maxVersionHints = 6

// versionTokenRe matches the version-ish fragments that actually show up in
// fingerprints: "Apache/2.4.49", "nginx 1.18.0", "Juice Shop 20.4.0",
// "jquery-1.12.4.min.js". A bare number is deliberately NOT matched — it would
// drag in IDs, ports and byte counts.
var versionTokenRe = regexp.MustCompile(`(?i)\b([a-z][a-z0-9_.]{1,24})(?:[/ _]|-\s*)?v?(\d+\.\d+(?:\.\d+)?)\b`)

// versionNoise are leading tokens that look like a product but are structure
// (paths, schemes, mime types) rather than software names.
var versionNoise = map[string]bool{
	"http": true, "https": true, "www": true, "api": true, "v": true,
	"application": true, "text": true, "css": true, "html": true,
	"javascript": true, "json": true, "utf": true, "iso": true, "rfc": true,
	"x": true, "ver": true, "version": true,
}

// VersionHint is one product/version pair the planner should act on.
type VersionHint struct {
	Product string `json:"product"`
	Version string `json:"version"`
	Source  string `json:"source"` // 자유 텍스트 라벨("server header" 등)
}

// extractVersionHints pulls product/version pairs out of free text.
// Empty/duplicate hints are dropped; order follows first appearance.
func extractVersionHints(text string) []VersionHint {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []VersionHint
	for _, m := range versionTokenRe.FindAllStringSubmatch(text, -1) {
		product := strings.ToLower(strings.Trim(m[1], "._-"))
		version := m[2]
		if product == "" || versionNoise[product] {
			continue
		}
		if !strings.ContainsAny(version, ".") {
			continue
		}
		key := product + "/" + version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, VersionHint{Product: product, Version: version, Source: "graph"})
		if len(out) >= maxVersionHints {
			break
		}
	}
	return out
}

// renderVersionLadder names the ladder for each observed version. It returns ""
// when nothing version-like was seen, so tasks against unknown targets do not
// read a dangling instruction.
func renderVersionLadder(hints []VersionHint) string {
	if len(hints) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n**버전 → CVE → PoC(강제)**：아래 제품/버전이 관측되었습니다.  **CVE 번호를 지어내지 마라.**")
	for _, h := range hints {
		fmt.Fprintf(&b, "\n- %s %s", h.Product, h.Version)
	}
	b.WriteString("\n")
	b.WriteString("순서대로 진행한다：\n")
	b.WriteString("1) 위 버전을 fact(confidence=confirmed)로 기록한다 — 근거는 실제 응답 헤더/배너 원문이어야 한다.\n")
	b.WriteString("2) deepseek_search 로 \"<제품> <버전> CVE\" 를 검색해 **실재하는** CVE 후보를 얻는다. 검색 결과에 없는 번호는 쓰지 않는다.\n")
	b.WriteString("3) 후보를 fact(confidence=inferred)로 남긴다.\n")
	b.WriteString("4) CVE 후보를 얻었으면 **반드시 nuclei_scan 을 실제로 실행**해 검증한다. template_id=CVE-<연도>-<번호> 를 지정하고, 템플릿 id 를 모르면 tags 에 제품/기술 태그(예: apache)를 지정한다. 검색만 하고 끝내지 마라 — 검증 실행 없이 후보를 finding 으로 올리지 않는다.\n")
	b.WriteString("5) PoC 는 **범위 안 URL 에 실제 요청**으로만 확정한다. 버전이 취약 범위에 있다는 사실만으로 finding 을 내지 않는다.")
	return b.String()
}

// sortVersionHints orders hints deterministically so prompts are cache-stable
// (same graph → same block).
func sortVersionHints(hints []VersionHint) {
	sort.SliceStable(hints, func(i, j int) bool {
		if hints[i].Product != hints[j].Product {
			return hints[i].Product < hints[j].Product
		}
		return hints[i].Version < hints[j].Version
	})
}

// versionLadderRoundBlock is the per-round part: empty when the graph cannot be
// read or holds nothing version-like, so unknown targets never read a dangling
// instruction.
func versionLadderRoundBlock(tsx *ToolSet) string {
	if tsx == nil {
		return ""
	}
	hints := extractVersionHints(graphOverviewText(tsx.graphOverviewData()))
	sortVersionHints(hints)
	return renderVersionLadder(hints)
}

// graphOverviewText flattens the overview's text carriers so version-looking
// strings anywhere in the snapshot are considered.
func graphOverviewText(data any) string {
	if data == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%v", data)
	return b.String()
}
