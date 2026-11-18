package agent

import (
	"strings"
	"testing"
)

// TestToolChoiceBlock pins the situation→tool map: the eight rows the model is
// meant to reach for instead of hand-writing a python script per probe (task
// 287: 56 python runs, 1 jwt_attack, 0 http_probe). Budget: 8 mapping lines,
// 400 chars worst case.
func TestToolChoiceBlock(t *testing.T) {
	full := toolChoiceEachRow()
	rows := strings.Count(full, "\n- ")
	if rows != 8 {
		t.Fatalf("map must carry 8 rows at most, got %d:\n%s", rows, full)
	}
	for name, got := range map[string]string{"each-row": full, "production": toolChoiceFull()} {
		if n := len([]rune(got)); n > 400 {
			t.Fatalf("%s map is %d runes, budget is 400:\n%s", name, n, got)
		}
	}
	for _, want := range []string{
		"http_probe", "jwt_attack", "auth_session", "sourcemap_hunt",
		"credential_extract", "deepseek_search", "bypass_debt", "python 스크립트",
		"10개 이하", // anti-overuse: path cap
	} {
		if !strings.Contains(full, want) {
			t.Fatalf("map missing %q:\n%s", want, full)
		}
	}
}

// TestToolChoiceBlockGatesOnRegisteredTools: the map must never name a tool that
// is not registered — same rule as webAttackBlock.
func TestToolChoiceBlockGatesOnRegisteredTools(t *testing.T) {
	onlyProbe := toolChoiceBlockCovered(true, true, false, false, false, false, false, false)
	if !strings.Contains(onlyProbe, "http_probe") {
		t.Fatalf("http_probe row missing when it is registered:\n%s", onlyProbe)
	}
	for _, banned := range []string{"jwt_attack", "auth_session", "sourcemap_hunt", "credential_extract", "deepseek_search", "bypass"} {
		if strings.Contains(onlyProbe, banned) {
			t.Fatalf("map names unregistered tool %q:\n%s", banned, onlyProbe)
		}
	}
	if got := toolChoiceBlockCovered(false, false, false, false, false, false, false, true); got != "" {
		t.Fatalf("no mapped tool → no map, got %q", got)
	}
}

// TestWorkerPromptCarriesToolChoice pins the wiring: the web-attack worker (the
// role that had the tool-description problem) carries the map, and a task with
// no such tools does not.
func TestWorkerPromptCarriesToolChoice(t *testing.T) {
	web := workerSystemWithWebAttack("127.0.0.1:8080", "/ca.pem", "/d", "/d", true, true, true)
	if strings.Count(web, "상황→도구") != 1 {
		t.Fatalf("web-attack worker must carry the map exactly once, got %d", strings.Count(web, "상황→도구"))
	}
	plain := workerSystemWithWebAttack("", "", "/d", "/d", false, false, false)
	if strings.Contains(plain, "상황→도구") {
		t.Fatal("worker without those tools must not carry the map")
	}
}

// TestToolDescriptionsStateWhen pins the "when" line that was missing from every
// attack-surface tool description: each must open with a situation, not just
// what the tool does.
func TestToolDescriptionsStateWhen(t *testing.T) {
	allow := func() []string { return []string{"127.0.0.1"} }
	cases := map[string]string{
		"http_probe":         ScaffoldHTTPProbeTool(HTTPProbeOpts{Enabled: true}, allow).Description(),
		"jwt_attack":         ScaffoldJWTTool(WebAttackOpts{Enabled: true}, allow).Description(),
		"sourcemap_hunt":     ScaffoldSourcemapTool(WebAttackOpts{Enabled: true}, allow).Description(),
		"auth_session":       ScaffoldAuthSessionTool(WebAttackOpts{Enabled: true}, allow).Description(),
		"credential_extract": ScaffoldCredentialExtractTool(nil).Description(),
	}
	wants := map[string]string{
		"http_probe":         "여러 경로",
		"jwt_attack":         "토큰",
		"sourcemap_hunt":     "SPA",
		"auth_session":       "로그인 폼",
		"credential_extract": "덤프",
	}
	for name, desc := range cases {
		if !strings.HasPrefix(desc, wants[name]) {
			t.Fatalf("%s description must open with its situation (%q), got %q", name, wants[name], desc)
		}
	}
}

// TestPlannerSummarySuggestsTool pins the planner one-line rule (advisory, not a
// constraint) and that planner prompts are rendered from the same body.
func TestPlannerSummarySuggestsTool(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "建议顺带点明该用哪个内置工具") {
		t.Fatal("planner summary rule must suggest naming a tool")
	}
	if !strings.Contains(plannerDefaultTmpl, "不是限制") {
		t.Fatal("planner tool hint must stay advisory, not mandatory")
	}
}
