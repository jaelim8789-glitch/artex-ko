package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

const dsTestKey = "sk-TESTKEY-should-never-leak-1234567890"

func dsTestClient() *http.Client { c, _ := deepSeekSearchClient(""); return c }

// fakeDeepSeek serves POST /search with a canned status + body and records the
// last Authorization header so tests can assert the key travels in the header.
func fakeDeepSeek(t *testing.T, status int, body string) (*httptest.Server, *[]string) {
	t.Helper()
	var seenAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		if r.URL.Path != "/search" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &seenAuth
}

// ① 정상 응답 파싱
func TestDeepSeekSearchParsesResults(t *testing.T) {
	body := `{"results":[
		{"title":"A","url":"https://a.example/1","snippet":"first"},
		{"title":"B","url":"https://b.example/2","snippet":"second"}]}`
	srv, auth := fakeDeepSeek(t, 200, body)
	out := runDeepSeekSearch(context.Background(), dsTestClient(), srv.URL+"/", dsTestKey, "golang", 5)
	if out.Error != "" {
		t.Fatalf("unexpected error: %s", out.Error)
	}
	if out.Count != 2 || len(out.Results) != 2 {
		t.Fatalf("want 2 results, got %d (%+v)", len(out.Results), out.Results)
	}
	if out.Results[0].Title != "A" || out.Results[1].URL != "https://b.example/2" {
		t.Fatalf("bad parse: %+v", out.Results)
	}
	if len(*auth) != 1 || (*auth)[0] != "Bearer "+dsTestKey {
		t.Fatalf("expected key in Authorization header, got %v", *auth)
	}
}

// ② 결과 상한 절단 (count 상한 + 총 문자 상한)
func TestDeepSeekSearchCapsResults(t *testing.T) {
	var hits []string
	for i := 0; i < 20; i++ {
		hits = append(hits, `{"title":"t","url":"https://x.example/`+strings.Repeat("p", 50)+`","snippet":"`+strings.Repeat("s", 900)+`"}`)
	}
	srv, _ := fakeDeepSeek(t, 200, `{"results":[`+strings.Join(hits, ",")+`]}`)
	out := runDeepSeekSearch(context.Background(), dsTestClient(), srv.URL+"/", dsTestKey, "q", 100)
	if out.Count > deepSeekSearchMaxResults {
		t.Fatalf("count not capped: %d > %d", out.Count, deepSeekSearchMaxResults)
	}
	raw, _ := json.Marshal(out)
	if n := len([]rune(string(raw))); n > deepSeekSearchMaxOutput {
		t.Fatalf("output not capped: %d runes > %d", n, deepSeekSearchMaxOutput)
	}
	// per-field trims
	out2 := capDeepSeekSearch([]deepSeekSearchHit{{Title: strings.Repeat("T", 999), Snippet: strings.Repeat("S", 9999)}}, 5, 4000)
	if len([]rune(out2[0].Title)) > deepSeekSearchTitleLimit+1 {
		t.Fatalf("title not trimmed: %d", len([]rune(out2[0].Title)))
	}
	if len([]rune(out2[0].Snippet)) > deepSeekSearchSnippetLimit+1 {
		t.Fatalf("snippet not trimmed: %d", len([]rune(out2[0].Snippet)))
	}
}

// ③ 비200 → 짧은 오류
func TestDeepSeekSearchShortErrorOnNon200(t *testing.T) {
	srv, _ := fakeDeepSeek(t, http.StatusTooManyRequests, strings.Repeat("x", 5000))
	out := runDeepSeekSearch(context.Background(), dsTestClient(), srv.URL+"/", dsTestKey, "q", 3)
	if out.Error == "" {
		t.Fatal("expected an error for HTTP 429")
	}
	if len([]rune(out.Error)) > deepSeekSearchErrLimit+40 {
		t.Fatalf("error not short: %d runes", len([]rune(out.Error)))
	}
	if !strings.Contains(out.Error, "429") {
		t.Fatalf("error should carry the status: %s", out.Error)
	}
	if out.Count != 0 || len(out.Results) != 0 {
		t.Fatalf("no results expected on error: %+v", out)
	}
	// transport error path is also short and retry-free (server is closed)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	out2 := runDeepSeekSearch(context.Background(), closed.Client(), closed.URL+"/", dsTestKey, "q", 3)
	if out2.Error == "" || len([]rune(out2.Error)) > deepSeekSearchErrLimit+40 {
		t.Fatalf("transport error not short: %q", out2.Error)
	}
}

// ④ 키 미노출 — 도구 결과·오류 문자열 어디에도 API 키가 없다
func TestDeepSeekSearchNeverLeaksKey(t *testing.T) {
	// even a hostile server echoing the key back must not surface it verbatim
	cases := []struct {
		status int
		body   string
	}{
		{200, `{"results":[{"title":"` + dsTestKey + `","url":"https://a/","snippet":"ok"}]}`},
		{401, `{"error":"invalid key ` + dsTestKey + `"}`},
	}
	for _, c := range cases {
		srv, _ := fakeDeepSeek(t, c.status, c.body)
		out := runDeepSeekSearch(context.Background(), dsTestClient(), srv.URL+"/", dsTestKey, "q", 3)
		raw, _ := json.Marshal(out)
		if strings.Contains(string(raw), dsTestKey) {
			t.Fatalf("key leaked into tool result (status %d): %s", c.status, raw)
		}
		if strings.Contains(out.Error, dsTestKey) {
			t.Fatalf("key leaked into error: %s", out.Error)
		}
	}
	// the tool itself is built without embedding the key in name/description/schema
	o := WebSearchOpts{Enabled: true, Backend: DeepSeekWebSearchBackend, DeepSeekAPIKey: dsTestKey}
	tools, _ := webSearchToolsFor(o)
	if len(tools) != 1 {
		t.Fatalf("want 1 tool, got %d", len(tools))
	}
	schema, _ := json.Marshal(tools[0].InputSchema())
	if strings.Contains(tools[0].Description(), dsTestKey) || strings.Contains(string(schema), dsTestKey) {
		t.Fatal("key embedded in tool metadata")
	}
}

// ⑤ backend != deepseek 이면 도구 미노출 / deepseek 이면 deepseek_search 만
func TestWebSearchToolsGating(t *testing.T) {
	base := WebSearchOpts{Enabled: true, Backend: "ddgs"}
	if tools, sup := webSearchToolsFor(base); len(tools) != 0 || sup {
		t.Fatalf("ddgs must not add tools nor suppress SDK search: %v %v", tools, sup)
	}
	if tools, _ := webSearchToolsFor(WebSearchOpts{Enabled: false, Backend: DeepSeekWebSearchBackend, DeepSeekAPIKey: dsTestKey}); len(tools) != 0 {
		t.Fatal("disabled must not add tools")
	}
	if tools, _ := webSearchToolsFor(WebSearchOpts{Enabled: true, Backend: DeepSeekWebSearchBackend}); len(tools) != 0 {
		t.Fatal("deepseek without a key must not add tools")
	}
	ds := WebSearchOpts{Enabled: true, Backend: DeepSeekWebSearchBackend, DeepSeekAPIKey: dsTestKey, DeepSeekBaseURL: "https://api.deepseek.com"}
	tools, sup := webSearchToolsFor(ds)
	if len(tools) != 1 || tools[0].Name() != "deepseek_search" || !sup {
		t.Fatalf("deepseek must add exactly deepseek_search and suppress SDK search: %v %v", tools, sup)
	}
	// gating: the SDK web_search is dropped when the bridge is on, kept otherwise
	sdk := actool.DefaultTools()
	filtered := dropToolsByName(append(sdk, tools...), "web_search")
	for _, tl := range filtered {
		if tl.Name() == "web_search" {
			t.Fatal("web_search and deepseek_search must never coexist")
		}
	}
	if !containsToolName(filtered, "deepseek_search") {
		t.Fatal("deepseek_search missing from filtered list")
	}
	if !containsToolName(sdk, "Bash") || !containsToolName(dropToolsByName(sdk), "Bash") {
		t.Error("dropToolsByName must not remove unrelated tools")
	}
}

func containsToolName(tools []actool.CoreTool, name string) bool {
	for _, tl := range tools {
		if tl.Name() == name {
			return true
		}
	}
	return false
}

// base URL 정규화 (테스트/미러 지원)
func TestDeepSeekSearchURL(t *testing.T) {
	cases := map[string]string{
		"":                            deepSeekToolsURL,
		"https://api.deepseek.com":    "https://api.deepseek.com/v1/tools/",
		"https://api.deepseek.com/v1": "https://api.deepseek.com/v1/tools/",
		"https://x.example/v1/tools":  "https://x.example/v1/tools/",
		"https://x.example/v1/tools/": "https://x.example/v1/tools/",
	}
	for in, want := range cases {
		if got := deepSeekSearchURL(in); got != want {
			t.Errorf("deepSeekSearchURL(%q)=%q want %q", in, got, want)
		}
	}
}
