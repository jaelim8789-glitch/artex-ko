package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// 上流 7140d14 的 DeepSeek Tools REST 桥(api.deepseek.com/v1/tools/search)。
//
// 与 norma 内置的 web_search(走 Anthropic messages 里的 web_search_20250305
// server tool，每次搜索=一次模型推理)完全不同：这是独立 REST 接口，按成功检索
// 计费，与 LLM 配置的 format(openai/anthropic)无关。因此两者互斥：backend
// =="deepseek" 时由本桥提供 deepseek_search，内置 web_search 不再挂上，避免模型
// 看到两个功能重叠的搜索工具。

// DeepSeekWebSearchBackend is exported for server/manager.go's settings wiring.
const DeepSeekWebSearchBackend = "deepseek"

// deepSeekToolsURL is the official DeepSeek Tools REST base (tests may override
// it per tool instance).
const deepSeekToolsURL = "https://api.deepseek.com/v1/tools/"

const (
	deepSeekSearchMaxResults   = 5       // 单次结果条数上限(请求与输出都按它截断)
	deepSeekSearchMaxOutput    = 4000    // 工具结果总字符上限(防提示词膨胀)
	deepSeekSearchTitleLimit   = 200     // 单条标题字符上限
	deepSeekSearchSnippetLimit = 500     // 单条摘要字符上限
	deepSeekSearchBodyLimit    = 1 << 20 // 响应体读取上限
	deepSeekSearchErrLimit     = 200     // 错误摘要字符上限
	deepSeekSearchTimeout      = 30 * time.Second
)

// ErrDeepSeekSearchNoKey is returned by DeepSeekSearchProbe (and the settings test
// endpoint) when no key is configured.
const ErrDeepSeekSearchNoKey = "DeepSeek 검색 API 키가 없습니다"

// deepSeekSearchURL returns the tools base URL. Empty base → the official
// endpoint; a custom base (tests, mirror) is accepted with or without the
// /v1/tools suffix.
func deepSeekSearchURL(base string) string {
	b := strings.TrimRight(strings.TrimSpace(base), "/")
	switch {
	case b == "":
		return deepSeekToolsURL
	case strings.HasSuffix(b, "/tools"):
		return b + "/"
	case strings.HasSuffix(b, "/v1"):
		return b + "/tools/"
	default:
		return b + "/v1/tools/"
	}
}

// deepSeekSearchClient builds the egress client. A dedicated search proxy is
// applied only when it parses into an absolute URL; an invalid one disables the
// tool rather than silently going direct (matches the upstream behaviour).
func deepSeekSearchClient(proxy string) (*http.Client, bool) {
	c := &http.Client{Timeout: deepSeekSearchTimeout}
	if p := strings.TrimSpace(proxy); p != "" {
		parsed, err := url.Parse(p)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return nil, false
		}
		c.Transport = &http.Transport{Proxy: http.ProxyURL(parsed)}
	}
	return c, true
}

// deepSeekSearchActive reports whether the DeepSeek REST bridge owns web search
// for these opts: only when search is enabled, the backend is exactly
// "deepseek", and a key is present.
func deepSeekSearchActive(o WebSearchOpts) bool {
	return o.Enabled && strings.TrimSpace(o.Backend) == DeepSeekWebSearchBackend &&
		strings.TrimSpace(o.DeepSeekAPIKey) != ""
}

// deepSeekTools returns the deepseek_search tool, or nil when the bridge is not
// active for these opts. Callers must not also offer the built-in web_search.
func deepSeekTools(o WebSearchOpts) []actool.CoreTool {
	if !deepSeekSearchActive(o) {
		return nil
	}
	client, ok := deepSeekSearchClient(o.Proxy)
	if !ok {
		return nil
	}
	return []actool.CoreTool{scaffoldDeepSeekSearchTool(o.DeepSeekAPIKey, client, deepSeekSearchURL(o.DeepSeekBaseURL))}
}

// webSearchToolsFor returns the web-search tools an agent should add to its base
// tools, and whether the SDK's own web_search must be switched OFF.
//
// At most ONE search tool is ever offered:
//   - bridge active (backend=="deepseek" + key): deepseek_search; the SDK's
//     web_search is suppressed so the two never appear side by side.
//   - any other backend, or the bridge is not active: nil, and the SDK's
//     web_search keeps its existing gate (agentcore.Options.EnableWebSearch).
func webSearchToolsFor(o WebSearchOpts) (tools []actool.CoreTool, suppressSDKSearch bool) {
	if deepSeekSearchActive(o) {
		return deepSeekTools(o), true
	}
	return nil, false
}

type deepSeekSearchHit struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet,omitempty"`
}

type deepSeekSearchOutcome struct {
	Query   string              `json:"query"`
	Count   int                 `json:"count"`
	Results []deepSeekSearchHit `json:"results"`
	Error   string              `json:"error,omitempty"`
}

func scaffoldDeepSeekSearchTool(key string, client *http.Client, base string) actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"query": map[string]any{"type": "string", "description": "검색어"},
			"count": map[string]any{"type": "integer", "description": fmt.Sprintf("결과 개수 (1-%d, 기본 %d)", deepSeekSearchMaxResults, deepSeekSearchMaxResults), "minimum": 1, "maximum": deepSeekSearchMaxResults},
		},
		"required": []any{"query"},
	}
	run := func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
		var a struct {
			Query string `json:"query"`
			Count int    `json:"count"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("deepseek_search: 인자를 해석할 수 없습니다"), nil
		}
		b, _ := json.Marshal(runDeepSeekSearch(ctx, client, base, key, a.Query, a.Count))
		return actool.Text(string(b)), nil
	}
	return actool.Build(actool.Spec{
		Name:        "deepseek_search",
		Description: fmt.Sprintf("제품/CVE 취약점을 모를 때 먼저 검색. DeepSeek 검색 API로 웹을 검색해 상위 결과의 제목·URL·요약을 돌려줍니다(최대 %d건). 읽기 전용, 외부 네트워크 요청.", deepSeekSearchMaxResults),
		Schema:      schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// runDeepSeekSearch performs exactly one POST. Any failure (non-2xx, transport
// error, bad JSON) becomes a short message for the model — no retry.
func runDeepSeekSearch(ctx context.Context, client *http.Client, base, key, query string, count int) deepSeekSearchOutcome {
	return redactDeepSeekKey(runDeepSeekSearchRaw(ctx, client, base, key, query, count), key)
}

func runDeepSeekSearchRaw(ctx context.Context, client *http.Client, base, key, query string, count int) deepSeekSearchOutcome {
	query = strings.TrimSpace(query)
	if query == "" {
		return deepSeekSearchOutcome{Error: "검색어가 비어 있습니다"}
	}
	if count <= 0 || count > deepSeekSearchMaxResults {
		count = deepSeekSearchMaxResults
	}
	body, _ := json.Marshal(map[string]any{"query": query, "count": count})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"search", strings.NewReader(string(body)))
	if err != nil {
		return deepSeekSearchOutcome{Query: query, Error: "요청 생성 실패: " + deepSeekErrorMessage(err.Error())}
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(key))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return deepSeekSearchOutcome{Query: query, Error: "검색 요청 실패: " + deepSeekErrorMessage(err.Error())}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, deepSeekSearchBodyLimit))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return deepSeekSearchOutcome{Query: query, Error: fmt.Sprintf("DeepSeek 검색 HTTP %d: %s", resp.StatusCode, deepSeekErrorMessage(string(raw)))}
	}
	var parsed struct {
		Results []deepSeekSearchHit `json:"results"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return deepSeekSearchOutcome{Query: query, Error: "DeepSeek 응답을 해석할 수 없습니다"}
	}
	out := deepSeekSearchOutcome{Query: query, Results: capDeepSeekSearch(parsed.Results, count, deepSeekSearchMaxOutput)}
	out.Count = len(out.Results)
	if out.Count == 0 {
		out.Error = "검색 결과가 없습니다"
	}
	return out
}

// redactDeepSeekKey scrubs the API key from everything the model can see. The key
// only legitimately travels in the Authorization header, but a misbehaving
// gateway can echo it back in titles/errors — never let it reach the transcript.
func redactDeepSeekKey(out deepSeekSearchOutcome, key string) deepSeekSearchOutcome {
	key = strings.TrimSpace(key)
	if key == "" {
		return out
	}
	mask := func(s string) string { return strings.ReplaceAll(s, key, "[redacted]") }
	out.Error = mask(out.Error)
	for i := range out.Results {
		out.Results[i].Title = mask(out.Results[i].Title)
		out.Results[i].URL = mask(out.Results[i].URL)
		out.Results[i].Snippet = mask(out.Results[i].Snippet)
	}
	return out
}

// capDeepSeekSearch trims the hit list to at most max items, trims each field,
// and stops adding hits once the accumulated text would exceed maxChars.
func capDeepSeekSearch(hits []deepSeekSearchHit, max, maxChars int) []deepSeekSearchHit {
	if max <= 0 || max > deepSeekSearchMaxResults {
		max = deepSeekSearchMaxResults
	}
	out := make([]deepSeekSearchHit, 0, max)
	total := 0
	for _, h := range hits {
		if len(out) >= max {
			break
		}
		clean := deepSeekSearchHit{
			Title:   abbreviate(h.Title, deepSeekSearchTitleLimit),
			URL:     strings.TrimSpace(h.URL),
			Snippet: abbreviate(h.Snippet, deepSeekSearchSnippetLimit),
		}
		total += len([]rune(clean.Title)) + len([]rune(clean.URL)) + len([]rune(clean.Snippet))
		if len(out) > 0 && total > maxChars {
			break
		}
		out = append(out, clean)
	}
	return out
}

// deepSeekErrorMessage keeps an error snippet short. The API key never appears
// here (it only travels in the Authorization header), but the result is trimmed
// defensively so an echoing gateway can't dump a large body into the prompt.
func deepSeekErrorMessage(s string) string {
	return abbreviate(strings.TrimSpace(s), deepSeekSearchErrLimit)
}

// DeepSeekSearchProbe runs a one-off search against the official endpoint,
// bypassing the tool layer. Never retries.
func DeepSeekSearchProbe(ctx context.Context, key, proxy, query string, count int) (int, error) {
	if strings.TrimSpace(key) == "" {
		return 0, fmt.Errorf("%s", ErrDeepSeekSearchNoKey)
	}
	client, ok := deepSeekSearchClient(proxy)
	if !ok {
		return 0, fmt.Errorf("검색 프록시 URL이 올바르지 않습니다")
	}
	out := runDeepSeekSearch(ctx, client, deepSeekToolsURL, key, query, count)
	if out.Error != "" {
		return out.Count, fmt.Errorf("%s", out.Error)
	}
	return out.Count, nil
}
