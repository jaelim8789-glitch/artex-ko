package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// HTTPProbeOpts configures the http_probe bridge. Enabled=false leaves the
// http_probe tool off the worker's tool list entirely.
//
// The probe sends one lightweight request per (target, path) — GET or HEAD only —
// and reduces the response to a small JSON shape (status/headers/title/length/
// elapsed). The body itself is never handed to the model: only the <title>, so a
// giant page or a binary payload cannot inflate the context window.
//
// Proxy: the client uses http.ProxyFromEnvironment, which reads the same
// HTTP_PROXY/HTTPS_PROXY/NO_PROXY variables the worker already inherits from
// os.Environ() (proxyEnv / BashEnv). No explicit proxy wiring is needed.
type HTTPProbeOpts struct {
	Enabled    bool
	Timeout    time.Duration // per-request timeout (0 = 10s)
	MaxTargets int           // cap on targets per call (0 = 8)
	MaxPaths   int           // cap on paths per call (0 = 10)
	Insecure   bool          // skip TLS verification (self-signed targets)
}

// httpProbeMaxBody is how many body bytes are read to extract the title; the
// rest of the response is discarded unread.
const httpProbeMaxBody = 64 * 1024

// maxHTTPProbeResults caps how many (target,path) rows ride in one tool result.
const maxHTTPProbeResults = 40

// httpProbeKeepHeaders is the allow-list of response headers reported back.
var httpProbeKeepHeaders = []string{
	"content-type", "content-length", "server", "location", "x-powered-by",
	"strict-transport-security", "content-security-policy", "x-frame-options",
	"x-content-type-options", "access-control-allow-origin", "www-authenticate",
	"via",
}

type httpProbeResult struct {
	URL           string            `json:"url"`
	Status        int               `json:"status"`
	Headers       map[string]string `json:"headers,omitempty"`
	Title         string            `json:"title,omitempty"`
	ContentLength int64             `json:"content_length"`
	ElapsedMS     int64             `json:"elapsed_ms"`
	Error         string            `json:"error,omitempty"`
}

type httpProbeOutcome struct {
	Method    string            `json:"method"`
	Results   []httpProbeResult `json:"results"`
	Truncated bool              `json:"truncated,omitempty"`
}

// newHTTPProbeClient builds the probe client. ProxyFromEnvironment is the whole
// proxy story: it honors HTTP_PROXY/HTTPS_PROXY/NO_PROXY exactly as Bash does.
func newHTTPProbeClient(o HTTPProbeOpts) *http.Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	if o.Insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{Timeout: probeTimeout(o), Transport: tr}
}

func probeTimeout(o HTTPProbeOpts) time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 10 * time.Second
}

// normalizeProbeURL adds a scheme when the target is a bare host and attaches
// the path (the target's own path is kept when path is "/").
func normalizeProbeURL(target, path string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", fmt.Errorf("대상이 비어 있습니다")
	}
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("URL 을 해석할 수 없습니다: %q", target)
	}
	p := strings.TrimSpace(path)
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p == "/" && u.Path != "" && u.Path != "/" {
		return u.String(), nil
	}
	u.Path = p
	u.RawQuery = ""
	return u.String(), nil
}

// normalizePaths trims, de-duplicates and caps the path list (default "/").
func normalizePaths(in []string, max int) []string {
	if max <= 0 {
		max = 10
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= max {
			break
		}
	}
	if len(out) == 0 {
		out = append(out, "/")
	}
	return out
}

// extractTitle returns the <title> text (whitespace-collapsed, length-capped).
func extractTitle(body []byte) string {
	s := string(body)
	lower := strings.ToLower(s)
	i := strings.Index(lower, "<title")
	if i < 0 {
		return ""
	}
	rest := s[i:]
	if j := strings.Index(rest, ">"); j >= 0 {
		rest = rest[j+1:]
	} else {
		return ""
	}
	if k := strings.Index(strings.ToLower(rest), "</title"); k >= 0 {
		rest = rest[:k]
	}
	title := strings.Join(strings.Fields(rest), " ")
	if r := []rune(title); len(r) > 200 {
		title = string(r[:200])
	}
	return title
}

// selectedHeaders picks the allow-listed headers, lower-cased, one value each.
func selectedHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for _, k := range httpProbeKeepHeaders {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// probeOne performs a single GET/HEAD and reduces the response.
func probeOne(ctx context.Context, c *http.Client, method, target, path string, gate *bypassSendGate) httpProbeResult {
	u, err := normalizeProbeURL(target, path)
	if err != nil {
		return httpProbeResult{URL: strings.TrimSpace(target), Error: err.Error()}
	}
	pr := httpProbeResult{URL: u}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		pr.Error = err.Error()
		return pr
	}
	httpidentity.Apply(req)
	// Bypass gate: every probe is tracked, and a repeat of a blocked path is
	// refused unless it is a newer ladder variant. UA is taken AFTER
	// httpidentity.Apply so the header rung sees what actually goes on the wire.
	rec := bypassProbeRecord(req)
	if gate != nil {
		if d := gate.check(rec); d.Block {
			return httpProbeResult{URL: u, Error: "차단됨(미전송) — " + d.Reason}
		}
	}
	started := time.Now()
	resp, err := c.Do(req)
	pr.ElapsedMS = time.Since(started).Milliseconds()
	if err != nil {
		pr.Error = err.Error()
		return pr
	}
	defer resp.Body.Close()
	pr.URL = resp.Request.URL.String()
	pr.Status = resp.StatusCode
	if gate != nil {
		gate.note(bypassOutcome{bypassRecord: rec, Status: pr.Status})
	}
	pr.Headers = selectedHeaders(resp.Header)
	pr.ContentLength = resp.ContentLength
	if method == http.MethodGet {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, httpProbeMaxBody))
		pr.Title = extractTitle(data)
	}
	return pr
}

// bypassProbeRecord reduces an outbound probe request to the fields the bypass
// gate reads. The probe sends no body, so the content-type rung can never be
// evidenced by it — that is a fact about the probe, not a missing record.
func bypassProbeRecord(req *http.Request) bypassRecord {
	rec := bypassRecord{Method: req.Method, Headers: map[string]string{}, Group: bypassCanonicalPath("/")}
	if req.URL != nil {
		// RawPath keeps "%2F"-style encodings distinct from "/" — URL.Path would
		// decode them, and that difference IS the encoding rung.
		raw := req.URL.EscapedPath()
		if req.URL.RawPath != "" && req.URL.RawPath != raw {
			raw = req.URL.RawPath
		}
		if p, ok := requestPath(raw); ok {
			rec.Path = p
			rec.Group = bypassCanonicalPath(p)
		}
		rec.RawURI = req.URL.RequestURI()
	}
	// Only the request headers the gate inspects, never anything else.
	for _, name := range bypassHeaderMarkers {
		if v := req.Header.Get(name); v != "" {
			rec.Headers[name] = v
		}
	}
	return rec
}

// RunHTTPProbe probes every (target, path) pair and never returns a body.
func RunHTTPProbe(ctx context.Context, o HTTPProbeOpts, targets []string, paths []string, method string, followRedirects bool) (httpProbeOutcome, error) {
	return runHTTPProbe(ctx, o, targets, paths, method, followRedirects, nil)
}

// runHTTPProbe is RunHTTPProbe with the per-run bypass gate attached (nil = no
// gate, the historical behaviour).
func runHTTPProbe(ctx context.Context, o HTTPProbeOpts, targets []string, paths []string, method string, followRedirects bool, gate *bypassSendGate) (httpProbeOutcome, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return httpProbeOutcome{}, fmt.Errorf("http_probe: method 는 GET 또는 HEAD 만 허용됩니다")
	}
	targets = normalizeTargets(targets, o.MaxTargets)
	if len(targets) == 0 {
		return httpProbeOutcome{}, fmt.Errorf("http_probe: 최소 1개의 대상(URL/호스트)이 필요합니다")
	}
	paths = normalizePaths(paths, o.MaxPaths)
	client := newHTTPProbeClient(o)
	if !followRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	out := httpProbeOutcome{Method: method, Results: []httpProbeResult{}}
	for _, t := range targets {
		for _, p := range paths {
			if ctx.Err() != nil {
				out.Truncated = true
				return out, ctx.Err()
			}
			if len(out.Results) >= maxHTTPProbeResults {
				out.Truncated = true
				return out, nil
			}
			out.Results = append(out.Results, probeOne(ctx, client, method, t, p, gate))
		}
	}
	return out, nil
}

// ScaffoldHTTPProbeTool returns the http_probe CoreTool. sessionTargets is the
// same allow-list as nuclei_scan and port_scan: an out-of-scope target is
// refused before any request leaves the process.
func ScaffoldHTTPProbeTool(o HTTPProbeOpts, sessionTargets func() []string) actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"targets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "프로브할 대상 URL/호스트 (최대 8개). 반드시 현재 작업 범위 내 자산이어야 합니다.",
			},
			"paths": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "요청할 경로 목록(예: [\"/\", \"/admin\"]). 비우면 [\"/\"].",
			},
			"method": map[string]any{
				"type":        "string",
				"description": "GET 또는 HEAD 만 허용. 기본 GET.",
			},
			"follow_redirects": map[string]any{
				"type":        "boolean",
				"description": "리다이렉트를 따라갈지 여부. 기본 false(3xx 와 Location 을 그대로 보고).",
			},
		},
		"required": []any{"targets"},
	}
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var a struct {
			Targets         []string `json:"targets"`
			Paths           []string `json:"paths"`
			Method          string   `json:"method"`
			FollowRedirects bool     `json:"follow_redirects"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Text("http_probe: 인자를 해석할 수 없습니다: " + err.Error()), nil
		}
		targets := normalizeTargets(a.Targets, o.MaxTargets)
		if len(targets) == 0 {
			return actool.Errorf("http_probe: 대상이 비어 있습니다"), nil
		}
		if sessionTargets != nil {
			allowed := sessionTargets()
			var denied []string
			for _, t := range targets {
				if !targetAllowed(t, allowed) {
					denied = append(denied, t)
				}
			}
			if len(denied) > 0 {
				return actool.Text("http_probe: 작업 범위 밖 대상은 프로브할 수 없습니다: " + strings.Join(denied, ", ")), nil
			}
		}
		gate := bypassSendGateFor(ctx)
		res, err := runHTTPProbe(ctx, o, targets, a.Paths, a.Method, a.FollowRedirects, gate)
		b, _ := json.Marshal(res)
		out := string(b)
		if err != nil {
			out += "\n\n경고: " + err.Error()
		}
		if debt := gate.assessment().Debt; len(debt) > 0 {
			out += "\n\n우회 진행(차단된 경로):\n- " + strings.Join(bypassDebtLines(debt, bypassMaxReported), "\n- ")
		}
		return actool.Text(out), nil
	}
	return actool.Build(actool.Spec{
		Name:        "http_probe",
		Description: "여러 경로의 상태/헤더만 빠르게 훑을 때(본문 불필요). 대상 URL 의 HTTP 응답 헤더를 경량 프로브합니다(GET/HEAD). 응답 본문은 반환하지 않고 status·선별 헤더·title·content_length·elapsed_ms 만 돌려줍니다. HTTP_PROXY/HTTPS_PROXY 환경변수를 그대로 따르므로 별도 프록시 옵션은 없습니다.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}
