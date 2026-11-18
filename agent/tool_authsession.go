package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// auth_session does ONE login and then re-probes paths with the resulting
// session (cookie jar + optional bearer token), comparing each response with the
// anonymous baseline. It exists because jwt_attack only forges tokens and
// credential_attack only harvests status codes: neither can walk the
// authenticated surface afterwards.
//
// Safety: one login attempt per call (never brute force — that is
// credential_attack's job), GET-only probes, per-request gap, hard request cap,
// body cap and snippet cap. Credentials are never echoed into the result: free
// text is scrubbed and other fields are run through a value mask.
const (
	authSessionProbeGap    = 300 * time.Millisecond
	authSessionMaxPaths    = 20
	authSessionMaxRequests = authSessionMaxPaths*2 + 1 // baseline 20 + login 1 + auth 20
	authSessionSnippetLen  = 200
	authSessionTimeout     = 15 * time.Second
)

type authSessionProbe struct {
	Path       string `json:"path"`
	StatusAnon int    `json:"status_anon"`
	StatusAuth int    `json:"status_auth"`
	LenAnon    int    `json:"len_anon"`
	LenAuth    int    `json:"len_auth"`
	Gained     bool   `json:"gained,omitempty"`
	Snippet    string `json:"snippet,omitempty"`
	ErrorAnon  string `json:"error_anon,omitempty"`
	ErrorAuth  string `json:"error_auth,omitempty"`
}

type authSessionOutcome struct {
	URL         string             `json:"url"`
	Method      string             `json:"method"`
	LoggedIn    bool               `json:"logged_in"`
	LoginStatus int                `json:"login_status"`
	LoginLength int                `json:"login_length"`
	TokenFound  bool               `json:"token_found,omitempty"`
	LoginError  string             `json:"login_error,omitempty"`
	AuthGained  bool               `json:"auth_gained"`
	Requests    int                `json:"requests"`
	Probes      []authSessionProbe `json:"probes"`
	Notes       string             `json:"notes"`
	Conclusion  string             `json:"conclusion"`
}

// authSessionMask replaces every secret-looking value in s. Credentials are the
// one thing that must never reach the model transcript or a log line.
func authSessionMask(s string, secrets ...string) string {
	for _, sec := range secrets {
		if strings.TrimSpace(sec) == "" {
			continue
		}
		s = strings.ReplaceAll(s, sec, "***")
	}
	return s
}

// authSessionFinger returns a short non-reversible marker for a secret so the
// result can say "token found" without carrying the token itself.
func authSessionFinger(sec string) string {
	if sec == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(sec))
	return hex.EncodeToString(sum[:])[:8]
}

func authSessionSnippet(body []byte) string {
	return abbreviate(string(body), authSessionSnippetLen)
}

// digJSON walks a dotted path ("authentication.token") through a decoded JSON
// object and returns the string/number found there.
func digJSON(v any, path string) string {
	cur := v
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur, ok = m[part]
		if !ok {
			return ""
		}
	}
	switch t := cur.(type) {
	case string:
		return t
	case float64:
		return fmt.Sprintf("%v", t)
	}
	return ""
}

// authSessionLogin sends exactly one login request. No loop, no retry.
func authSessionLogin(ctx context.Context, c *http.Client, method, loginURL, userField, passField, user, pass, extraBody, contentType string) (int, []byte, error) {
	body := url.Values{}
	body.Set(userField, user)
	body.Set(passField, pass)
	var payload string
	if strings.EqualFold(contentType, "application/json") {
		var m map[string]any
		if extraBody != "" {
			if err := json.Unmarshal([]byte(extraBody), &m); err != nil {
				return 0, nil, fmt.Errorf("extra_body 가 JSON 이 아닙니다")
			}
		}
		if m == nil {
			m = map[string]any{}
		}
		m[userField] = user
		m[passField] = pass
		b, _ := json.Marshal(m)
		payload = string(b)
	} else {
		payload = body.Encode()
		if extraBody != "" {
			payload += "&" + strings.TrimLeft(extraBody, "&")
		}
	}
	if len(payload) > credentialRequestBody {
		return 0, nil, fmt.Errorf("로그인 본문이 너무 큽니다")
	}
	req, err := http.NewRequestWithContext(ctx, method, loginURL, strings.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", httpidentity.UserAgent())
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, webAttackMaxBody))
	return resp.StatusCode, b, err
}

// RunAuthSession logs in once and probes probePaths anonymously and then
// authenticated. Out-of-scope login/probe URLs are refused before any request.
func RunAuthSession(ctx context.Context, o WebAttackOpts, allowed []string, target, loginURL, method, userField, passField, extraBody, contentType, user, pass string, probePaths []string, tokenHeader, sessionCookie string) (authSessionOutcome, error) {
	if strings.TrimSpace(target) == "" {
		return authSessionOutcome{}, fmt.Errorf("auth_session: 대상이 비어 있습니다")
	}
	if strings.TrimSpace(user) == "" || strings.TrimSpace(pass) == "" {
		return authSessionOutcome{}, fmt.Errorf("auth_session: username/password 가 필요합니다")
	}
	if userField == "" || passField == "" {
		return authSessionOutcome{}, fmt.Errorf("auth_session: user_field/pass_field 가 필요합니다")
	}
	if method == "" {
		method = http.MethodPost
	}
	method = strings.ToUpper(method)
	if method != http.MethodPost && method != http.MethodGet {
		return authSessionOutcome{}, fmt.Errorf("auth_session: 로그인 메서드는 POST/GET 만 허용합니다")
	}
	if contentType == "" {
		contentType = "application/x-www-form-urlencoded"
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	base := strings.TrimRight(target, "/")
	if loginURL == "" {
		return authSessionOutcome{}, fmt.Errorf("auth_session: login_url 이 필요합니다")
	}
	if !strings.Contains(loginURL, "://") {
		loginURL = base + "/" + strings.TrimLeft(loginURL, "/")
	}
	var paths []string
	seen := map[string]bool{}
	for _, p := range probePaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "://") {
			p = strings.TrimRight(resolveAuthPath(base, p), "/")
			if p == "" {
				continue
			}
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		paths = append(paths, p)
		if len(paths) >= authSessionMaxPaths {
			break
		}
	}
	out := authSessionOutcome{URL: loginURL, Method: method}
	if len(paths) == 0 {
		out.Conclusion = "probe_paths 가 비어 있습니다: 인증 후 어떤 경로도 확인하지 않았습니다."
		out.Notes = "확인 경로 없음"
		return out, nil
	}
	// Scope: the target, the login URL and EVERY probe URL must match the
	// allow-list. Refusal happens here, before a single request goes out.
	check := append([]string{target, loginURL}, paths...)
	if d := webAttackAllow(func() []string { return allowed }, check); len(d) > 0 {
		return authSessionOutcome{}, fmt.Errorf("auth_session: 작업 범위 밖 대상: %s", strings.Join(d, ", "))
	}

	secrets := []string{pass, user}
	last := time.Time{}

	// a) baseline — anonymous. Cookies from a prior session are NOT sent here;
	// anon must really be anonymous for the 401→200 diff to mean anything.
	doGET := func(client *http.Client, abs string, auth bool) (int, []byte, error) {
		if d := time.Since(last); !last.IsZero() && d < authSessionProbeGap {
			select {
			case <-ctx.Done():
				return 0, nil, ctx.Err()
			case <-time.After(authSessionProbeGap - d):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, abs, nil)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("User-Agent", httpidentity.UserAgent())
		if auth && sessionCookie != "" {
			req.Header.Set("Cookie", sessionCookie)
		}
		last = time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, webAttackMaxBody))
		return resp.StatusCode, b, rerr
	}

	anonClient := webAttackClient(o)
	results := make([]authSessionProbe, len(paths))
	for i, p := range paths {
		if ctx.Err() != nil {
			out.Conclusion = "컨텍스트 종료로 중단"
			out.Probes = results
			return out, nil
		}
		st, body, err := doGET(anonClient, p, false)
		out.Requests++
		results[i] = authSessionProbe{Path: p, StatusAnon: st, LenAnon: len(body)}
		if err != nil {
			results[i].ErrorAnon = authSessionMask(err.Error(), secrets...)
		}
	}

	// b) one login, session carried in a cookie jar.
	jar, _ := cookiejar.New(nil)
	authClient := webAttackClient(o)
	authClient.Jar = jar
	if sessionCookie != "" {
		// pre-seeded cookie (CSRF/session handed in by the caller) for the base host.
		if bu, perr := url.Parse(base); perr == nil {
			var cks []*http.Cookie
			for _, part := range strings.Split(sessionCookie, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
				if !ok || k == "" {
					continue
				}
				cks = append(cks, &http.Cookie{Name: k, Value: strings.TrimSpace(v)})
			}
			if len(cks) > 0 {
				jar.SetCookies(bu, cks)
			}
		}
	}
	if d := time.Since(last); !last.IsZero() && d < authSessionProbeGap {
		select {
		case <-ctx.Done():
			out.Conclusion = "컨텍스트 종료로 중단"
			out.Probes = results
			return out, nil
		case <-time.After(authSessionProbeGap - d):
		}
	}
	loginStatus, loginBody, lerr := authSessionLogin(ctx, authClient, method, loginURL, userField, passField, user, pass, extraBody, contentType)
	last = time.Now()
	out.Requests++
	out.LoginStatus = loginStatus
	out.LoginLength = len(loginBody)
	if lerr != nil {
		out.LoginError = authSessionMask(lerr.Error(), secrets...)
	}
	// Success signal: 2xx/3xx. A redirect to the login page itself is the common
	// "wrong password" pattern and still counts as logged_in — the 401→200 diff
	// on the probes is the real verdict, so we never claim auth_gained from here.
	out.LoggedIn = lerr == nil && loginStatus >= 200 && loginStatus < 400

	bearer := ""
	if tokenHeader != "" && len(loginBody) > 0 {
		var doc any
		if json.Unmarshal(loginBody, &doc) == nil {
			bearer = digJSON(doc, tokenHeader)
		}
		if bearer == "" {
			out.Notes = "token_header 를 JSON 에서 찾지 못했습니다(쿠키만 사용)."
		}
	}
	if bearer != "" {
		out.TokenFound = true
		secrets = append(secrets, bearer)
	}

	// c) the same paths with the session.
	for i := range results {
		if ctx.Err() != nil {
			out.Conclusion = "컨텍스트 종료로 중단"
			out.Probes = results
			return out, nil
		}
		p := results[i].Path
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p, nil)
		if err != nil {
			results[i].ErrorAuth = authSessionMask(err.Error(), secrets...)
			continue
		}
		req.Header.Set("User-Agent", httpidentity.UserAgent())
		if sessionCookie != "" {
			req.Header.Set("Cookie", sessionCookie)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if d := time.Since(last); !last.IsZero() && d < authSessionProbeGap {
			select {
			case <-ctx.Done():
				out.Probes = results
				return out, nil
			case <-time.After(authSessionProbeGap - d):
			}
		}
		st, body, gerr := func() (int, []byte, error) {
			resp, rerr := authClient.Do(req)
			last = time.Now()
			if rerr != nil {
				return 0, nil, rerr
			}
			defer resp.Body.Close()
			b, berr := io.ReadAll(io.LimitReader(resp.Body, webAttackMaxBody))
			return resp.StatusCode, b, berr
		}()
		out.Requests++
		results[i].StatusAuth = st
		results[i].LenAuth = len(body)
		if gerr != nil {
			results[i].ErrorAuth = authSessionMask(gerr.Error(), secrets...)
			continue
		}
		// d) the diff: anon denied (401/403) → auth reached (2xx).
		results[i].Gained = (results[i].StatusAnon == http.StatusUnauthorized || results[i].StatusAnon == http.StatusForbidden) &&
			st >= 200 && st < 300
		if st >= 200 && st < 300 {
			results[i].Snippet = authSessionMask(authSessionSnippet(body), secrets...)
		}
		if results[i].Gained {
			out.AuthGained = true
		}
	}

	out.Probes = results
	gained := 0
	for _, r := range results {
		if r.Gained {
			gained++
		}
	}
	switch {
	case !out.LoggedIn:
		out.Conclusion = fmt.Sprintf("로그인 실패(status=%d, 1회만 시도): 인증 후 영역은 확인하지 않았습니다.", loginStatus)
	case gained > 0:
		out.Conclusion = fmt.Sprintf("인증 후 접근 확인: %d/%d 경로가 비로그인 401/403 → 로그인 2xx 로 바뀌었습니다.", gained, len(results))
	default:
		out.Conclusion = fmt.Sprintf("로그인은 2xx/3xx 였지만(%d) probe 경로에서 401/403→2xx 전환이 없습니다. 경로가 틀렸거나 세션을 쿠키/토큰 외 방식으로 요구할 수 있습니다.", loginStatus)
	}
	if out.Notes == "" {
		out.Notes = "baseline 은 비로그인(쿠키 미전송) 요청입니다. snippet 은 200자, 본문 상한 512KB, 요청 상한 41회, 간격 300ms."
	}
	return out, nil
}

// resolveAuthPath joins a relative probe path onto the base URL and returns an
// absolute URL. Scope is still decided by targetAllowed on the host, so this only
// has to produce a well-formed URL. Returns "" when base does not parse.
func resolveAuthPath(base, p string) string {
	bu, err := url.Parse(strings.TrimRight(base, "/") + "/")
	if err != nil || bu.Host == "" {
		return ""
	}
	ru, err := url.Parse(p)
	if err != nil {
		return ""
	}
	return bu.ResolveReference(ru).String()
}

func ScaffoldAuthSessionTool(o WebAttackOpts, sessionTargets func() []string) actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target":         map[string]any{"type": "string", "description": "범위 내 대상 호스트/URL"},
			"login_url":      map[string]any{"type": "string", "description": "로그인 처리 URL(절대 또는 상대 경로)"},
			"method":         map[string]any{"type": "string", "description": "로그인 메서드 POST(기본) 또는 GET"},
			"user_field":     map[string]any{"type": "string", "description": "사용자 필드명 (예: username)"},
			"pass_field":     map[string]any{"type": "string", "description": "비밀번호 필드명 (예: password)"},
			"extra_body":     map[string]any{"type": "string", "description": "추가 본문(JSON 이면 JSON 객체 문자열, 아니면 a=b&c=d)"},
			"content_type":   map[string]any{"type": "string", "description": "application/x-www-form-urlencoded(기본) 또는 application/json"},
			"username":       map[string]any{"type": "string", "description": "로그인에 쓸 사용자명 1개(스프레이 아님)"},
			"password":       map[string]any{"type": "string", "description": "로그인에 쓸 비밀번호 1개(스프레이 아님)"},
			"probe_paths":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "로그인 후 확인할 경로(최대 20). GET 만 사용."},
			"token_header":   map[string]any{"type": "string", "description": "응답 JSON 의 토큰 필드 경로(예: authentication.token). 있으면 Bearer 헤더로 사용."},
			"session_cookie": map[string]any{"type": "string", "description": "사전에 가진 세션/CSRF 쿠키(name=value; ...). 선택."},
		},
		"required": []any{"target", "login_url", "user_field", "pass_field", "username", "password", "probe_paths"},
	}
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var a struct {
			Target        string   `json:"target"`
			LoginURL      string   `json:"login_url"`
			Method        string   `json:"method"`
			UserField     string   `json:"user_field"`
			PassField     string   `json:"pass_field"`
			ExtraBody     string   `json:"extra_body"`
			ContentType   string   `json:"content_type"`
			Username      string   `json:"username"`
			Password      string   `json:"password"`
			ProbePaths    []string `json:"probe_paths"`
			TokenHeader   string   `json:"token_header"`
			SessionCookie string   `json:"session_cookie"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Text("auth_session: 인자를 해석할 수 없습니다: " + err.Error()), nil
		}
		var allowed []string
		if sessionTargets != nil {
			allowed = sessionTargets()
		}
		res, err := RunAuthSession(ctx, o, allowed, a.Target, a.LoginURL, a.Method, a.UserField, a.PassField, a.ExtraBody, a.ContentType, a.Username, a.Password, a.ProbePaths, a.TokenHeader, a.SessionCookie)
		if err != nil {
			return actool.Text("auth_session: " + err.Error()), nil
		}
		// Belt and braces: scrub the serialized result once more so no code path
		// can leak the password even if a future field forgets to mask.
		text := authSessionMask(authSessionJSON(res), a.Password, a.Username)
		return actool.Text(text), nil
	}
	return actool.Build(actool.Spec{
		Name:        "auth_session",
		Description: "로그인 폼/API 를 찾았고 계정 1쌍이 있을 때(1회). 로그인 1회 후 세션(쿠키/Bearer)을 유지하며 probe_paths 를 재요청해 비로그인 401/403 → 로그인 2xx 로 바뀌는 인증 후 영역을 찾습니다. GET 만, 요청 상한 41회, 간격 300ms, 자격증명은 결과에 표시하지 않습니다.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

func authSessionJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
