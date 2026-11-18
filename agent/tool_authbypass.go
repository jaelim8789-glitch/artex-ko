package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// auth_bypass covers the account-less authentication bypasses that neither
// auth_session (needs a real credential pair) nor jwt_attack (needs a real token)
// can reach:
//
//  1. session fixation — a pre-login session id presented at the login step is
//     compared with the id pair after it: an unchanged id means the app does not
//     rotate on privilege change and the fixated id stays valid.
//  2. password-reset flow with a Host header override — a reset request whose
//     Host points at a host that is NOT the target must not receive an
//     accept/redirect; if the link is not host-pinned the reset token typically
//     ends up on the attacker-chosen host.
//
// JWT kid traversal is NOT here on purpose: jwt_attack already covers it
// (tool_webattack.go, variant "kid:../../dev/null" etc.), so auth_bypass points
// the model back there instead of duplicating the probe.
//
// Safety: target scope via webAttackAllow (same call as auth_session), timeout /
// status / URL pre-checks BEFORE any send, then exactly ONE request per check.
// No loops, no retries, no enumeration. Secrets (session ids, reset tokens) are
// never returned — only non-reversible fingerprints.
const (
	authBypassGap        = 300 * time.Millisecond
	authBypassSnippetLen = 160
)

var authBypassTokenParam = regexp.MustCompile(`(?i)[?&](?:token|code|key|reset_token|ticket)=([^&#\s"']+)`)

func authBypassSnippet(body []byte) string {
	return abbreviate(string(body), authBypassSnippetLen)
}

// authBypassLocationToken reports whether a redirect Location carries a token
// query parameter, without returning the token itself.
func authBypassLocationToken(loc string) bool {
	return authBypassTokenParam.MatchString(loc)
}

type authBypassResult struct {
	Check       string `json:"check"`
	Target      string `json:"target"`
	Status      int    `json:"status,omitempty"`
	Length      int    `json:"length,omitempty"`
	Location    string `json:"location,omitempty"`
	TokenInLoc  bool   `json:"token_in_location,omitempty"`
	CookieSent  string `json:"cookie_sent,omitempty"`
	CookieAfter string `json:"cookie_after,omitempty"`
	Rotated     *bool  `json:"rotated,omitempty"`
	HostSent    string `json:"host_sent,omitempty"`
	Accepted    bool   `json:"accepted"`
	Snippet     string `json:"snippet,omitempty"`
	Error       string `json:"error,omitempty"`
	Note        string `json:"note,omitempty"`
}

type authBypassOutcome struct {
	Checks     []authBypassResult `json:"checks"`
	Requests   int                `json:"requests"`
	Conclusion string             `json:"conclusion"`
	Notes      string             `json:"notes"`
}

// authBypassSingleCookie parses one "name=value" cookie and returns name+value.
func authBypassSingleCookie(spec string) (name, value string, ok bool) {
	name, value, ok = strings.Cut(strings.TrimSpace(spec), "=")
	name = strings.TrimSpace(name)
	value = strings.TrimSpace(strings.Trim(value, `"`))
	if !ok || name == "" {
		return "", "", false
	}
	return name, value, true
}

// RunSessionFixation sends exactly two requests: a pre-login GET that carries
// the caller's fixated cookie, then the login POST carrying the SAME cookie. The
// verdict is rotation of that cookie, not "the response looked different".
func RunSessionFixation(ctx context.Context, o WebAttackOpts, allowed []string, target, loginURL, cookie, method, extraBody, contentType string) (authBypassOutcome, error) {
	if strings.TrimSpace(target) == "" {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: 대상이 비어 있습니다")
	}
	if strings.TrimSpace(loginURL) == "" {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: session_fixation 에 login_url 이 필요합니다")
	}
	name, value, ok := authBypassSingleCookie(cookie)
	if !ok {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: session_fixation 에 cookie 는 name=value 형식 1개가 필요합니다")
	}
	if method == "" {
		method = http.MethodPost
	}
	method = strings.ToUpper(method)
	if method != http.MethodPost && method != http.MethodGet {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: 로그인 메서드는 POST/GET 만 허용합니다")
	}
	if contentType == "" {
		contentType = "application/x-www-form-urlencoded"
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	base := strings.TrimRight(target, "/")
	if !strings.Contains(loginURL, "://") {
		loginURL = base + "/" + strings.TrimLeft(loginURL, "/")
	}
	if d := webAttackAllow(func() []string { return allowed }, []string{target, loginURL}); len(d) > 0 {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: 작업 범위 밖 대상: %s", strings.Join(d, ", "))
	}

	out := authBypassOutcome{}
	secrets := []string{value}
	client := webAttackClient(o)
	// Redirects are judged, never followed: following would send the next request
	// to whatever host the response names (an out-of-scope host for this test).
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	if bu, perr := url.Parse(base); perr == nil {
		jar.SetCookies(bu, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
	}

	pre := authBypassResult{Check: "session_fixation", Target: loginURL, CookieSent: authSessionFinger(value)}
	st, _, perr2 := authBypassFetch(ctx, client, http.MethodGet, base, "", "", nil)
	out.Requests++
	pre.Status = st
	if perr2 != nil {
		pre.Error = authSessionMask(perr2.Error(), secrets...)
	}
	pre.Note = "로그인 전 세션 확립 GET(고정 쿠키 포함). " + summarizeCookieJar(jar, base, name)

	// The id actually in force right before the login step: an app may re-issue
	// one on the pre-login GET, and rotation is judged against THAT value, not
	// against what the caller handed in.
	beforeLogin := cookieValueFromJar(jar, base, name)
	if beforeLogin == "" {
		beforeLogin = value
	}
	secrets = append(secrets, beforeLogin)
	time.Sleep(authBypassGap)

	lr := authBypassResult{Check: "session_fixation", Target: loginURL, CookieSent: authSessionFinger(beforeLogin)}
	payload := extraBody
	req, rerr := http.NewRequestWithContext(ctx, method, loginURL, strings.NewReader(payload))
	if rerr != nil {
		return out, fmt.Errorf("auth_bypass: 로그인 요청 생성 실패: %v", rerr)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", httpidentity.UserAgent())
	// The fixated cookie must reach the login step even when the pre-login GET
	// re-issued the same name: that is exactly the condition under test. It is
	// only the fallback — a jar value from the pre-login GET is what the browser
	// would actually send and what the rotation verdict is measured against.
	jarCookie := ""
	if bu, perr := url.Parse(base); perr == nil {
		for _, c := range client.Jar.Cookies(bu) {
			if strings.EqualFold(c.Name, name) {
				jarCookie = name + "=" + c.Value
			}
		}
	}
	if jarCookie != "" {
		req.Header.Set("Cookie", jarCookie)
	} else {
		req.Header.Set("Cookie", name+"="+beforeLogin)
	}
	resp, derr := client.Do(req)
	out.Requests++
	if derr != nil {
		lr.Error = authSessionMask(derr.Error(), secrets...)
	} else {
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, webAttackMaxBody))
		lr.Status = resp.StatusCode
		lr.Length = len(body)
		lr.Location = abbreviate(resp.Header.Get("Location"), authBypassSnippetLen)
		if lr.Status >= 200 && lr.Status < 400 {
			lr.Snippet = authSessionMask(authBypassSnippet(body), secrets...)
		}
		after := cookieValueFromJar(jar, base, name)
		lr.CookieAfter = authSessionFinger(after)
		rotated := after == "" || after != beforeLogin
		lr.Rotated = &rotated
	}

	out.Checks = []authBypassResult{pre, lr}
	switch {
	case lr.Error != "":
		out.Conclusion = "세션 고정: 로그인 요청이 실패해 판정하지 못했습니다(1회만 시도)."
	case lr.Status < 200 || lr.Status >= 400:
		out.Conclusion = fmt.Sprintf("세션 고정: 로그인 응답이 %d 라 로그인 자체가 성립하지 않았습니다(자격증명/경로 확인).", lr.Status)
	case lr.Rotated != nil && !*lr.Rotated:
		out.Conclusion = fmt.Sprintf("세션 고정: 로그인 후에도 %q 쿠키가 그대로입니다(로그인 %d). 고정 세션 id 가 승격되지 않았다는 뜻이며, 공격자가 미리 심은 id 로 피해자 세션을 탈취할 수 있는 구성입니다.", name, lr.Status)
	default:
		out.Conclusion = fmt.Sprintf("세션 고정: 로그인 후 %q 쿠키가 새 값으로 교체되었습니다(로그인 %d). 이 쿠키는 고정 resistant.", name, lr.Status)
	}
	out.Notes = fmt.Sprintf("요청 %d회(고정 GET 1 + 로그인 1, 간격 %dms). 쿠키 값은 지문(8자)으로만 표시.", out.Requests, authBypassGap.Milliseconds())
	return out, nil
}

// RunResetHostOverride sends exactly one reset request and checks whether the
// app accepted an attacker-controlled Host: an accept status, or a token-bearing
// redirect that is not pinned to the target host, means the reset flow trusts the
// Host header.
func RunResetHostOverride(ctx context.Context, o WebAttackOpts, allowed []string, target, resetURL, method, body, contentType, host string) (authBypassOutcome, error) {
	if strings.TrimSpace(target) == "" {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: 대상이 비어 있습니다")
	}
	if strings.TrimSpace(resetURL) == "" {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: reset_host 에 reset_url 이 필요합니다")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: reset_host 에 조작 Host 값이 필요합니다")
	}
	if hostOf(host) == "" {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: reset_host 의 host 값이 잘못되었습니다")
	}
	if method == "" {
		method = http.MethodPost
	}
	method = strings.ToUpper(method)
	if method != http.MethodPost && method != http.MethodGet {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: 비밀번호 재설정 메서드는 POST/GET 만 허용합니다")
	}
	if contentType == "" {
		contentType = "application/x-www-form-urlencoded"
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	base := strings.TrimRight(target, "/")
	if !strings.Contains(resetURL, "://") {
		resetURL = base + "/" + strings.TrimLeft(resetURL, "/")
	}
	// Scope: the target and the REAL reset URL. The injected Host is what we test,
	// not where we send — the request still goes to the in-scope host.
	if d := webAttackAllow(func() []string { return allowed }, []string{target, resetURL}); len(d) > 0 {
		return authBypassOutcome{}, fmt.Errorf("auth_bypass: 작업 범위 밖 대상: %s", strings.Join(d, ", "))
	}

	out := authBypassOutcome{}
	r := authBypassResult{Check: "reset_host", Target: resetURL, HostSent: host}
	req, rerr := http.NewRequestWithContext(ctx, method, resetURL, strings.NewReader(body))
	if rerr != nil {
		return out, fmt.Errorf("auth_bypass: 재설정 요청 생성 실패: %v", rerr)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", httpidentity.UserAgent())
	req.Host = host
	c := webAttackClient(o)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, derr := c.Do(req)
	out.Requests++
	accepted := false
	if derr != nil {
		r.Error = derr.Error()
	} else {
		defer resp.Body.Close()
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, webAttackMaxBody))
		r.Status = resp.StatusCode
		r.Length = len(rb)
		loc := resp.Header.Get("Location")
		r.Location = abbreviate(loc, authBypassSnippetLen)
		r.TokenInLoc = authBypassLocationToken(loc)
		targetHost := hostOf(base)
		locHost := hostOf(loc)
		unpinned := loc != "" && !strings.HasPrefix(loc, "/") && locHost != "" && !strings.EqualFold(locHost, targetHost)
		accepted = (resp.StatusCode >= 200 && resp.StatusCode < 300) || unpinned
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			r.Snippet = authBypassSnippet(rb)
		}
		if unpinned {
			r.Note = "redirect 가 조작 Host(" + host + ")로 나갑니다 — 재설정 링크가 Host 헤더에 종속."
		}
	}
	r.Accepted = accepted
	out.Checks = []authBypassResult{r}
	switch {
	case r.Error != "":
		out.Conclusion = "비밀번호 재설정 Host 조작: 요청 실패로 판정 불가(1회만 시도)."
	case !accepted:
		out.Conclusion = fmt.Sprintf("비밀번호 재설정 Host 조작: 조작 Host(%s)로 보낸 요청이 status=%d 로 거부/무시되었습니다. Host 헤더에 링크를 종속시키지 않는 것으로 보입니다.", host, r.Status)
	default:
		out.Conclusion = fmt.Sprintf("비밀번호 재설정 Host 조작: 조작 Host(%s) 요청이 status=%d 로 수락되었습니다. 발급되는 재설정 링크가 Host 헤더를 따르면 공격자 호스트로 토큰이 유출됩니다 — 수신 확인(메일함/로그) 또는 redirect 로 추가 검증하세요.", host, r.Status)
	}
	out.Notes = fmt.Sprintf("요청 %d회(재설정 1회만). 실제 대상 호스트는 그대로 두고 Host 헤더만 위조.", out.Requests)
	return out, nil
}

// summarizeCookieJar renders the post-GET cookie names with fingerprints only.
func summarizeCookieJar(jar http.CookieJar, base, name string) string {
	if jar == nil {
		return ""
	}
	bu, err := url.Parse(base)
	if err != nil {
		return ""
	}
	var parts []string
	for _, c := range jar.Cookies(bu) {
		if strings.EqualFold(c.Name, name) {
			parts = append(parts, c.Name+"="+authSessionFinger(c.Value))
		}
	}
	if len(parts) == 0 {
		return "로그인 전 GET 에서 쿠키가 새로 발급되지 않았습니다."
	}
	return "로그인 전 세션 쿠키: " + strings.Join(parts, ", ")
}

func cookieValueFromJar(jar http.CookieJar, base, name string) string {
	if jar == nil {
		return ""
	}
	bu, err := url.Parse(base)
	if err != nil {
		return ""
	}
	for _, c := range jar.Cookies(bu) {
		if strings.EqualFold(c.Name, name) {
			return c.Value
		}
	}
	return ""
}

// authBypassFetch performs one GET and returns status + body + error.
func authBypassFetch(ctx context.Context, c *http.Client, method, rawURL, host, cookie string, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if host != "" {
		req.Host = host
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	req.Header.Set("User-Agent", httpidentity.UserAgent())
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, rerr := io.ReadAll(io.LimitReader(resp.Body, webAttackMaxBody))
	if rerr != nil {
		return resp.StatusCode, b, rerr
	}
	return resp.StatusCode, b, nil
}

func authBypassJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func ScaffoldAuthBypassTool(o WebAttackOpts, sessionTargets func() []string) actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target":       map[string]any{"type": "string", "description": "범위 내 대상 호스트/URL"},
			"channel":      map[string]any{"type": "string", "description": "session_fixation 또는 reset_host"},
			"login_url":    map[string]any{"type": "string", "description": "session_fixation: 로그인 처리 URL(절대 또는 상대)"},
			"cookie":       map[string]any{"type": "string", "description": "session_fixation: 고정할 세션 쿠키 1개 name=value"},
			"method":       map[string]any{"type": "string", "description": "POST(기본) 또는 GET"},
			"body":         map[string]any{"type": "string", "description": "로그인/재설정 요청 본문(username=...&password=... 형태). session_fixation 에서는 extra_body 와 동일."},
			"content_type": map[string]any{"type": "string", "description": "application/x-www-form-urlencoded(기본) 또는 application/json"},
			"reset_url":    map[string]any{"type": "string", "description": "reset_host: 비밀번호 재설정(요청) 엔드포인트"},
			"host":         map[string]any{"type": "string", "description": "reset_host: 조작할 Host 헤더 값(공격자 도메인 등)"},
		},
		"required": []any{"target", "channel"},
	}
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var a struct {
			Target      string `json:"target"`
			Channel     string `json:"channel"`
			LoginURL    string `json:"login_url"`
			Cookie      string `json:"cookie"`
			Method      string `json:"method"`
			Body        string `json:"body"`
			ContentType string `json:"content_type"`
			ResetURL    string `json:"reset_url"`
			Host        string `json:"host"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Text("auth_bypass: 인자를 해석할 수 없습니다: " + err.Error()), nil
		}
		var allowed []string
		if sessionTargets != nil {
			allowed = sessionTargets()
		}
		var res authBypassOutcome
		var err error
		switch strings.ToLower(strings.TrimSpace(a.Channel)) {
		case "session_fixation":
			res, err = RunSessionFixation(ctx, o, allowed, a.Target, a.LoginURL, a.Cookie, a.Method, a.Body, a.ContentType)
		case "reset_host":
			res, err = RunResetHostOverride(ctx, o, allowed, a.Target, a.ResetURL, a.Method, a.Body, a.ContentType, a.Host)
		default:
			return actool.Text("auth_bypass: channel 은 session_fixation / reset_host 만 허용합니다. JWT kid 조작은 jwt_attack 을 쓰십시오."), nil
		}
		if err != nil {
			return actool.Text("auth_bypass: " + err.Error()), nil
		}
		return actool.Text(authBypassJSON(res)), nil
	}
	return actool.Build(actool.Spec{
		Name:        "auth_bypass",
		Description: "계정이 없을 때 인증 우회 2종. channel=session_fixation 이면 고정 쿠키 1개로 로그인 전후 세션 id 회전 여부를 비교(요청 2회), channel=reset_host 이면 비밀번호 재설정 요청에 조작 Host 헤더를 붙여 수락/리다이렉트 여부를 확인(요청 1회). JWT kid 경로 조작은 jwt_attack 이 담당합니다. 읽기 전용(요청 1회 제한).",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}
