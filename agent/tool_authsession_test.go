package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// authSessionFixture is a tiny protected app: POST /login sets a session cookie
// (or returns a bearer token on /api/login) and /api/private answers 401 without
// the session and 200 with it.
type authSessionFixture struct {
	loginCalls   atomic.Int32
	privateCalls atomic.Int32
	server       *httptest.Server
}

func newAuthSessionFixture(t *testing.T, goodUser, goodPass string, tokenJSON bool) *authSessionFixture {
	t.Helper()
	f := &authSessionFixture{}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		f.loginCalls.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("username") != goodUser || r.Form.Get("password") != goodPass {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"bad credentials"}`))
			return
		}
		if tokenJSON {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"authentication":{"token":"tok-abc123"}}`))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
		w.Write([]byte(`{"ok":true}`))
	})
	check := func(w http.ResponseWriter, r *http.Request, ok bool) {
		f.privateCalls.Add(1)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Write([]byte(`{"secret":"private data"}`))
	}
	mux.HandleFunc("/api/private", func(w http.ResponseWriter, r *http.Request) {
		if tokenJSON {
			check(w, r, r.Header.Get("Authorization") == "Bearer tok-abc123")
			return
		}
		c, err := r.Cookie("sid")
		check(w, r, err == nil && c.Value == "ok")
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func TestAuthSessionGainsAccessAfterLogin(t *testing.T) {
	f := newAuthSessionFixture(t, "alice", "s3cret-pw", false)
	out, err := RunAuthSession(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{f.server.URL}, f.server.URL, "/login", "POST", "username", "password", "", "",
		"alice", "s3cret-pw", []string{"/api/private"}, "", "")
	if err != nil {
		t.Fatalf("auth session: %v", err)
	}
	if f.loginCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 login, got %d", f.loginCalls.Load())
	}
	if !out.LoggedIn || !out.AuthGained {
		t.Fatalf("expected login+auth_gained, got %+v", out)
	}
	if len(out.Probes) != 1 {
		t.Fatalf("probes: %+v", out.Probes)
	}
	p := out.Probes[0]
	if p.StatusAnon != 401 || p.StatusAuth != 200 || !p.Gained {
		t.Fatalf("expected 401→200 gained, got %+v", p)
	}
	if !strings.Contains(p.Snippet, "private data") {
		t.Fatalf("snippet should carry the authed body: %q", p.Snippet)
	}
	if len([]rune(p.Snippet)) > authSessionSnippetLen {
		t.Fatalf("snippet over %d runes", authSessionSnippetLen)
	}
	// /api/private is hit twice: anon baseline + authed.
	if f.privateCalls.Load() != 2 {
		t.Fatalf("expected 2 private calls, got %d", f.privateCalls.Load())
	}
}

func TestAuthSessionBadCredentialsTriedOnceAndReported(t *testing.T) {
	f := newAuthSessionFixture(t, "alice", "s3cret-pw", false)
	out, err := RunAuthSession(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{f.server.URL}, f.server.URL, "/login", "POST", "username", "password", "", "",
		"alice", "wrong-pw", []string{"/api/private"}, "", "")
	if err != nil {
		t.Fatalf("auth session: %v", err)
	}
	if f.loginCalls.Load() != 1 {
		t.Fatalf("bad credentials must be tried exactly once, got %d", f.loginCalls.Load())
	}
	if out.LoggedIn || out.AuthGained {
		t.Fatalf("bad credentials must not report access: %+v", out)
	}
	if out.LoginStatus != 401 || !strings.Contains(out.Conclusion, "로그인 실패") {
		t.Fatalf("login failure not recorded: %+v", out)
	}
}

func TestAuthSessionRefusesOutOfScope(t *testing.T) {
	var hit atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Add(1) }))
	defer srv.Close()
	_, err := RunAuthSession(context.Background(), WebAttackOpts{},
		[]string{"app.example.com"}, srv.URL, "/login", "POST", "username", "password", "", "",
		"u", "p", []string{"/api/private"}, "", "")
	if err == nil || !strings.Contains(err.Error(), "범위 밖") {
		t.Fatalf("out-of-scope target must be refused, got %v", err)
	}
	if hit.Load() != 0 {
		t.Fatalf("refused call must send nothing, got %d requests", hit.Load())
	}
	// And through the scaffolded tool, which also checks the allow-list.
	tool := ScaffoldAuthSessionTool(WebAttackOpts{Enabled: true}, func() []string { return []string{"app.example.com"} })
	res, err := tool.Call(context.Background(), json.RawMessage(`{"target":"http://evil.test","login_url":"/login","user_field":"u","pass_field":"p","username":"a","password":"b","probe_paths":["/api"]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resultText(res), "범위 밖") {
		t.Fatalf("tool must refuse out-of-scope: %s", resultText(res))
	}
}

func TestAuthSessionNeverEchoesCredentials(t *testing.T) {
	const user, pass = "alice-inbox", "Sup3r-S3cret-Pw!"
	f := newAuthSessionFixture(t, user, pass, false)
	tool := ScaffoldAuthSessionTool(WebAttackOpts{Timeout: 5 * time.Second}, func() []string { return []string{f.server.URL} })
	args := `{"target":"` + f.server.URL + `","login_url":"/login","user_field":"username","pass_field":"password","username":"` + user + `","password":"` + pass + `","probe_paths":["/api/private"]}`
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := resultText(res)
	if strings.Contains(got, pass) {
		t.Fatalf("password leaked into result: %s", got)
	}
	if strings.Contains(got, user) {
		t.Fatalf("username leaked into result: %s", got)
	}
	if !strings.Contains(got, "auth_gained") {
		t.Fatalf("result missing auth_gained: %s", got)
	}
	if f.loginCalls.Load() != 1 {
		t.Fatalf("expected 1 login, got %d", f.loginCalls.Load())
	}
}

func TestAuthSessionBearerTokenHeader(t *testing.T) {
	f := newAuthSessionFixture(t, "alice", "s3cret-pw", true)
	out, err := RunAuthSession(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{f.server.URL}, f.server.URL, "/login", "POST", "username", "password", "", "",
		"alice", "s3cret-pw", []string{"/api/private"}, "authentication.token", "")
	if err != nil {
		t.Fatalf("auth session: %v", err)
	}
	if !out.TokenFound {
		t.Fatalf("token_header not extracted: %+v", out)
	}
	if !out.AuthGained || len(out.Probes) != 1 || !out.Probes[0].Gained {
		t.Fatalf("bearer probe should gain access: %+v", out)
	}
	// The token itself must not ride back in the result.
	if b, _ := json.Marshal(out); strings.Contains(string(b), "tok-abc123") {
		t.Fatalf("bearer token echoed in result: %s", b)
	}
}

func TestAuthSessionCapsProbePaths(t *testing.T) {
	f := newAuthSessionFixture(t, "alice", "s3cret-pw", false)
	var many []string
	for i := 0; i < 30; i++ {
		many = append(many, "/api/private")
	}
	out, err := RunAuthSession(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{f.server.URL}, f.server.URL, "/login", "POST", "username", "password", "", "",
		"alice", "s3cret-pw", many, "", "")
	if err != nil {
		t.Fatalf("auth session: %v", err)
	}
	if len(out.Probes) != 1 {
		t.Fatalf("duplicate paths must collapse, got %d probes", len(out.Probes))
	}
	if out.Requests > authSessionMaxRequests {
		t.Fatalf("request cap exceeded: %d > %d", out.Requests, authSessionMaxRequests)
	}
}
