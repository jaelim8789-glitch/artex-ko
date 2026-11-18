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

// authBypassFixationFixture rotates (or not) the session cookie on login.
type authBypassFixationFixture struct {
	preCalls   atomic.Int32
	loginCalls atomic.Int32
	cookies    atomic.Value // string: cookie value seen at the login step
	server     *httptest.Server
}

func newAuthBypassFixationFixture(t *testing.T, rotate bool) *authBypassFixationFixture {
	t.Helper()
	f := &authBypassFixationFixture{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if f.preCalls.Add(1) == 1 {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "srv-pre-001", Path: "/"})
		}
		w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		f.loginCalls.Add(1)
		var got string
		for _, part := range strings.Split(r.Header.Get("Cookie"), ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k == "sid" {
				got = v
			}
		}
		if got == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.cookies.Store(got)
		if rotate {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "fresh-xyz", Path: "/"})
			w.WriteHeader(http.StatusSeeOther)
			w.Header().Set("Location", "/")
			return
		}
		w.Write([]byte(`{"ok":true}`))
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func TestSessionFixationDetectsMissingRotation(t *testing.T) {
	f := newAuthBypassFixationFixture(t, false)
	out, err := RunSessionFixation(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{f.server.URL}, f.server.URL, "/login", "sid=attacker-fixed-id", "POST", "username=alice&password=x", "")
	if err != nil {
		t.Fatalf("session fixation: %v", err)
	}
	if f.loginCalls.Load() != 1 || f.preCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 pre + 1 login, got %d/%d", f.preCalls.Load(), f.loginCalls.Load())
	}
	// The fixated id must be carried to the login step (that is what is being tested).
	if got, _ := f.cookies.Load().(string); got != "srv-pre-001" {
		t.Fatalf("login must carry the session id in force before login, got %q", got)
	}
	if len(out.Checks) != 2 || out.Checks[1].Rotated == nil || *out.Checks[1].Rotated {
		t.Fatalf("unchanged cookie must report rotated=false: %+v", out.Checks)
	}
	if !strings.Contains(out.Conclusion, "그대로") {
		t.Fatalf("conclusion must flag the fixation: %q", out.Conclusion)
	}
	if out.Requests > 2 {
		t.Fatalf("request cap exceeded: %d", out.Requests)
	}
	if b, _ := json.Marshal(out); strings.Contains(string(b), "attacker-fixed-id") {
		t.Fatalf("cookie value leaked: %s", b)
	}
}

func TestSessionFixationDetectsRotation(t *testing.T) {
	f := newAuthBypassFixationFixture(t, true)
	out, err := RunSessionFixation(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{f.server.URL}, f.server.URL, "/login", "sid=attacker-fixed-id", "POST", "username=alice&password=x", "")
	if err != nil {
		t.Fatalf("session fixation: %v", err)
	}
	if out.Checks[1].Rotated == nil || !*out.Checks[1].Rotated {
		t.Fatalf("rotated cookie must report rotated=true: %+v", out.Checks)
	}
	if !strings.Contains(out.Conclusion, "교체") {
		t.Fatalf("conclusion must report rotation: %q", out.Conclusion)
	}
}

func TestSessionFixationRefusesOutOfScope(t *testing.T) {
	var hit atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Add(1) }))
	defer srv.Close()
	_, err := RunSessionFixation(context.Background(), WebAttackOpts{},
		[]string{"app.example.com"}, srv.URL, "/login", "sid=x", "POST", "", "")
	if err == nil || !strings.Contains(err.Error(), "범위 밖") {
		t.Fatalf("out-of-scope must be refused, got %v", err)
	}
	if hit.Load() != 0 {
		t.Fatalf("refused call must send nothing, got %d", hit.Load())
	}
}

// authBypassResetFixture records the Host header the reset request carried and
// behaves as host-trusting (200) or host-checking (400/redirect) apps.
type authBypassResetFixture struct {
	calls atomic.Int32
	host  atomic.Value
	path  atomic.Value
	body  atomic.Value
}

func newAuthBypassResetFixture(t *testing.T, mode string) (*authBypassResetFixture, *httptest.Server) {
	t.Helper()
	f := &authBypassResetFixture{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		f.host.Store(r.Host)
		f.path.Store(r.URL.Path)
		b := make([]byte, 512)
		n, _ := r.Body.Read(b)
		f.body.Store(string(b[:n]))
		switch mode {
		case "trusting":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"sent":true}`))
		case "checking":
			if strings.HasPrefix(r.Host, "evil.") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "redirect":
			w.Header().Set("Location", "http://"+r.Host+"/reset?token=abc123")
			w.WriteHeader(http.StatusFound)
		}
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return f, srv
}

func TestResetHostOverrideDetectsTrust(t *testing.T) {
	f, srv := newAuthBypassResetFixture(t, "trusting")
	out, err := RunResetHostOverride(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{srv.URL}, srv.URL, "/forgot", "POST", "email=a@b.c", "", "evil.attacker.test")
	if err != nil {
		t.Fatalf("reset host: %v", err)
	}
	if f.calls.Load() != 1 {
		t.Fatalf("reset_host must send exactly 1 request, got %d", f.calls.Load())
	}
	if got, _ := f.host.Load().(string); got != "evil.attacker.test" {
		t.Fatalf("injected Host not sent, got %q", got)
	}
	if got, _ := f.path.Load().(string); got != "/forgot" {
		t.Fatalf("request must still go to the real path, got %q", got)
	}
	if !out.Checks[0].Accepted || !strings.Contains(out.Conclusion, "수락") {
		t.Fatalf("trusting app must be reported accepted: %+v", out.Checks)
	}
}

func TestResetHostOverrideDetectsRejection(t *testing.T) {
	f, srv := newAuthBypassResetFixture(t, "checking")
	out, err := RunResetHostOverride(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{srv.URL}, srv.URL, "/forgot", "POST", "email=a@b.c", "", "evil.attacker.test")
	if err != nil {
		t.Fatalf("reset host: %v", err)
	}
	if f.calls.Load() != 1 {
		t.Fatalf("reset_host must send exactly 1 request, got %d", f.calls.Load())
	}
	if out.Checks[0].Accepted || !strings.Contains(out.Conclusion, "거부") {
		t.Fatalf("host-checking app must be reported rejected: %+v", out.Checks)
	}
}

func TestResetHostOverrideFlagsUnpinnedRedirect(t *testing.T) {
	f, srv := newAuthBypassResetFixture(t, "redirect")
	out, err := RunResetHostOverride(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		[]string{srv.URL}, srv.URL, "/forgot", "POST", "email=a@b.c", "", "evil.attacker.test")
	if err != nil {
		t.Fatalf("reset host: %v", err)
	}
	if f.calls.Load() != 1 {
		t.Fatalf("reset_host must send exactly 1 request, got %d", f.calls.Load())
	}
	if !out.Checks[0].Accepted || !out.Checks[0].TokenInLoc {
		t.Fatalf("token-bearing redirect to the injected host must be accepted: %+v", out.Checks[0])
	}
}

func TestAuthBypassRefusesOutOfScopeTool(t *testing.T) {
	var hit atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Add(1) }))
	defer srv.Close()
	tool := ScaffoldAuthBypassTool(WebAttackOpts{Enabled: true}, func() []string { return []string{"app.example.com"} })
	res, err := tool.Call(context.Background(), json.RawMessage(`{"target":"http://evil.test","channel":"session_fixation","login_url":"/login","cookie":"sid=x"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resultText(res), "범위 밖") {
		t.Fatalf("tool must refuse out-of-scope: %s", resultText(res))
	}
	res, err = tool.Call(context.Background(), json.RawMessage(`{"target":"http://evil.test","channel":"reset_host","reset_url":"/forgot","host":"x.test"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resultText(res), "범위 밖") {
		t.Fatalf("reset_host must refuse out-of-scope: %s", resultText(res))
	}
	if hit.Load() != 0 {
		t.Fatalf("refused call must send nothing, got %d", hit.Load())
	}
}

func TestAuthBypassToolRoutesAndRejectsUnknownChannel(t *testing.T) {
	tool := ScaffoldAuthBypassTool(WebAttackOpts{Enabled: true}, func() []string { return []string{"127.0.0.1"} })
	res, err := tool.Call(context.Background(), json.RawMessage(`{"target":"127.0.0.1","channel":"jwt_kid","login_url":"/login"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := resultText(res)
	if !strings.Contains(got, "jwt_attack") {
		t.Fatalf("unknown channel must point at jwt_attack: %s", got)
	}
}
