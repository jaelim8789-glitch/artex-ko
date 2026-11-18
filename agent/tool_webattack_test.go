package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestJWTAlgNoneVariantGenerated(t *testing.T) {
	header := b64url(`{"alg":"HS256","typ":"JWT"}`)
	payload := b64url(`{"sub":"admin","role":"user"}`)
	tok := header + "." + payload + ".AAAA"
	out, err := RunJWTAudit(context.Background(), WebAttackOpts{}, "http://127.0.0.1:1", "", "", tok, "secret")
	if err != nil {
		t.Fatalf("jwt audit: %v", err)
	}
	var gotNone, gotKid bool
	for _, v := range out.Variants {
		if strings.HasPrefix(v.Name, "alg:none") {
			gotNone = true
			parts := strings.Split(v.Token, ".")
			if len(parts) != 3 || parts[2] != "" {
				t.Fatalf("alg:none variant must have empty signature: %q", v.Token)
			}
			hdr, _ := decodeJWTPart(parts[0])
			if !strings.Contains(string(hdr), "none") {
				t.Fatalf("alg:none header: %s", hdr)
			}
		}
		if strings.HasPrefix(v.Name, "kid:") {
			gotKid = true
		}
	}
	if !gotNone || !gotKid {
		t.Fatalf("expected none+kid variants, got %+v", out.Variants)
	}
	if !strings.Contains(out.Conclusion, "probe_url") {
		t.Fatalf("no-probe conclusion should explain how to verify: %q", out.Conclusion)
	}
}

func TestJWTKidInjectionAppearsInHeader(t *testing.T) {
	header := b64url(`{"alg":"RS256"}`)
	payload := b64url(`{"a":1}`)
	tok := header + "." + payload + ".sig"
	out, err := RunJWTAudit(context.Background(), WebAttackOpts{}, "t", "", "", tok, "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range out.Variants {
		if strings.HasPrefix(v.Name, "kid:") && strings.Contains(v.Name, "dev/null") {
			found = true
		}
	}
	if !found {
		t.Fatalf("kid dev/null variant missing: %+v", out.Variants)
	}
}

func TestSourcemapExtractsAPIPathsAndMaps(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><script src="/static/app.js"></script></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`fetch("/api/users");var k="AKIAABCDEFGHIJKLMNOP";var e="VITE_BASE_URL";x("/api/orders/{id}")//# sourceMappingURL=app.js.map`))
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"sourcesContent":["call('/api/internal/admin')"]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	out, err := RunSourcemapHunt(context.Background(), WebAttackOpts{Timeout: 5 * time.Second}, srv.URL, nil)
	if err != nil {
		t.Fatalf("hunt: %v", err)
	}
	joined := strings.Join(out.APIPaths, ",")
	for _, want := range []string{"/api/users", "/api/internal/admin"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing api path %s in %v", want, out.APIPaths)
		}
	}
	if len(out.Secrets) == 0 || !strings.Contains(out.Secrets[0], "AKIA") {
		t.Fatalf("AWS key not extracted: %v", out.Secrets)
	}
	if len(out.EnvKeys) == 0 || out.EnvKeys[0] != "VITE_BASE_URL" {
		t.Fatalf("env key not extracted: %v", out.EnvKeys)
	}
	if len(out.SourceMaps) == 0 {
		t.Fatalf("source map reference not followed")
	}
}

func TestCredentialSprayRefusesEmptyLists(t *testing.T) {
	_, err := RunCredentialSpray(context.Background(), WebAttackOpts{}, CredentialOpts{Enabled: true}, "t", "/login", "POST", "u", "p", "", "", "", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "후보") {
		t.Fatalf("empty lists must be refused, got %v", err)
	}
}

func TestCredentialSprayFindsHitAndRespectsDelay(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = r.ParseForm()
		if r.Form.Get("user") == "admin" && r.Form.Get("pass") == "good" {
			w.WriteHeader(200)
			w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(401)
	}))
	defer srv.Close()
	out, err := RunCredentialSpray(context.Background(), WebAttackOpts{Timeout: 5 * time.Second},
		CredentialOpts{Enabled: true, Usernames: "admin", Passwords: "bad,good", Delay: time.Second, MaxAttempts: 5},
		srv.URL, "/login", "POST", "user", "pass", "", "application/x-www-form-urlencoded", "", nil, nil)
	if err != nil {
		t.Fatalf("spray: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 attempts, got %d", calls)
	}
	if !strings.Contains(out.Conclusion, "성공") {
		t.Fatalf("hit not reported: %q", out.Conclusion)
	}
	if out.DelayMS != 1000 {
		t.Fatalf("delay not applied: %d", out.DelayMS)
	}
}

func resultText(res actool.Result) string {
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

func TestWebAttackToolsRefuseOutOfScope(t *testing.T) {
	allow := func() []string { return []string{"app.example.com"} }
	tool := ScaffoldSourcemapTool(WebAttackOpts{Enabled: true}, allow)
	res, err := tool.Call(context.Background(), json.RawMessage(`{"target":"http://evil.test"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resultText(res), "범위 밖") {
		t.Fatalf("out-of-scope target not refused: %s", resultText(res))
	}
	jtool := ScaffoldJWTTool(WebAttackOpts{Enabled: true}, allow)
	res, err = jtool.Call(context.Background(), json.RawMessage(`{"target":"evil.test","token":"a.b.c"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resultText(res), "범위 밖") {
		t.Fatalf("jwt out-of-scope not refused: %s", resultText(res))
	}
}

func TestWorkerSystemInjectsBypassRulesOnlyWithTools(t *testing.T) {
	plain := workerSystemWithWebAttack("", "", "/d", "/d", false, false, false)
	if strings.Contains(plain, "우회 규칙") || strings.Contains(plain, "jwt_attack") {
		t.Fatalf("tools off must not add attack block: %q", plain)
	}
	on := workerSystemWithWebAttack("", "", "/d", "/d", true, true, false)
	if !strings.Contains(on, "5단계") || !strings.Contains(on, "jwt_attack") || !strings.Contains(on, "sourcemap_hunt") {
		t.Fatalf("tools on must add procedure block: %q", on)
	}
	if strings.Contains(on, "credential_attack") {
		t.Fatalf("credential notes leak while switch off: %q", on)
	}
}

func TestPlannerSystemCarriesBypassRules(t *testing.T) {
	got := plannerSystem("g", "/d", "/d")
	for _, want := range []string{"우회 규칙", "X-Forwarded-For", "X-Original-URL", "Content-Type"} {
		if !strings.Contains(got, want) {
			t.Fatalf("planner prompt missing %q", want)
		}
	}
}
