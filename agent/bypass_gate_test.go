package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"

	actool "github.com/Autumn-27/norma/tool"
)

// reqText builds the raw request text the traffic store keeps.
func reqText(method, uri string, headers map[string]string, body string) string {
	var b strings.Builder
	b.WriteString(method + " " + uri + " HTTP/1.1\n")
	for k, v := range headers {
		b.WriteString(k + ": " + v + "\n")
	}
	b.WriteString("\n" + body)
	return b.String()
}

// outcome builds one recorded outcome. Group is pre-resolved exactly as it is for
// gate-sent probes; the raw path keeps its case (the path rung compares case).
func outcome(method, uri string, headers map[string]string, body string, status int) bypassOutcome {
	rec, ok := parseBypassRecord(reqText(method, uri, headers, body))
	if !ok {
		panic("unparsable fixture request: " + method + " " + uri)
	}
	rec.Group = bypassCanonicalPath(rec.Path)
	return bypassOutcome{bypassRecord: rec, Status: status}
}

// (a) A 403 with no bypass trace MUST open debt and reach the planner prompt.
func TestBypassDebtFiresWithoutAnyBypassTrace(t *testing.T) {
	got := assessBypass([]bypassOutcome{
		outcome("GET", "/admin", map[string]string{"Host": "t.example"}, "", 403),
	})
	if len(got.Debt) != 1 {
		t.Fatalf("debt = %+v, want one pending path", got.Debt)
	}
	d := got.Debt[0]
	if d.Path != "/admin" || d.Variants != 0 || len(d.Steps) != 0 || len(d.Missing) != len(bypassSteps) {
		t.Fatalf("unexpected debt row: %+v", d)
	}
	if lines := bypassDebtLines(got.Debt, bypassMaxReported); len(lines) != 1 || !strings.Contains(lines[0], "시도 0/5") {
		t.Fatalf("debt line = %v", lines)
	}
	block := renderBypassDebtBlock(got)
	if !strings.Contains(block, "/admin") || !strings.Contains(block, "미검증") {
		t.Fatalf("planner warning missing path: %q", block)
	}
}

// (b) Three distinct rungs tried (case variant on the path rung) MUST close it.
func TestBypassDebtClearsAfterThreeSteps(t *testing.T) {
	got := assessBypass([]bypassOutcome{
		outcome("GET", "/ADMIN", map[string]string{"Host": "t.example"}, "", 403),
		outcome("POST", "/ADMIN", map[string]string{"Host": "t.example", "Content-Type": "application/json"}, `{"a":1}`, 403),              // method
		outcome("POST", "/ADMIN", map[string]string{"Host": "t.example", "Content-Type": "application/x-www-form-urlencoded"}, "a=1", 403), // content_type
		outcome("GET", "/admin", map[string]string{"Host": "t.example"}, "", 403),                                                          // path
	})
	if len(got.Debt) != 0 {
		t.Fatalf("3 rungs tried, debt must be empty: %+v", got.Debt)
	}
	if block := renderBypassDebtBlock(got); block != "" {
		t.Fatalf("no debt, no warning block: %q", block)
	}
}

// A marker header alone is also a rung (header names are case-insensitive).
func TestBypassDebtClearsWithHeaderRung(t *testing.T) {
	got := assessBypass([]bypassOutcome{
		outcome("GET", "/Admin", map[string]string{"Host": "t.example"}, "", 403),
		outcome("POST", "/Admin", map[string]string{"Host": "t.example", "Content-Type": "application/x-www-form-urlencoded"}, "a=1", 403),
		outcome("GET", "/Admin", map[string]string{"Host": "t.example", "X-Forwarded-For": "127.0.0.1"}, "", 403),
	})
	if len(got.Debt) != 0 {
		t.Fatalf("method+content_type+header tried, debt must be empty: %+v", got.Debt)
	}
}

// Two distinct rungs are still not enough (the floor is bypassRequiredSteps).
func TestBypassDebtStillOpenBelowFloor(t *testing.T) {
	got := assessBypass([]bypassOutcome{
		outcome("GET", "/X/One", map[string]string{"Host": "t.example"}, "", 404),
		outcome("PUT", "/X/One", map[string]string{"Host": "t.example"}, "", 404), // method
		outcome("PUT", "/x/one", map[string]string{"Host": "t.example"}, "", 404), // path
	})
	if len(got.Debt) != 1 {
		t.Fatalf("two rungs must not close the debt: %+v", got.Debt)
	}
	if d := got.Debt[0]; len(d.Steps) != 2 || strings.Join(d.Missing, ",") != "content_type,encoding,header" {
		t.Fatalf("unexpected rung state: %+v", d)
	}
}

// (c) A spent variant budget releases the debt (no endless escalation).
func TestBypassDebtReleasedWhenBudgetSpent(t *testing.T) {
	outs := []bypassOutcome{
		outcome("GET", "/V", map[string]string{"Host": "t.example"}, "", 403),
		outcome("POST", "/V", map[string]string{"Host": "t.example"}, "", 403), // method
	}
	// Recorded groups are path shapes (case/slash fold), so 10 path-rung variants
	// of one resource would also be 10 groups. The budget release is therefore
	// asserted on the per-path gate, the one place 10 variants of ONE group can
	// exist — see TestBypassSendGateBudgetReleases. Here: a single group with the
	// floor unmet stays pending.
	for _, p := range []string{"/v/1", "/v/2", "/v/3", "/v/4", "/v/5", "/v/6", "/v/7", "/v/8", "/v/9", "/v/10"} {
		outs = append(outs, outcome("POST", p, map[string]string{"Host": "t.example"}, "", 403))
	}
	got := assessBypass(outs)
	for _, d := range got.Debt {
		if d.Exhausted {
			t.Fatalf("no group may report an exhausted budget it never spent: %+v", d)
		}
	}
	if len(got.Debt) != len(outs)-1 { // /v plus its 10 child shapes, none exhausted
		t.Fatalf("debt groups = %d, want %d: %+v", len(got.Debt), len(outs)-1, got.Debt)
	}
	if bypassVariantBudget != 10 {
		t.Fatalf("bypassVariantBudget = %d, want 10 (10 variants = 2 full 5-step ladders)", bypassVariantBudget)
	}
	if bypassRequiredSteps != 3 {
		t.Fatalf("bypassRequiredSteps = %d, want 3", bypassRequiredSteps)
	}
}

// (d) Healthy traffic must never create debt.
func TestBypassDebtIgnoresHealthyResponses(t *testing.T) {
	got := assessBypass([]bypassOutcome{
		outcome("GET", "/", map[string]string{"Host": "t.example"}, "", 200),
		outcome("GET", "/api", map[string]string{"Host": "t.example"}, "", 200),
		outcome("POST", "/api", map[string]string{"Host": "t.example", "Content-Type": "application/json"}, `{"a":1}`, 401),
		outcome("GET", "/gone", map[string]string{"Host": "t.example"}, "", 500),
	})
	if len(got.Debt) != 0 {
		t.Fatalf("200/401/500 must not open bypass debt: %+v", got.Debt)
	}
	if block := renderBypassDebtBlock(got); block != "" {
		t.Fatalf("healthy traffic must add no prompt block: %q", block)
	}
}

// 401 is an auth wall, not a bypass wall: the ladder does not unauthenticate
// things (auth_session does), so it must not open debt either.
func TestBypassDebtTreats401AsNoDebt(t *testing.T) {
	got := assessBypass([]bypassOutcome{
		outcome("GET", "/private", map[string]string{"Host": "t.example"}, "", 401),
	})
	if len(got.Debt) != 0 {
		t.Fatalf("401 must not be counted as bypass debt: %+v", got.Debt)
	}
}

// Gate: the first 403 passes; an identical repeat is refused with the next step
// named; each never-sent ladder form is admitted exactly once; a repeat of an
// already-sent form is refused even when it carries a marker header.
func TestBypassSendGateBlocksIdenticalRepeatOnly(t *testing.T) {
	g := newBypassSendGate()
	get := bypassRecord{Method: "GET", Path: "/admin", Group: "/admin", Headers: map[string]string{}}
	if d := g.check(get); d.Block {
		t.Fatalf("first request must pass: %s", d.Reason)
	}
	g.note(bypassOutcome{bypassRecord: get, Status: 403})

	d := g.check(get)
	if !d.Block || !strings.Contains(d.Reason, "우회 게이트") || !strings.Contains(d.Reason, "다른 메서드") {
		t.Fatalf("identical repeat after 403 must be refused with the next step named, got %+v", d)
	}
	post := bypassRecord{Method: "POST", Path: "/admin", Group: "/admin", Headers: map[string]string{}}
	if d := g.check(post); d.Block {
		t.Fatalf("a new method is a newer ladder step and must pass: %s", d.Reason)
	}
	g.note(bypassOutcome{bypassRecord: post, Status: 403})
	if d := g.check(post); !d.Block {
		t.Fatal("the same method must not be admitted twice")
	}
	hdr := bypassRecord{Method: "GET", Path: "/admin", Group: "/admin",
		Headers: map[string]string{"x-forwarded-for": "127.0.0.1"}}
	if d := g.check(hdr); d.Block {
		t.Fatalf("a marker header is a header-rung variant and must pass once: %s", d.Reason)
	}
	g.note(bypassOutcome{bypassRecord: hdr, Status: 403})
	if d := g.check(hdr); !d.Block {
		t.Fatal("a repeat carrying the same marker header must be refused")
	}
	slash := bypassRecord{Method: "GET", Path: "/admin/", Group: "/admin", Headers: map[string]string{}}
	if d := g.check(slash); d.Block {
		t.Fatalf("$/ suffix is a path-rung variant and must pass once: %s", d.Reason)
	}
	g.note(bypassOutcome{bypassRecord: slash, Status: 403})
	if d := g.check(slash); !d.Block {
		t.Fatal("the same path variant must not be admitted twice")
	}
	// method + header + path proved: nothing more a probe can prove, and the
	// recorded assessment agrees (3/5 rungs reached is the floor).
	if step := g.probeLadderStep("/admin"); step != "" {
		t.Fatalf("gate must stop asking once every probe-evidenceable rung is done, got %q", step)
	}
	if debt := g.assessment().Debt; len(debt) != 0 {
		t.Fatalf("method+header+path is the 3-rung floor: %+v", debt)
	}
}

func TestBypassSendGateBudgetReleases(t *testing.T) {
	g := newBypassSendGate()
	base := bypassRecord{Method: "GET", Path: "/p", Group: "/p", Headers: map[string]string{}}
	g.note(bypassOutcome{bypassRecord: base, Status: 403})
	post := bypassRecord{Method: "POST", Path: "/p", Group: "/p", Headers: map[string]string{}}
	g.note(bypassOutcome{bypassRecord: post, Status: 403})
	ascii := "abcdefghijklmnopqrstuvwxyz"
	for i := 0; i < bypassVariantBudget; i++ {
		// The budget counts path-rung variants: 10 of them exhaust it. All ten
		// share one group, which is exactly the case a per-send gate must bound.
		r := bypassRecord{Method: "GET", Path: "/P/" + ascii[i:i+1], Group: "/p", Headers: map[string]string{}}
		if d := g.check(r); d.Block {
			t.Fatalf("variant %d must pass before the budget is spent: %s", i, d.Reason)
		}
		g.note(bypassOutcome{bypassRecord: r, Status: 403})
	}
	more := bypassRecord{Method: "DELETE", Path: "/p", Group: "/p", Headers: map[string]string{}}
	if d := g.check(more); !d.Block || !strings.Contains(d.Reason, "상한") {
		t.Fatalf("budget spent must refuse further escalation, got %+v", d)
	}
	if debt := g.assessment().Debt; len(debt) != 0 {
		t.Fatalf("budget spent must release the debt: %+v", debt)
	}
}

// The http_probe bridge must refuse the repeat without sending it, and name the
// next step in the tool output.
func TestHTTPProbeGateRefusesWithoutSending(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	gate := newBypassSendGate()
	ctx := context.WithValue(context.Background(), bypassGateKey{}, gate)
	if _, err := runHTTPProbe(ctx, HTTPProbeOpts{Enabled: true}, []string{srv.URL}, []string{"/admin"}, "GET", false, gate); err != nil {
		t.Fatalf("first probe: %v", err)
	}
	out, err := runHTTPProbe(ctx, HTTPProbeOpts{Enabled: true}, []string{srv.URL}, []string{"/admin"}, "GET", false, gate)
	if err != nil {
		t.Fatalf("second probe: %v", err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("server saw %d requests, want 1 (the repeat must not be sent)", n)
	}
	if len(out.Results) != 1 || !strings.Contains(out.Results[0].Error, "차단됨") {
		t.Fatalf("second result = %+v, want a gate refusal", out.Results)
	}
	if !strings.Contains(out.Results[0].Error, "다른 메서드") {
		t.Fatalf("refusal must name the next concrete step: %q", out.Results[0].Error)
	}
	// HEAD is the one other method http_probe can send: it must pass.
	head, err := runHTTPProbe(ctx, HTTPProbeOpts{Enabled: true}, []string{srv.URL}, []string{"/admin"}, "HEAD", false, gate)
	if err != nil {
		t.Fatalf("HEAD probe: %v", err)
	}
	if n := hits.Load(); n != 2 {
		t.Fatalf("server saw %d requests, want 2 (HEAD is a new method); last result=%+v", n, head.Results)
	}
	tool := ScaffoldHTTPProbeTool(HTTPProbeOpts{Enabled: true}, nil)
	res, err := tool.Call(ctx, json.RawMessage(`{"targets":["`+srv.URL+`"],"paths":["/admin"]}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Flatten()
	if !strings.Contains(text, "우회 진행") || !strings.Contains(text, "/admin") {
		t.Fatalf("tool output must carry ladder progress, got %q", text)
	}
}

// bypass_debt is verified only when the recorded traffic can be read: capture
// off must answer verified=false, never an empty "no debt".
func TestBypassDebtToolUnverifiableWithoutCapture(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	res, err := ts.bypassDebtTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "任务上下文") {
		t.Fatalf("nil store must refuse: %q", res.Flatten())
	}

	ts = NewToolSet(stubExplorationStore(), "planner")
	ts.SetTaskID(7)
	ts.SetBypassResolver(func(int64) ([]BypassOutcome, error) {
		return nil, errors.New("트래픽 녹화가 꺼져 있어 우회 시도 기록을 확인할 수 없습니다")
	})
	if _, err := ts.bypassDebt(); err == nil {
		t.Fatal("resolver error must surface as unverifiable")
	}
	if ts.bypassDebtToolVerified(t) {
		t.Fatal("bypass_debt tool must report verified=false when capture is off")
	}
	// No resolver at all is the same "cannot verify" state, not a clean sheet.
	plain := NewToolSet(stubExplorationStore(), "planner")
	plain.SetTaskID(7)
	if _, err := plain.bypassDebt(); !errors.Is(err, errBypassUnverifiable) {
		t.Fatalf("nil resolver must be unverifiable, got %v", err)
	}
}

// bypassDebtToolOutput calls the tool and returns its raw output.
func (t *ToolSet) bypassDebtToolOutput(tb testing.TB) string {
	tb.Helper()
	res, err := t.bypassDebtTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		tb.Fatalf("bypass_debt: %v", err)
	}
	return res.Flatten()
}

// bypassDebtToolVerified calls the tool and reads the JSON verified flag.
func (t *ToolSet) bypassDebtToolVerified(tb testing.TB) bool {
	tb.Helper()
	res, err := t.bypassDebtTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		tb.Fatalf("bypass_debt: %v", err)
	}
	var out struct {
		Verified bool `json:"verified"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		tb.Fatalf("bypass_debt output not JSON: %v (%q)", err, res.Flatten())
	}
	return out.Verified
}

// stubExplorationStore gives a test ToolSet a non-nil (store-less) task context
// so the bypass_debt guard reaches the resolver instead of refusing first. It is
// never queried: bypassDebt and the tool read only the resolver.
func stubExplorationStore() *db.ExplorationStore { return &db.ExplorationStore{} }

func TestBypassDebtReadsRecordedTraffic(t *testing.T) {
	var taskSeen int64
	ts := NewToolSet(stubExplorationStore(), "planner")
	ts.SetTaskID(42)
	ts.SetBypassResolver(func(taskID int64) ([]BypassOutcome, error) {
		taskSeen = taskID
		o, _ := ParseBypassOutcome(reqText("GET", "/admin", map[string]string{"Host": "t.example"}, ""), 403)
		return []BypassOutcome{o}, nil
	})
	got, err := ts.bypassDebt()
	if err != nil {
		t.Fatal(err)
	}
	if taskSeen != 42 {
		t.Fatalf("resolver called with task %d, want 42", taskSeen)
	}
	if len(got.Debt) != 1 || got.Debt[0].Path != "/admin" {
		t.Fatalf("debt = %+v", got.Debt)
	}
	if !ts.bypassDebtToolVerified(t) {
		t.Fatal("a working resolver must report verified=true")
	}
	// The tool output itself must name the path and the ladder state.
	out := ts.bypassDebtToolOutput(t)
	if !strings.Contains(out, "/admin") || !strings.Contains(out, `"verified":true`) {
		t.Fatalf("bypass_debt output must carry the debt row, got %q", out)
	}
}

func TestParseBypassRecordExtractsRungs(t *testing.T) {
	rec, ok := parseBypassRecord(reqText("POST", "/api?x=1", map[string]string{
		"Host": "t.example", "Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "127.0.0.1",
	}, "user=admin&pass=x"))
	if !ok {
		t.Fatal("parse failed")
	}
	if rec.Path != "/api" || rec.Method != "POST" {
		t.Fatalf("request line = %s %s", rec.Method, rec.Path)
	}
	rungs := bypassRungs(rec)
	for _, step := range []bypassStep{stepMethod, stepContentType, stepHeader} {
		if !rungs[step] {
			t.Fatalf("%s rung not evidenced: %+v (keys=%v ct=%q)", step, rungs, rec.BodyKeys, rec.ContentType)
		}
	}
	// A JSON body with the same field names is NOT a content-type switch.
	js, _ := parseBypassRecord(reqText("POST", "/api", map[string]string{"Host": "t.example", "Content-Type": "application/json"}, `{"user":"a","pass":"b"}`))
	if bypassRungs(js)[stepContentType] {
		t.Fatalf("JSON body must not evidence the content-type rung: %+v", js)
	}
	if _, ok := parseBypassRecord("garbage"); ok {
		t.Fatal("an unreadable request line must not parse")
	}
}

func TestBypassCanonicalPathNormalizesOnly(tt *testing.T) {
	for in, want := range map[string]string{
		"/Admin/":  "/admin", // grouping folds case and a trailing slash (the rung compares raw)
		"/a/./b":   "/a/b",
		"/a//b":    "/a/b",
		"/a/%2Fb":  "/a/%2fb", // encoded slash is kept distinct from "/"
		"/a/b;x=1": "/a/b;x=1",
		"/a/b?q=1": "/a/b",
		"/":        "/",
	} {
		if got := bypassCanonicalPath(in); got != want {
			tt.Errorf("bypassCanonicalPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// The recording worker prompt must point at the gate's ladder on a 403 while
// the no-recording prompt (no traffic tools, no bypass_debt) must not.
func TestWorkerSystemCarriesBypassDebtToolOnlyWithRecording(t *testing.T) {
	rec := workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/data")
	if !strings.Contains(rec, "bypass_debt") {
		t.Fatal("recording worker prompt must mention bypass_debt")
	}
	if egress := workerSystem("127.0.0.1:8080", "", "/data", "/data"); strings.Contains(egress, "bypass_debt") {
		t.Fatal("worker without recording has no bypass_debt tool: prompt must not name it")
	}
}

// The worker prompt no longer tells the model to stop on a 403; the gate does.
func TestWorkerOpsecPutsBypassBeforeStopping(t *testing.T) {
	if strings.Contains(workerOpsecBlock, "403/429") {
		t.Fatalf("worker prompt must not stop on 403 before the 5-step ladder: %q", workerOpsecBlock)
	}
	if !strings.Contains(workerOpsecBlock, "a~e 5단계부터") || !strings.Contains(workerOpsecBlock, "429/캡차 2연속이면 중단") {
		t.Fatalf("worker prompt must keep the ladder-first rule and the 429 stop: %q", workerOpsecBlock)
	}
}
