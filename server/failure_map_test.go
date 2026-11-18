package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// TestFailureMapEndpoints pins the C1 failure map over recorded traffic: an
// open 403 path must carry the statuses, the tried rungs and the concrete
// forms never sent, and the report must render the same rows.
func TestFailureMapEndpoints(t *testing.T) {
	_, task, request := failureMapFixture(t)
	w := request("GET", "/api/tasks/"+task.ID+"/failure-map")
	if w.Code != http.StatusOK {
		t.Fatalf("failure-map status=%d body=%s", w.Code, w.Body)
	}
	var dto failureMapDTO
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
		t.Fatalf("failure-map JSON: %v (%s)", err, w.Body)
	}
	if !dto.Verified {
		t.Fatalf("recorded traffic must verify: %+v", dto)
	}
	if len(dto.Paths) != 2 {
		t.Fatalf("paths=%+v, want the blocked /admin and /missing", dto.Paths)
	}
	// Open paths come first (bypass_debt's order); a 404 with nothing tried follows.
	p := dto.Paths[0]
	if p.Path != "/admin" || p.Closed {
		t.Fatalf("open blocked path expected first, got %+v", dto.Paths)
	}
	if strings.Join(p.Steps, ",") != "method" {
		t.Fatalf("tried steps=%v, want [method] (POST was sent)", p.Steps)
	}
	if len(p.Statuses) != 1 || p.Statuses[0].Status != http.StatusForbidden || p.Statuses[0].Count != 2 {
		t.Fatalf("statuses=%+v, want 403×2", p.Statuses)
	}
	remaining := strings.Join(p.Remaining, "\n")
	// GET and POST both got 403, so the method rung is done: nothing may be
	// offered as an untried method.
	if strings.Contains(remaining, "method:") {
		t.Fatalf("sent methods leaked into remaining:\n%s", remaining)
	}
	for _, want := range []string{"x-forwarded-for", "후행 슬래시 /admin/", "대소문자 변형 /ADMIN", "content_type"} {
		if !strings.Contains(remaining, want) {
			t.Fatalf("remaining lacks %q:\n%s", want, remaining)
		}
	}
	if dto.Summary.BlockedPaths != 2 || dto.Summary.OpenPaths != 2 || dto.Summary.Forbidden != 2 || dto.Summary.NotFound != 1 {
		t.Fatalf("summary=%+v, want 2 blocked / 2 open / 403×2 / 404×1", dto.Summary)
	}
	missing := dto.Paths[1]
	if missing.Path != "/missing" || len(missing.Statuses) != 1 || missing.Statuses[0].Status != http.StatusNotFound {
		t.Fatalf("404 path must be listed with its status: %+v", missing)
	}

	rep := request("GET", "/api/report?task="+task.ID)
	if rep.Code != http.StatusOK {
		t.Fatalf("report status=%d body=%s", rep.Code, rep.Body)
	}
	for _, want := range []string{
		"## 실패 지도", "[실패 지도](#실패-지도)",
		"| 경로 | 상태 | 시도한 단계 | 남은 단계 |", "/admin", "403×2", "/missing", "404×1",
	} {
		if !strings.Contains(rep.Body.String(), want) {
			t.Fatalf("report lacks %q:\n%s", want, rep.Body.String())
		}
	}

	if r := request("GET", "/api/tasks/999999999/failure-map"); r.Code != http.StatusNotFound {
		t.Fatalf("unknown task status=%d, want 404", r.Code)
	}
}

// TestFailureMapCaptureOffNeverClaimsEmpty pins "capture off is unverified, not
// an empty map": an empty list must never tell the next task nothing blocked.
func TestFailureMapCaptureOffNeverClaimsEmpty(t *testing.T) {
	s, task, request := failureMapFixture(t)
	if err := s.m.SetTrafficEnabled(false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.SetTrafficEnabled(true) })
	var dto failureMapDTO
	w := request("GET", "/api/tasks/"+task.ID+"/failure-map")
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil {
		t.Fatal(err, w.Body)
	}
	if dto.Verified || dto.Note == "" {
		t.Fatalf("capture off must be unverified with a note, got %+v", dto)
	}
	if dto.Paths == nil || len(dto.Paths) != 0 {
		t.Fatalf("unverified map must carry an empty array, got %+v", dto.Paths)
	}
}

// TestFailureMapAssessUnit pins the agent-side builder: sent forms never leak
// into "remaining", and three rungs close the ladder (the gate's floor).
func TestFailureMapAssessUnit(t *testing.T) {
	open := agent.BuildBypassFailureMapFromRaws([]agent.BypassOutcome{
		{Status: http.StatusForbidden, Raw: bypassRawText("GET", "/admin", nil)},
		{Status: http.StatusForbidden, Raw: bypassRawText("POST", "/admin", nil)},
	})
	if len(open.Paths) != 1 {
		t.Fatalf("paths=%+v", open.Paths)
	}
	p := open.Paths[0]
	remaining := strings.Join(p.Remaining, "\n")
	if strings.Contains(remaining, "method:") || strings.Join(p.Steps, ",") != "method" || p.Closed {
		t.Fatalf("GET+POST must close the method rung only: %+v\n%s", p, remaining)
	}
	for _, want := range []string{"x-forwarded-for", "후행 슬래시 /admin/", "대소문자 변형 /ADMIN", "content_type", "encoding"} {
		if !strings.Contains(remaining, want) {
			t.Fatalf("remaining lacks %q:\n%s", want, remaining)
		}
	}
	// A trailing-slash request already sent must not be offered again.
	slashSent := agent.BuildBypassFailureMapFromRaws([]agent.BypassOutcome{
		{Status: http.StatusForbidden, Raw: bypassRawText("GET", "/admin/", nil)},
	})
	if strings.Contains(strings.Join(slashSent.Paths[0].Remaining, "\n"), "후행 슬래시") {
		t.Fatalf("sent /admin/ leaked into remaining: %+v", slashSent.Paths[0])
	}

	// method + header + path = 3 rungs: the ladder closes and owes nothing.
	closed := agent.BuildBypassFailureMapFromRaws([]agent.BypassOutcome{
		{Status: http.StatusForbidden, Raw: bypassRawText("GET", "/api", nil)},
		{Status: http.StatusForbidden, Raw: bypassRawText("POST", "/api", nil)},
		{Status: http.StatusForbidden, Raw: bypassRawText("GET", "/api", map[string]string{"X-Forwarded-For": "127.0.0.1"})},
		{Status: http.StatusForbidden, Raw: bypassRawText("GET", "/API", nil)},
	})
	if len(closed.Paths) != 1 || !closed.Paths[0].Closed || len(closed.Paths[0].Remaining) != 0 {
		t.Fatalf("three rungs must close the ladder and owe nothing: %+v", closed.Paths)
	}
}

// failureMapFixture seeds one task whose recorded traffic answers /admin with
// 403 twice (GET + POST), with capture on, and returns a request helper. Every
// seeded row (task, exchanges, bodies, assets) is removed by t.Cleanup.
func failureMapFixture(t *testing.T) (*Server, *Task, func(string, string) *httptest.ResponseRecorder) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("failure map", "blocked paths", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid); m.pg.DeleteTask(tid) })
	host := "failuremap.local"
	t.Cleanup(func() {
		if m.traffic != nil {
			_, _ = m.traffic.DB().Exec(`DELETE FROM exchange_bodies WHERE id LIKE 'fm-%'`)
			_, _ = m.traffic.DB().Exec(`DELETE FROM exchanges WHERE host=?`, host)
		}
	})
	seeded := []struct {
		id     string
		method string
		uri    string
		status int
	}{
		{"fm-get", "GET", "/admin", http.StatusForbidden},
		{"fm-post", "POST", "/admin", http.StatusForbidden},
		{"fm-missing", "GET", "/missing", http.StatusNotFound},
	}
	for i, req := range seeded {
		if _, err := m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, req.id, i+1, host, req.method, req.uri, "http://"+host+req.uri, req.status,
			"text/html", 0, 0, ""); err != nil {
			t.Fatal(err)
		}
		head := req.method + " " + req.uri + " HTTP/1.1\nHost: " + host
		if _, err := m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, req.id, head, []byte{}, fmt.Sprintf("HTTP/1.1 %d", req.status), []byte{}); err != nil {
			t.Fatal(err)
		}
	}
	// bypassOutcomes only reads hosts linked to the task (assets ∪ scope), so
	// link the seeded host through a real asset upsert and drop it in cleanup.
	if as := m.Assets(); as != nil {
		if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host, TaskID: tid}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			m.pg.Exec(`DELETE FROM assets WHERE $1 = ANY(task_ids)`, tid)
			m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, tid)
		})
	}
	// Capture is off by default; the map reads recorded traffic. Restore it.
	prevCapture := m.TrafficEnabled()
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetTrafficEnabled(prevCapture) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	return s, task, request
}

// bypassRawText builds the raw request text the traffic store keeps.
func bypassRawText(method, uri string, headers map[string]string) string {
	var b strings.Builder
	b.WriteString(method + " " + uri + " HTTP/1.1\nHost: t.example\n")
	for k, v := range headers {
		b.WriteString(k + ": " + v + "\n")
	}
	b.WriteString("\n")
	return b.String()
}
