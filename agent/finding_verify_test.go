package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// newVerifyFixture serves /ok (SQLi-looking page carrying the extracted token)
// and 404s everything else.
func newVerifyFixture(t *testing.T) (*httptest.Server, func() int) {
	t.Helper()
	okCalls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		okCalls++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":1,"token":"leaked-token-abc"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() int { return okCalls }
}

func verifyWith(allowed []string, evidence string) FindingVerification {
	v := newWebFindingVerifier(allowed)
	v.gap = time.Millisecond
	return v.Verify(context.Background(), db.RecordFindingInput{Evidence: evidence})
}

// (a) the claimed request still reproduces → verified.
func TestFindingVerifyReproducedIsVerified(t *testing.T) {
	srv, calls := newVerifyFixture(t)
	ev := "GET " + srv.URL + "/ok?id=1%27%20OR%201=1\nstatus: 200\ntoken: `leaked-token-abc`"
	fv := verifyWith([]string{srv.URL}, ev)
	if fv.Verdict != FindingVerified {
		t.Fatalf("want verified, got %+v", fv)
	}
	if calls() != 1 {
		t.Fatalf("verified must cost one request, got %d", calls())
	}
}

// (b) the evidence request no longer exists → failed.
func TestFindingVerifyMissingEndpointIsFailed(t *testing.T) {
	srv, _ := newVerifyFixture(t)
	fv := verifyWith([]string{srv.URL}, "GET "+srv.URL+"/gone?id=1"+`  status: 200`)
	if fv.Verdict != FindingFailed || fv.Status != http.StatusNotFound {
		t.Fatalf("want failed/404, got %+v", fv)
	}
}

// The quoted value the finding claims must reappear on the live response.
func TestFindingVerifyMissingExtractedValueIsFailed(t *testing.T) {
	srv, _ := newVerifyFixture(t)
	fv := verifyWith([]string{srv.URL}, "GET "+srv.URL+"/ok\nstatus: 200\nleaked: `other-token-xyz`")
	if fv.Verdict != FindingFailed {
		t.Fatalf("want failed on missing token, got %+v", fv)
	}
	if !strings.Contains(fv.Reason, "other-token-xyz") {
		t.Fatalf("reason should name the missing value: %s", fv.Reason)
	}
}

// (c) nothing re-observable in the evidence → unverified, no request.
func TestFindingVerifyEmptyEvidenceIsUnverified(t *testing.T) {
	srv, calls := newVerifyFixture(t)
	// The last fixture names a URL but no host verdict and no extracted value to
	// compare against: it costs one request and still yields no verdict.
	for _, ev := range []string{"", "   ", "TCP 443 banner: SSH-2.0-OpenSSH_8.9", "GET " + srv.URL + "/ok"} {
		fv := verifyWith([]string{srv.URL}, ev)
		if fv.Verdict != FindingUnverified {
			t.Fatalf("evidence %q: want unverified, got %+v", ev, fv)
		}
	}
	if calls() != 1 {
		t.Fatalf("only the URL-only fixture may send, got %d requests", calls())
	}
}

// (d) network failure must never be reported as failed.
func TestFindingVerifyNetworkErrorIsUnverified(t *testing.T) {
	srv, calls := newVerifyFixture(t)
	url := srv.URL
	srv.Close() // port now refuses connections
	fv := verifyWith([]string{url}, "GET "+url+"/ok\nstatus: 200")
	if fv.Verdict != FindingUnverified {
		t.Fatalf("network failure must stay unverified, got %+v", fv)
	}
	if !strings.Contains(fv.Reason, "재확인 요청 실패") {
		t.Fatalf("reason should say the request failed: %s", fv.Reason)
	}
	_ = calls
}

// (e) a host outside the allow-list is never contacted.
func TestFindingVerifyOutOfScopeRefused(t *testing.T) {
	srv, calls := newVerifyFixture(t)
	fv := verifyWith([]string{"in-scope.example.com"}, "GET "+srv.URL+"/ok")
	if fv.Verdict != FindingUnverified {
		t.Fatalf("out-of-scope must be unverified, got %+v", fv)
	}
	if !strings.Contains(fv.Reason, "범위 밖") {
		t.Fatalf("reason should state the scope refusal: %s", fv.Reason)
	}
	if calls() != 0 {
		t.Fatalf("out-of-scope target was contacted %d times", calls())
	}
}

// Retries stop at findingVerifyMaxRequests.
func TestFindingVerifyRequestCap(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	fv := verifyWith([]string{srv.URL}, "GET "+srv.URL+"/x")
	if fv.Verdict != FindingFailed || hits != 1 {
		t.Fatalf("a server error is a reproduced 5xx: %+v hits=%d", fv, hits)
	}

	refused := "http://127.0.0.1:1"
	v := newWebFindingVerifier([]string{refused})
	v.gap = time.Millisecond
	fv = v.Verify(context.Background(), db.RecordFindingInput{Evidence: "GET " + refused + "/x"})
	if fv.Verdict != FindingUnverified || !strings.Contains(fv.Reason, "(2회)") {
		t.Fatalf("network errors should retry up to the cap: %+v", fv)
	}
}

// (f) the global switch off means report_finding stores no verdict, and the
// report itself still succeeds. With it on and the target in the task scope the
// verdict is verified and persisted to findings.verification.
func TestReportFindingVerificationSwitch(t *testing.T) {
	srv, calls := newVerifyFixture(t)
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("verify gate", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	// The allow-list is the task's asset scope; loopback is the only host an
	// httptest server can offer, and ScopeTargets reads it straight from the
	// asset row's url/domain/ip columns.
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	as := d.Assets()
	assetID, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET url=$2 WHERE id=$1`, assetID, "http://"+net.JoinHostPort(host, port)); err != nil {
		t.Fatal(err)
	}
	scope, err := as.ScopeTargets(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(scope) == 0 {
		t.Fatalf("fixture task has no scope: %v", scope)
	}
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetAssetStore(as, nil)
	lastFinding := func(out string) int64 {
		t.Helper()
		lines := strings.SplitN(out, "\n", 2)
		if len(lines) != 2 {
			t.Fatalf("unexpected result: %s", out)
		}
		var rec db.RecordedFinding
		if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
			t.Fatal(err)
		}
		return rec.FindingID
	}
	call := func() string {
		t.Helper()
		body := `{"vulnclass":"IDOR","severity":"medium","summary":"verify gate",` +
			`"evidence":"GET ` + srv.URL + `/ok\ntoken: ` + "`leaked-token-abc`" + `"}`
		res, err := ts.addFinding().Call(t.Context(), []byte(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}

	old := FindingVerificationEnabled
	t.Cleanup(func() { FindingVerificationEnabled = old })

	FindingVerificationEnabled = func() bool { return false }
	got := call()
	if strings.Contains(got, `"verification"`) || calls() != 0 {
		t.Fatalf("switch off must not verify: %s", got)
	}
	if !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("switch off must still record: %s", got)
	}

	FindingVerificationEnabled = func() bool { return true }
	got = call()
	if !strings.Contains(got, `"verification":{"verdict":"verified"`) {
		t.Fatalf("switch on + in-scope target must verify: %s", got)
	}
	if calls() != 1 {
		t.Fatalf("expected one re-check request, got %d", calls())
	}
	fid := lastFinding(got)
	var stored sql.NullString
	if err := d.QueryRow(`SELECT verification::text FROM findings WHERE id=$1`, fid).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !stored.Valid || !strings.Contains(stored.String, `"verified"`) {
		t.Fatalf("verdict not persisted: %v %s", stored, scope)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil || f.Summary != "verify gate" {
		t.Fatalf("finding row damaged: %+v %v", f, err)
	}
}
