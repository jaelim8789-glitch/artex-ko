package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

func TestExtractReconTargets(t *testing.T) {
	cases := []struct {
		name    string
		text    string
		want    []string // expected host list, in order
		wantURL string   // URL of the first target when it should be kept
	}{
		{name: "empty", text: "   ", want: nil},
		{name: "no target", text: "do a quick test and write the report", want: nil},
		{name: "plain domain", text: "test example.com please", want: []string{"example.com"}},
		{
			name: "url keeps scheme and port",
			text: "pentest https://App.Example.com:8443/admin?a=1 first",
			want: []string{"app.example.com"}, wantURL: "https://app.example.com:8443/admin?a=1",
		},
		{name: "ipv4", text: "scan 203.0.113.7", want: []string{"203.0.113.7"}},
		{name: "private ip", text: "internal 192.168.1.10 and 10.0.0.5", want: []string{"192.168.1.10", "10.0.0.5"}},
		{name: "loopback url", text: "http://127.0.0.1:8080/api", want: []string{"127.0.0.1"}, wantURL: "http://127.0.0.1:8080/api"},
		{name: "localhost", text: "dev server on localhost:3000", want: []string{"localhost"}},
		{
			name: "dedupe and prefer url",
			text: "https://www.example.org then www.example.org again",
			want: []string{"www.example.org"}, wantURL: "https://www.example.org",
		},
		{name: "rejects filenames", text: "read README.md and main.go", want: nil},
		{name: "rejects invalid ip", text: "host 999.1.1.1", want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractReconTargets(tc.text)
			if len(got) != len(tc.want) {
				t.Fatalf("extractReconTargets(%q) = %+v, want hosts %v", tc.text, got, tc.want)
			}
			for i, host := range tc.want {
				if got[i].host != host {
					t.Fatalf("target[%d].host = %q, want %q (all %+v)", i, got[i].host, host, got)
				}
			}
			if tc.wantURL != "" && got[0].url != tc.wantURL {
				t.Fatalf("target[0].url = %q, want %q", got[0].url, tc.wantURL)
			}
		})
	}
}

func TestIsPrivateReconHost(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "10.1.2.3", "172.20.0.9", "192.168.0.1", "localhost", "app.localhost", "::1", "fd00::1"} {
		if !isPrivateReconHost(host) {
			t.Errorf("isPrivateReconHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"example.com", "203.0.113.7", "8.8.8.8"} {
		if isPrivateReconHost(host) {
			t.Errorf("isPrivateReconHost(%q) = true, want false", host)
		}
	}
}

// restoreReconSetting 은 테스트 후 recon_seed_enabled 를 원래 값(없으면 삭제)으로 되돌린다.
func restoreReconSetting(t *testing.T, m *Manager) {
	t.Helper()
	prev, hadPrev, _ := m.PG().GetSetting(settingReconSeedEnabled)
	t.Cleanup(func() {
		if hadPrev {
			_ = m.PG().SetSetting(settingReconSeedEnabled, prev)
			return
		}
		_, _ = m.PG().Exec(`DELETE FROM settings WHERE key=$1`, settingReconSeedEnabled)
	})
	if err := m.PG().SetSetting(settingReconSeedEnabled, "true"); err != nil {
		t.Fatal(err)
	}
}

func findReconFact(t *testing.T, ts *pgdb.ExplorationStore) *pgdb.Node {
	t.Helper()
	var found *pgdb.Node
	for i := 0; i < 20; i++ {
		facts, err := ts.ListByKind(pgdb.KindFact, 20)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range facts {
			if f.Origin == reconFactOrigin {
				found = f
				break
			}
		}
		if found != nil {
			return found
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

// TestSeedReconRegistersAssetsAndFact 는 seedRecon 이 게이트를 통과한 호스트를 자산으로
// 등록하고 초기 fact 1건(summary+detail)을 쓰는지, 스위치를 끄면 아무것도 쓰지 않는지 본다.
func TestSeedReconRegistersAssetsAndFact(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	restoreReconSetting(t, m)
	task, err := m.CreateTask("recon seed", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })
	taskID := mustTaskID(t, task.ID)

	s := &Server{m: m}
	host := fmt.Sprintf("recon-%d.example.test", taskID)
	if err := s.seedRecon(taskID, "https://"+host+"/admin and 192.168.250.9", m.Assets(), task.Store); err != nil {
		t.Fatal(err)
	}

	fact := findReconFact(t, task.Store)
	if fact == nil {
		t.Fatalf("no recon seed fact (origin=%q) written", reconFactOrigin)
	}
	payload, _ := json.Marshal(fact.Payload)
	if !strings.Contains(string(payload), "정찰 시드:") || !strings.Contains(string(payload), "사설/루프백") {
		t.Fatalf("seed fact payload missing summary/private-address note: %s", payload)
	}

	assets, err := m.Assets().QueryByTask(taskID, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sawDomain, sawPrivate bool
	for _, a := range assets {
		if a.Domain == host || a.URL == "https://"+host+"/admin" {
			sawDomain = true
		}
		if a.IP == "192.168.250.9" {
			sawPrivate = true
		}
	}
	if !sawDomain || !sawPrivate {
		t.Fatalf("seed assets missing (domain=%v private=%v): %+v", sawDomain, sawPrivate, assets)
	}

	if err := m.PG().SetSetting(settingReconSeedEnabled, "false"); err != nil {
		t.Fatal(err)
	}
	before, _ := task.Store.ListByKind(pgdb.KindFact, 100)
	if err := s.seedRecon(taskID, "https://other.example.test", m.Assets(), task.Store); err != nil {
		t.Fatal(err)
	}
	after, _ := task.Store.ListByKind(pgdb.KindFact, 100)
	if len(after) != len(before) {
		t.Fatalf("disabled recon_seed_enabled still wrote facts: %d → %d", len(before), len(after))
	}
	// 호스트가 없는 목표는 no-op 이어야 한다.
	if err := m.PG().SetSetting(settingReconSeedEnabled, "true"); err != nil {
		t.Fatal(err)
	}
	if err := s.seedRecon(taskID, "write a summary report", m.Assets(), task.Store); err != nil {
		t.Fatal(err)
	}
	if after2, _ := task.Store.ListByKind(pgdb.KindFact, 100); len(after2) != len(before) {
		t.Fatalf("target-less goal wrote a fact: %d → %d", len(before), len(after2))
	}
}

// TestReconSeedRunsOnCreateTask 는 생성 경로(launchTask)에서 정찰 시드가 실제로 결선됐는지
// HTTP 로 확인한다. 엔진은 LLM 없이 대기열에 머무르므로 시드만 검사한다.
func TestReconSeedRunsOnCreateTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	restoreReconSetting(t, m)
	td := t.TempDir()
	s := New(t.Context(), m, td, td, td)
	// 설정된 관리자 비밀번호가 있으면 저장된 해시로 서명해야 토큰이 유효하다
	// (signingKey = HMAC(jwt.key, password_hash)).
	tok, err := signJWT(s.signingKey(s.readPassHash()))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.NewReader(`{"description":"recon wiring","goal":"test recon-seed-check.example.test"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", body)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create task status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("bad task payload: %s", rec.Body.String())
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{DeleteAssets: true}) })
	task, ok := m.Task(created.ID)
	if !ok {
		t.Fatalf("task %s not in manager", created.ID)
	}
	if fact := findReconFact(t, task.Store); fact == nil {
		t.Fatalf("createTask did not run the recon seed")
	}
}
