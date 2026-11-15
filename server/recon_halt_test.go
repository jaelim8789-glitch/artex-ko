package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// newHaltFixture 는 global_scan_halt 를 켠 서버를 만든다(테스트 끝나면 원래 값 복원).
func newHaltFixture(t *testing.T, halt bool) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	prev, had, _ := m.PG().GetSetting(settingGlobalScanHalt)
	if err := m.PG().SetBool(settingGlobalScanHalt, halt); err != nil {
		t.Fatalf("SetBool: %v", err)
	}
	t.Cleanup(func() {
		if had {
			_ = m.PG().SetSetting(settingGlobalScanHalt, prev)
			return
		}
		_ = m.PG().SetBool(settingGlobalScanHalt, false)
	})
	return &Server{m: m}
}

// countingServer 는 받은 요청 수를 세는 최소 서버다.
func countingServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func TestReconFingerprintHaltsOnGlobalSwitch(t *testing.T) {
	s := newHaltFixture(t, true)
	srv, hits := countingServer(t)
	u, _ := url.Parse(srv.URL)
	sites := []reconFPSite{{assetID: 1, url: srv.URL, host: u.Hostname()}}
	section, _, probed, _ := runReconFingerprint(context.Background(), buildReconFPClient(), sites, newReconHaltChecker(s, reconFingerprintWorkers))
	if got := atomic.LoadInt32(hits); got != 0 {
		t.Fatalf("halt=true 인데 요청 %d회 발생", got)
	}
	if probed != 0 {
		t.Fatalf("probed=%d want 0", probed)
	}
	if !strings.Contains(section, "전역 정지 스위치로 중단됨") {
		t.Fatalf("중단 줄 없음: %q", section)
	}
	// 단계 진입에서도 막힌다(등록 자산 없음).
	if out := s.fingerprintRecon(context.Background(), 1, s.m.Assets(), nil, nil); !strings.Contains(out.section, "전역 정지 스위치로 중단됨") {
		t.Fatalf("단계 진입 차단 안 됨: %q", out.section)
	}
}

func TestReconDirbustHaltsOnGlobalSwitch(t *testing.T) {
	s := newHaltFixture(t, true)
	srv, hits := countingServer(t)
	site := reconDirbustSite{assetID: 1, host: "example.com", base: srv.URL}
	results := runReconDirbust(context.Background(), buildReconDirbustClient(), site, reconDirbustPaths(reconDirbustWordlist, 20), 20, newReconHaltChecker(s, reconDirbustWorkers))
	if got := atomic.LoadInt32(hits); got != 0 {
		t.Fatalf("halt=true 인데 요청 %d회 발생", got)
	}
	if len(results) != 0 {
		t.Fatalf("results=%v want empty", results)
	}
}

type countingResolver struct{ n int32 }

func (c *countingResolver) lookup(host string) []string {
	atomic.AddInt32(&c.n, 1)
	return []string{"203.0.113.7"}
}

func TestReconSubdomainHaltsOnGlobalSwitch(t *testing.T) {
	s := newHaltFixture(t, true)
	r := &countingResolver{}
	got := resolveReconHosts(context.Background(), r, reconSubdomainCandidates("example.com", reconSubdomainNames("")), 0, newReconHaltChecker(s, reconSubdomainWorkers))
	if atomic.LoadInt32(&r.n) != 0 || len(got) != 0 {
		t.Fatalf("halt=true 인데 lookup %d회, 결과 %d개", atomic.LoadInt32(&r.n), len(got))
	}
	_, line, _ := s.enumerateReconSubdomains(context.Background(), nil, 0, reconFPPolicy{}, "example.com", []string{"www"}, r, newReconHaltChecker(s, reconSubdomainWorkers))
	if !strings.Contains(line, "전역 정지 스위치로 중단됨") {
		t.Fatalf("중단 줄 없음: %q", line)
	}
}
