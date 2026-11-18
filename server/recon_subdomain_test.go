package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/httpidentity"
)

// ---- 서브도메인: 워드리스트 파싱 / 호스트 정규화 / 병합 (네트워크 없음) ----

func TestReconSubdomainNamesParsing(t *testing.T) {
	builtin := reconSubdomainNames("")
	if len(builtin) < 40 {
		t.Fatalf("builtin wordlist=%d want >=40", len(builtin))
	}
	for _, want := range []string{"www", "api", "admin", "dev", "staging", "jenkins", "nacos", "swagger", "graphql"} {
		if !containsString(builtin, want) {
			t.Fatalf("builtin wordlist missing %q", want)
		}
	}
	got := reconSubdomainNames(" WWW , api ,, https://dev/, bad_label, *.x")
	want := []string{"www", "api", "dev"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("parsed wordlist=%v want %v", got, want)
	}
}

func TestNormalizeReconSubdomainHost(t *testing.T) {
	cases := []struct {
		raw, want string
	}{
		{"API.Example.com", "api.example.com"},
		{"https://api.example.com/v1", "api.example.com"},
		{"api.example.com.", "api.example.com"},
		{"api.example.com:8443", "api.example.com"},
		{"example.com", ""},
		{"api.example.com.evil.test", ""},
		{"api.example.com..", "api.example.com"},
		{"10.0.0.1", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := normalizeReconSubdomainHost(tc.raw, "example.com"); got != tc.want {
			t.Errorf("normalize(%q)=%q want %q", tc.raw, got, tc.want)
		}
	}
}

func TestMergeReconSubdomainResults(t *testing.T) {
	found := []reconSubdomainHit{
		{host: "api.example.com", source: "subfinder"},
		{host: "www.example.com", source: "subfinder"},
		{host: "other.test", source: "subfinder"},
	}
	resolved := []reconSubdomainHit{
		{host: "api.example.com", ips: []string{"203.0.113.5"}, source: "wordlist"},
		{host: "dev.example.com", ips: []string{"203.0.113.9"}, source: "wordlist"},
	}
	got := mergeReconSubdomainResults("example.com", found, resolved)
	if len(got) != 3 {
		t.Fatalf("merged=%+v want 3", got)
	}
	if got[0].host != "api.example.com" || len(got[0].ips) != 1 || got[0].source != "subfinder" {
		t.Fatalf("api merge lost data: %+v", got[0])
	}
	if got[2].host != "dev.example.com" || got[2].ips[0] != "203.0.113.9" {
		t.Fatalf("dev not appended: %+v", got[2])
	}
}

func TestResolveReconCandidates(t *testing.T) {
	got := reconSubdomainCandidates("Example.com.", []string{"www", "api"})
	if len(got) != 2 || got[0] != "www.example.com" || got[1] != "api.example.com" {
		t.Fatalf("candidates=%v", got)
	}
}

type stubResolver map[string][]string

func (s stubResolver) lookup(host string) []string { return s[host] }

func TestResolveReconHostsUsesResolver(t *testing.T) {
	r := stubResolver{"api.example.com": []string{"203.0.113.5"}}
	got := resolveReconHosts(context.Background(), r, []string{"api.example.com", "nope.example.com"}, 0, nil)
	if len(got) != 1 || got[0].host != "api.example.com" || got[0].source != "wordlist" {
		t.Fatalf("resolve=%+v", got)
	}
}

// ---- 디렉토리 발견: httptest 가짜 서버 ----

func newReconDirbustServer(t *testing.T, hits *int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		*hits++
		switch r.URL.Path {
		case "/admin", "/.env":
			w.WriteHeader(http.StatusOK)
		case "/api":
			w.WriteHeader(http.StatusFound)
		case "/logs":
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestReconDirbustPathStatus(t *testing.T) {
	var hits int
	srv := newReconDirbustServer(t, &hits)
	for _, tc := range []struct {
		path  string
		want  int
		isHit bool
	}{
		{"/admin", http.StatusOK, true},
		{"/api", http.StatusFound, true},
		{"/logs", http.StatusForbidden, true},
		{"/missing", http.StatusNotFound, false},
	} {
		status, err := checkReconDirbustPath(context.Background(), buildReconDirbustClient(), srv.URL, tc.path, httpidentity.UserAgent())
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		if status != tc.want || isReconDirbustHit(status) != tc.isHit {
			t.Fatalf("%s status=%d hit=%v want %d/%v", tc.path, status, isReconDirbustHit(status), tc.want, tc.isHit)
		}
	}
	if hits == 0 {
		t.Fatal("server never hit")
	}
}

func TestReconDirbustRespectsMaxRequests(t *testing.T) {
	var hits int
	srv := newReconDirbustServer(t, &hits)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	site := reconDirbustSite{assetID: 1, host: u.Hostname(), base: srv.URL}
	paths := reconDirbustPaths(reconDirbustWordlist, reconDirbustDefaultMax)
	if len(paths) != reconDirbustDefaultMax {
		t.Fatalf("default paths=%d want %d", len(paths), reconDirbustDefaultMax)
	}
	limited := reconDirbustPaths(reconDirbustWordlist, 5)
	results := runReconDirbust(context.Background(), buildReconDirbustClient(), site, limited, 5, nil)
	if hits > 5 {
		t.Fatalf("server received %d requests, max 5 allowed", hits)
	}
	for _, r := range results {
		if !isReconDirbustHit(r.status) {
			t.Fatalf("non-hit status leaked: %+v", r)
		}
	}
}

func TestReconDirbustLimitAndHitFilter(t *testing.T) {
	if reconDirbustLimit(0) != 200 || reconDirbustLimit(9999) != 200 || reconDirbustLimit(30) != 30 {
		t.Fatal("reconDirbustLimit normalization broken")
	}
	for _, st := range []int{200, 301, 302, 401, 403} {
		if !isReconDirbustHit(st) {
			t.Fatalf("status %d must count as hit", st)
		}
	}
	for _, st := range []int{400, 404, 410, 500} {
		if isReconDirbustHit(st) {
			t.Fatalf("status %d must be skipped", st)
		}
	}
}
