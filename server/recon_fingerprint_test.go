package server

// 지문 수집 테스트: 실제 외부 네트워크는 절대 쓰지 않고 httptest.Server 로만 검증한다.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/httpidentity"
)

// newReconFPTestServer 는 title/헤더/정적 리소스/노출 경로를 흉내내는 가짜 서버다.
func newReconFPTestServer(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	var hits int
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits++
		if ua := r.UserAgent(); ua == "" || strings.Contains(strings.ToLower(ua), "artex") {
			t.Errorf("unexpected UA %q", r.UserAgent())
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "PHP/8.2.1")
		w.Header().Set("X-Generator", "WordPress 6.4")
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "abc"})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Acme &amp; Co</title>
			<script src="/static/jquery-3.6.0.min.js"></script>
			<link href="/_next/static/app.css" rel="stylesheet">
			</head><body>hello</body></html>`))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("User-agent: *\n"))
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("SECRET=1\n"))
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusForbidden)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestFingerprintTitleAndTech(t *testing.T) {
	srv, _ := newReconFPTestServer(t)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	site := reconFPSite{assetID: 1, url: srv.URL, host: u.Hostname()}
	res := probeReconSite(context.Background(), buildReconFPClient(), site, httpidentity.UserAgent())
	if res.err != "" {
		t.Fatalf("probe error: %s", res.err)
	}
	if res.status != http.StatusOK {
		t.Fatalf("status=%d want 200", res.status)
	}
	if res.title != "Acme & Co" {
		t.Fatalf("title=%q want %q", res.title, "Acme & Co")
	}
	if !strings.Contains(res.server, "nginx") {
		t.Fatalf("server=%q", res.server)
	}
	if !strings.Contains(res.powered, "PHP") {
		t.Fatalf("x-powered-by=%q", res.powered)
	}
	if res.generator == "" {
		t.Fatalf("x-generator not captured")
	}
	if len(res.cookies) == 0 || res.cookies[0] != "PHPSESSID" {
		t.Fatalf("cookies=%v", res.cookies)
	}
	joined := strings.Join(res.tech, ",")
	for _, want := range []string{"jquery", "next.js", "wordpress", "nginx", "php"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("tech=%v missing %q", res.tech, want)
		}
	}
	if res.length <= 0 {
		t.Fatalf("content length=%d", res.length)
	}
}

func TestReconExposedPathsOnlyNeedGET(t *testing.T) {
	srv, _ := newReconFPTestServer(t)
	lines, hits := checkReconExposedPaths(context.Background(), buildReconFPClient(), srv.URL, nil, httpidentity.UserAgent())
	if hits != 2 {
		t.Fatalf("exposed hits=%d want 2 (/robots.txt, /.env): %v", hits, lines)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "/robots.txt → 200") || !strings.Contains(joined, "/.env → 200") {
		t.Fatalf("expected exposure candidates for robots.txt and .env: %v", lines)
	}
	if !strings.Contains(joined, "/sitemap.xml → 403") {
		t.Fatalf("expected sitemap 403 note: %v", lines)
	}
	if strings.Contains(joined, "SECRET=1") || strings.Contains(joined, "User-agent") {
		t.Fatalf("path check must never record response bodies: %v", lines)
	}
}

func TestRunReconFingerprintConcurrentAndFormat(t *testing.T) {
	srv, hits := newReconFPTestServer(t)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	sites := []reconFPSite{
		{assetID: 1, url: srv.URL, host: u.Hostname()},
		{assetID: 2, url: srv.URL, host: u.Hostname()},
	}
	section, touched, probed, exposed := runReconFingerprint(context.Background(), buildReconFPClient(), sites, nil)
	if probed != 2 {
		t.Fatalf("probed=%d want 2", probed)
	}
	if exposed != 4 { // 두 사이트 × (robots.txt, .env)
		t.Fatalf("exposed=%d want 4", exposed)
	}
	if len(touched) != 2 {
		t.Fatalf("touched=%v", touched)
	}
	if !strings.Contains(section, "title=\"Acme & Co\"") {
		t.Fatalf("section missing title: %s", section)
	}
	if !strings.Contains(section, "노출 경로 확인") {
		t.Fatalf("section missing exposure block: %s", section)
	}
	if *hits == 0 {
		t.Fatalf("server never hit")
	}
}

func TestReconFPPolicyBlocksOutOfScopeHost(t *testing.T) {
	var empty reconFPPolicy
	if !empty.empty() || !empty.allowed("example.com", "https://example.com") {
		t.Fatal("empty policy must allow everything")
	}
	blocked := reconFPPolicy{block: []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.test"}}}
	if blocked.allowed("blocked.test", "https://blocked.test") {
		t.Fatal("blocked host must be rejected")
	}
	if !blocked.allowed("ok.test", "https://ok.test") {
		t.Fatal("unrelated host must pass")
	}
}

func TestReconFPTargetsIncludesSeedURLsAndSkipsIP(t *testing.T) {
	seeds := []reconTarget{
		{host: "example.test", url: "https://example.test/app", scheme: "https", port: 443},
		{host: "bare.test"},
		{host: "203.0.113.7", isIP: true},
	}
	got := reconFPTargets(nil, nil, seeds)
	if len(got) != 2 {
		t.Fatalf("targets=%+v want 2 (ip skipped)", got)
	}
	if got[0].url != "https://example.test/app" || got[0].host != "example.test" {
		t.Fatalf("seed url not preserved: %+v", got[0])
	}
	if got[1].url != "https://bare.test" {
		t.Fatalf("bare domain must default to https: %+v", got[1])
	}
}

func TestIsWebReconAsset(t *testing.T) {
	cases := []struct {
		a    db.Asset
		want bool
	}{
		{db.Asset{Type: "root_domain"}, true},
		{db.Asset{Type: "subdomain"}, true},
		{db.Asset{Type: "service", ServiceType: "http"}, true},
		{db.Asset{Type: "service", ServiceType: "ssh"}, false},
		{db.Asset{Type: "ip"}, false},
		{db.Asset{Type: "app"}, false},
		{db.Asset{Type: "endpoint"}, false},
	}
	for _, tc := range cases {
		if got := isWebReconAsset(&tc.a); got != tc.want {
			t.Errorf("isWebReconAsset(%s/%s)=%v want %v", tc.a.Type, tc.a.ServiceType, got, tc.want)
		}
	}
}
