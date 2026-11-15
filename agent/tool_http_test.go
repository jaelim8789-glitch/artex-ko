package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestRunHTTPProbeReducesResponse pins the contract: status, allow-listed
// headers, the <title>, the length — and never the body.
func TestRunHTTPProbeReducesResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Powered-By", "PHP/8.2")
		w.Header().Set("Set-Cookie", "session=secret")
		w.Header().Set("X-Secret-Debug", "should-not-leak")
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("<html><head><title> Not Found </title></head><body>BODY-SHOULD-NOT-APPEAR</body></html>"))
			return
		}
		w.Write([]byte("<html><head><title>\n  Test Page\n</title></head><body>BODY-SHOULD-NOT-APPEAR</body></html>"))
	}))
	defer srv.Close()

	// Go's ProxyFromEnvironment honors NO_PROXY; loopback (127.0.0.1) bypasses it.
	out, err := RunHTTPProbe(context.Background(), HTTPProbeOpts{Enabled: true},
		[]string{srv.URL}, []string{"/", "/missing"}, "GET", false)
	if err != nil {
		t.Fatalf("RunHTTPProbe error: %v", err)
	}
	if len(out.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(out.Results))
	}
	root, missing := out.Results[0], out.Results[1]
	if root.Status != 200 || missing.Status != 404 {
		t.Fatalf("status = %d/%d, want 200/404", root.Status, missing.Status)
	}
	if root.Title != "Test Page" {
		t.Fatalf("title = %q, want %q", root.Title, "Test Page")
	}
	if missing.Title != "Not Found" {
		t.Fatalf("title = %q, want %q", missing.Title, "Not Found")
	}
	if root.Headers["x-powered-by"] != "PHP/8.2" {
		t.Fatalf("x-powered-by = %q", root.Headers["x-powered-by"])
	}
	if root.Headers["content-type"] != "text/html; charset=utf-8" {
		t.Fatalf("content-type = %q", root.Headers["content-type"])
	}
	// The allow-list is the whole header story: nothing else rides along.
	if _, leaked := root.Headers["x-secret-debug"]; leaked {
		t.Fatal("non-allow-listed header leaked into the result")
	}
	if _, leaked := root.Headers["set-cookie"]; leaked {
		t.Fatal("set-cookie must not be reported")
	}
	if root.ContentLength <= 0 {
		t.Fatalf("content_length = %d, want > 0", root.ContentLength)
	}
}

// TestRunHTTPProbeNoRedirectFollow: follow_redirects=false reports the 3xx and
// its Location instead of silently chasing it.
func TestRunHTTPProbeNoRedirectFollow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer srv.Close()
	out, err := RunHTTPProbe(context.Background(), HTTPProbeOpts{Enabled: true},
		[]string{srv.URL}, []string{"/"}, "GET", false)
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if out.Results[0].Status != http.StatusFound {
		t.Fatalf("status = %d, want 302", out.Results[0].Status)
	}
	if out.Results[0].Headers["location"] != "/final" {
		t.Fatalf("location = %q", out.Results[0].Headers["location"])
	}
}

func TestRunHTTPProbeMethodRestricted(t *testing.T) {
	if _, err := RunHTTPProbe(context.Background(), HTTPProbeOpts{Enabled: true},
		[]string{"127.0.0.1"}, []string{"/"}, "POST", false); err == nil {
		t.Fatal("POST must be refused")
	}
}

func TestExtractTitle(t *testing.T) {
	cases := map[string]string{
		"<html><title>Hi</title></html>":   "Hi",
		"<HTML><TITLE>\n a  b \n</TITLE>":  "a b",
		"<title data-x=\"1\">Attr</title>": "Attr",
		"no title here":                    "",
		"<title>unterminated":              "unterminated",
	}
	for in, want := range cases {
		if got := extractTitle([]byte(in)); got != want {
			t.Errorf("extractTitle(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScaffoldHTTPProbeToolDeniesOutOfScope(t *testing.T) {
	tool := ScaffoldHTTPProbeTool(HTTPProbeOpts{Enabled: true},
		func() []string { return []string{"example.com"} })
	res, err := tool.Call(context.Background(), []byte(`{"targets":["https://evil.example.net/"]}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	text := ""
	for _, c := range res.Content {
		text += c.Text
	}
	if !strings.Contains(text, "범위 밖") {
		t.Fatalf("expected a scope refusal, got %q", text)
	}
}

func TestNormalizeProbeURL(t *testing.T) {
	cases := []struct{ target, path, want string }{
		{"example.com", "/", "https://example.com/"},
		{"http://example.com:8080", "/admin", "http://example.com:8080/admin"},
		{"http://example.com/login", "/", "http://example.com/login"},
		{"https://example.com/a?x=1", "/b", "https://example.com/b"},
		{"example.com", "admin", "https://example.com/admin"},
	}
	for _, c := range cases {
		got, err := normalizeProbeURL(c.target, c.path)
		if err != nil {
			t.Fatalf("normalizeProbeURL(%q,%q) error: %v", c.target, c.path, err)
		}
		if got != c.want {
			t.Errorf("normalizeProbeURL(%q,%q) = %q, want %q", c.target, c.path, got, c.want)
		}
	}
}
