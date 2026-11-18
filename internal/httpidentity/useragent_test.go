package httpidentity

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestApplyOnWire(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{
		{"empty", "", ""},
		{"configured", " Captured-UA/1.0 ", "Captured-UA/1.0"},
		{"whitespace", "   ", ""},
		{"injection", "ok\r\nX-Injected: yes", ""},
		{"non-ascii", "客户端", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_HTTP_USER_AGENT", tc.value)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got := r.UserAgent()
				if tc.want == "" && !isBrowserSample(got) {
					t.Errorf("default User-Agent is not a browser sample: %q", got)
				} else if tc.want != "" && got != tc.want {
					t.Errorf("User-Agent = %q, want %q", got, tc.want)
				}
				if r.Header.Get("X-Injected") != "" {
					t.Error("header injection")
				}
			}))
			defer server.Close()
			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			Apply(req)
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		})
	}
}

func TestRandomUserAgentSelection(t *testing.T) {
	if len(userAgents) != 20 {
		t.Fatalf("pool size = %d, want 20", len(userAgents))
	}
	seen := make(map[string]bool, len(userAgents))
	// Exercise every choice deterministically without a statistical/flaky test.
	for index, want := range userAgents {
		if seen[want] {
			t.Errorf("duplicate sample: %q", want)
		}
		seen[want] = true
		if got := randomUserAgent(bytes.NewReader([]byte{byte(index)})); got != want {
			t.Errorf("choice %d = %q, want %q", index, got, want)
		}
	}
	if got := randomUserAgent(bytes.NewReader(nil)); got != userAgents[0] {
		t.Errorf("entropy failure fallback = %q", got)
	}
}

func isBrowserSample(ua string) bool {
	for _, sample := range userAgents {
		if sample == ua {
			return true
		}
	}
	return false
}

// noToolIdentifier scans for anything that would let a WAF fingerprint us by
// tool name. Case-insensitive so "ARTEX" / "Artex" slips are caught too.
func noToolIdentifier(t *testing.T, where, ua string) {
	t.Helper()
	lower := strings.ToLower(ua)
	for _, bad := range []string{"artex", "probe", "webattack", "credcheck", "compatible;", "recon"} {
		if strings.Contains(lower, bad) {
			t.Errorf("%s: User-Agent leaks tool identifier %q: %q", where, bad, ua)
		}
	}
}

func TestPoolHasNoToolIdentifier(t *testing.T) {
	for _, ua := range userAgents {
		if strings.TrimSpace(ua) == "" {
			t.Error("pool contains an empty sample")
		}
		noToolIdentifier(t, "pool", ua)
	}
}

func TestUserAgentNeverEmptyOrTagged(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "")
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		ua := UserAgent()
		if strings.TrimSpace(ua) == "" {
			t.Fatalf("iteration %d: empty User-Agent", i)
		}
		if !isBrowserSample(ua) {
			t.Fatalf("iteration %d: %q not from pool", i, ua)
		}
		noToolIdentifier(t, "UserAgent()", ua)
		seen[ua] = true
	}
	if len(seen) < 2 {
		t.Errorf("only %d distinct samples over 200 draws; randomness looks broken", len(seen))
	}
}

// TestHostConsistentWithinLogicalRequest pins the upstream policy: a UA is
// chosen once per logical request and reused for every host that logical
// request touches (redirect hops, retries, sub-resource fetches), so a target
// never sees the identity flip mid-conversation.
func TestHostConsistentWithinLogicalRequest(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "")
	var mu sync.Mutex
	got := map[string][]string{}
	record := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got[name] = append(got[name], r.UserAgent())
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}
	}
	hostA := httptest.NewServer(record("a"))
	defer hostA.Close()
	hostB := httptest.NewServer(record("b"))
	defer hostB.Close()

	for i := 0; i < 20; i++ {
		ua := UserAgent()
		for _, srv := range []*httptest.Server{hostA, hostB} {
			req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("User-Agent", ua)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got["a"]) != len(got["b"]) || len(got["a"]) == 0 {
		t.Fatalf("mismatched hit counts: a=%d b=%d", len(got["a"]), len(got["b"]))
	}
	for i := range got["a"] {
		if got["a"][i] != got["b"][i] {
			t.Fatalf("logical request %d saw UA %q on host A but %q on host B (identity flipped)", i, got["a"][i], got["b"][i])
		}
		noToolIdentifier(t, "host A", got["a"][i])
	}
}
