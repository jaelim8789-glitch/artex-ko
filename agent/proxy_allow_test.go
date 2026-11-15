package agent

import (
	"testing"
)

// TestProxyAllowListPinsRelayOnly documents the narrow exemption: a configured
// relay is allowed, anything else in the same command is still denied.
func TestProxyAllowListPinsRelayOnly(t *testing.T) {
	defer SetProxyAllowList(nil)
	SetProxyAllowList(func() []string { return parseProxyAllowList("127.0.0.1:8080, proxy.internal") })

	if !proxyAllowed("127.0.0.1:8080") {
		t.Error("configured relay must be allowed")
	}
	if !proxyAllowed("proxy.internal") {
		t.Error("configured relay host must be allowed")
	}
	if proxyAllowed("evil.example.net") {
		t.Error("non-relay host must not be allowed")
	}
	if proxyAllowed("") {
		t.Error("empty candidate must not be allowed")
	}

	allow := []string{"example.com"}
	denied := deniedTargetsIn("curl -x 127.0.0.1:8080 https://evil.example.net/", allow, "")
	if len(denied) == 0 {
		t.Fatal("target outside scope must still be denied even with a relay configured")
	}
	found := false
	for _, d := range denied {
		if d == "127.0.0.1:8080" {
			found = true
		}
	}
	if found {
		t.Error("configured relay must not appear in the denied list")
	}
}

// TestProxyAllowListEmptyIsStrict: without configuration nothing is exempt.
func TestProxyAllowListEmptyIsStrict(t *testing.T) {
	SetProxyAllowList(nil)
	if proxyAllowed("127.0.0.1:8080") {
		t.Fatal("no allow-list must exempt nothing")
	}
}

func TestParseProxyAllowList(t *testing.T) {
	got := parseProxyAllowList(" 127.0.0.1:8080, Proxy.Internal ;; 127.0.0.1:8080 ")
	want := []string{"127.0.0.1:8080", "proxy.internal"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
