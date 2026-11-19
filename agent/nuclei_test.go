package agent

import (
	"context"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestNormalizeTargets(t *testing.T) {
	got := normalizeTargets([]string{" a.com ", "B.com,a.com", "", "c.com", "d.com"}, 3)
	want := []string{"a.com", "B.com", "c.com"}
	if len(got) != len(want) {
		t.Fatalf("len = %d (%v), want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"https://a.example.com:8443/x?y=1": "a.example.com",
		"a.example.com:443":                "a.example.com",
		"http://user:pw@h.example.com/p":   "h.example.com",
		"10.0.0.1":                         "10.0.0.1",
		"[::1]:8080":                       "[::1]",
	}
	for in, want := range cases {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTargetAllowed(t *testing.T) {
	allow := []string{"example.com", "https://app.example.com", "10.1.2.3"}
	yes := []string{"example.com", "APP.example.com", "sub.EXAMPLE.com", "https://app.example.com/login", "10.1.2.3"}
	for _, a := range yes {
		if !targetAllowed(a, allow) {
			t.Errorf("targetAllowed(%q) = false, want true", a)
		}
	}
	no := []string{"evil.com", "example.com.evil.net", "10.1.2.4"}
	for _, a := range no {
		if targetAllowed(a, allow) {
			t.Errorf("targetAllowed(%q) = true, want false", a)
		}
	}
	// Fail closed: an empty allow-list authorizes nothing.
	if targetAllowed("example.com", nil) {
		t.Error("empty allow-list must deny")
	}
}

// TestScaffoldNucleiToolDeniesOutOfScope proves the scope gate sits in front of
// the subprocess: an out-of-scope target returns before nuclei is ever spawned.
func TestScaffoldNucleiToolDeniesOutOfScope(t *testing.T) {
	tool := ScaffoldNucleiTool(NucleiOpts{Enabled: true, Binary: "definitely-not-nuclei"},
		func() []string { return []string{"example.com"} })
	res, err := tool.Call(context.Background(), []byte("{\"targets\":[\"evil.example.net\"]}"), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// actool.Text (not Errorf) is what the scope gate returns, so the refusal is
	// asserted by its content; either way nuclei must never have been spawned.
	text := ""
	for _, c := range res.Content {
		text += c.Text
	}
	if !strings.Contains(text, "범위 밖") {
		t.Fatalf("expected a scope error, got %+v", res)
	}
}

func TestSafeTagList(t *testing.T) {
	got, err := safeTagList(" Apache, nginx ,,")
	if err != nil || got != "apache,nginx" {
		t.Fatalf("safeTagList = %q, %v; want apache,nginx", got, err)
	}
	for _, bad := range []string{"-t", "apache critical", "cve;id", "$(id)", "a/b"} {
		if _, err := safeTagList(bad); err == nil {
			t.Errorf("safeTagList accepted %q", bad)
		}
	}
}

func TestSafeTemplateID(t *testing.T) {
	for _, ok := range []string{"CVE-2017-5638", "CVE-2021-44228", "apache-detect"} {
		if got, err := safeTemplateID(ok); err != nil || got != ok {
			t.Errorf("safeTemplateID(%q) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"--template-url", "CVE-2017-5638 x", "-id", "a;b", "../x"} {
		if _, err := safeTemplateID(bad); err == nil {
			t.Errorf("safeTemplateID accepted %q", bad)
		}
	}
}

// TestScaffoldNucleiToolRejectsBadTagAndTemplateID proves the new -tags / -id
// values are shape-checked before nuclei is ever spawned.
func TestScaffoldNucleiToolRejectsBadTagAndTemplateID(t *testing.T) {
	tool := ScaffoldNucleiTool(NucleiOpts{Enabled: true, Binary: "definitely-not-nuclei"},
		func() []string { return []string{"example.com"} })
	cases := []struct{ name, body, want string }{
		{"tag", `{"targets":["example.com"],"tags":"-severity"}`, "nuclei 태그"},
		{"template_id", `{"targets":["example.com"],"template_id":"--template-url"}`, "template_id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := tool.Call(context.Background(), []byte(c.body), &actool.ToolContext{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			text := ""
			for _, p := range res.Content {
				text += p.Text
			}
			if !strings.Contains(text, c.want) {
				t.Fatalf("expected %q refusal, got %+v", c.want, res)
			}
		})
	}
}
