package agent

import (
	"strings"
	"testing"
)

func TestEnvFactFormCollapsesSameVerb(t *testing.T) {
	cases := map[string]string{
		`Get-Content C:\a\b.txt | Select-Object -First 5`: "get-content",
		`get-content "C:\x\y.txt"`:                        "get-content",
		`C:\Tools\nslookup.exe overview-host-796.invalid`: "nslookup",
		`cd C:\work; python tools/artex_doctor.py`:        "python",
		``: "",
	}
	for in, want := range cases {
		if got := envFactForm(in); got != want {
			t.Errorf("envFactForm(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEnvFactNormalizeErrorFindsSignature(t *testing.T) {
	out := "---parent---\r\nnslookup : *** host not found. Non-existent domain\r\n"
	if got := envFactNormalizeError(out); !strings.Contains(got, "non-existent domain") {
		t.Fatalf("want the error line, got %q", got)
	}
	if got := envFactNormalizeError("all good\n42 rows\n"); got != "" {
		t.Fatalf("want no signature for clean output, got %q", got)
	}
}

func TestLearnEnvFactsNeedsRepeatedSupport(t *testing.T) {
	one := [][]envFactEvidence{
		{{Failed: "nslookup x", Worked: "python dns.py"}},
	}
	if got := learnEnvFactsMin(one, 2); got != "" {
		t.Fatalf("one session must not form a fact at support 2, got %q", got)
	}

	two := [][]envFactEvidence{
		{{Failed: "nslookup x", Worked: "python dns.py"}},
		{{Failed: "nslookup y", Worked: "python dns2.py"}},
	}
	got := learnEnvFactsMin(two, 2)
	if !strings.Contains(got, "nslookup") || !strings.Contains(got, "python") {
		t.Fatalf("two sessions must form the fact, got %q", got)
	}
	if !strings.Contains(got, "2개 세션") {
		t.Fatalf("want the support count, got %q", got)
	}
}

func TestLearnEnvFactsIgnoresSameForm(t *testing.T) {
	sessions := [][]envFactEvidence{
		{{Failed: "python a.py", Worked: "python b.py"}},
		{{Failed: "python c.py", Worked: "python d.py"}},
	}
	if got := learnEnvFacts(sessions); got != "" {
		t.Fatalf("a same-form pair teaches nothing, got %q", got)
	}
}

func TestLearnEnvFactsCapsLines(t *testing.T) {
	var sessions [][]envFactEvidence
	for i, name := range []string{"nslookup", "curl", "ping", "tracert", "telnet"} {
		sessions = append(sessions,
			[]envFactEvidence{{Failed: name + " x", Worked: "python probe" + itoa(i)}},
			[]envFactEvidence{{Failed: name + " y", Worked: "python probe" + itoa(i)}},
		)
	}
	got := learnEnvFacts(sessions)
	if n := strings.Count(got, "\n- "); n > envFactMaxLines {
		t.Fatalf("prompt block grew past its cap: %d lines\n%s", n, got)
	}
}
