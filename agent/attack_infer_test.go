package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestInferTacticReasoning(t *testing.T) {
	cases := []struct {
		summary string
		want    string
	}{
		{"enumerate subdomains and probe common ports", "recon"},
		{"directory brute force for hidden endpoints", "recon"},
		{"try the login form with default password", "credential-access"},
		{"dump memory and pass-the-hash", "credential-access"},
		{"verify upload handler leads to RCE", "execution"},
		{"test the search parameter for sql injection", "initial-access"},
		{"reflected xss and ssrf probes", "initial-access"},
		{"pivot from the webshell into the internal network", "lateral-movement"},
		{"validate a data exfil channel", "exfiltration"},
		{"privilege escalation from www-data to root", "privilege-escalation"},
		{"", ""},
		{"summarise the report structure", ""},
	}
	for _, c := range cases {
		if got := inferTactic(c.summary); got != c.want {
			t.Errorf("inferTactic(%q) = %q, want %q", c.summary, got, c.want)
		}
	}
}

func TestInferTacticPrefersLongestKeyword(t *testing.T) {
	if got := inferTactic("privilege escalation after a generic exploit"); got != "privilege-escalation" {
		t.Errorf("longest match should win, got %q", got)
	}
}

func TestNormalizeTacticAliases(t *testing.T) {
	cases := map[string]string{
		"recon":                "recon",
		"Reconnaissance":       "recon",
		"privilege_escalation": "privilege-escalation",
		"Command and Control":  "c2",
		"exfil":                "exfiltration",
		"bogus":                "",
		"":                     "",
	}
	for in, want := range cases {
		if got := NormalizeTactic(in); got != want {
			t.Errorf("NormalizeTactic(%q) = %q, want %q", in, got, want)
		}
	}
}

func intentNodeForTest(t *testing.T, payload map[string]any) *db.Node {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return &db.Node{Kind: db.KindIntent, Payload: b}
}

func TestTacticCoverageCountsExplicitLabels(t *testing.T) {
	nodes := []*db.Node{
		intentNodeForTest(t, map[string]any{"summary": "unrelated text", "tactic": "recon"}),
		intentNodeForTest(t, map[string]any{"summary": "another one", "tactic": "recon"}),
		intentNodeForTest(t, map[string]any{"summary": "third", "tactic": "credential-access"}),
	}
	got := TacticCoverage(nodes)
	if got["recon"] != 2 || got["credential-access"] != 1 || len(got) != 2 {
		t.Fatalf("TacticCoverage = %v, want recon:2 credential-access:1", got)
	}
}

func TestTacticCoverageFallsBackToSummary(t *testing.T) {
	nodes := []*db.Node{
		intentNodeForTest(t, map[string]any{"summary": "enumerate subdomains and ports"}),
		intentNodeForTest(t, map[string]any{"summary": "test the endpoint for sql injection"}),
		intentNodeForTest(t, map[string]any{"summary": "no inferable keyword here"}),
		{Kind: db.KindFact, Payload: json.RawMessage(`{"summary":"ports open"}`)},
		nil,
	}
	got := TacticCoverage(nodes)
	if got["recon"] != 1 || got["initial-access"] != 1 || len(got) != 2 {
		t.Fatalf("TacticCoverage = %v, want recon:1 initial-access:1", got)
	}
}
