package agent

import (
	"strings"
	"testing"
)

// TestBashFailureRepairFeedsPrompt exercises the DB read → learner → prompt
// block path with the pairs the live query returns, proving the injected text
// obeys the same cap as the hand-written shell rules.
func TestBashFailureRepairFeedsPrompt(t *testing.T) {
	pairs := [][2]string{
		{`{"command": "nslookup overview-host-810.invalid 2>&1 | Select-Object -First 10"}`, `{"command": "$d='C:\\dist'; Get-ChildItem -Recurse"}`},
		{`{"command": "Get-Content C:\\dist\\db_cache.db"}`, `{"command": "cd C:\\dist; Get-ChildItem"}`},
		{`{"command": "nslookup overview-host-796.invalid"}`, `{"command": "cd C:\\dist; Get-ChildItem -Recurse"}`},
	}
	block := learnEnvFacts([][]envFactEvidence{toEvidence(pairs)})
	if block == "" {
		t.Fatal("pairs from one exploration must still form evidence")
	}
	if n := strings.Count(block, "\n- "); n > envFactMaxLines {
		t.Fatalf("block exceeds the prompt cap: %d lines", n)
	}
	if !strings.Contains(block, "nslookup") {
		t.Fatalf("want the failing form named, got %q", block)
	}
	if strings.Contains(block, "overview-host") {
		t.Fatalf("the block must name forms, not concrete hosts: %q", block)
	}
}
