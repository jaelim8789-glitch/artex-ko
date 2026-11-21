package agent

import (
	"fmt"
	"testing"
)

// TestEnvFactsOnObservedPairs runs the learner over pairs copied from the live
// activity table (task 810/796 sessions, 2026-11-21) to show what it would
// inject. It is a demonstration, not a fixture: the strings are real commands
// and real error lines that the model produced in those sessions.
func TestEnvFactsOnObservedPairs(t *testing.T) {
	sessions := [][]envFactEvidence{
		{
			{Failed: `Get-Content C:\dist\tasks\810\i6097\db_che.db | Select-Object -First 5`, Worked: `cd C:\dist\tasks\810; Get-ChildItem -Recurse`},
			{Failed: `cd C:\dist\tasks\810\i6096; python q6.py`, Worked: `cd C:\dist\tasks\810; Get-ChildItem -Recurse`},
		},
		{
			{Failed: `Get-Content C:\dist\tasks\810\i6099\db_cache.db`, Worked: `cd C:\dist\tasks\810\i6099; Get-ChildItem`},
			{Failed: `python q5.py`, Worked: `Get-ChildItem -Recurse -File`},
		},
	}
	got := learnEnvFacts(sessions)
	fmt.Println("--- learned block ---")
	fmt.Println(got)
	if got == "" {
		t.Fatal("expected a fact from two sessions with the same repair")
	}
}
