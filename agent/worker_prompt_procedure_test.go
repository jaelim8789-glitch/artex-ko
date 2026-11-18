package agent

import (
	"strings"
	"testing"
)

// TestWorkerPromptCarriesAuthSessionProcedure is the B1 acceptance check that
// does not need a live LLM: the real worker system prompt must name auth_session
// and its login/credential procedure, otherwise the tool exists but is never
// chosen.
func TestWorkerPromptCarriesAuthSessionProcedure(t *testing.T) {
	prompt := workerSystemWithWebAttackBypass("127.0.0.1:8788", "", "data", "data/tasks/1", true, true, false, true)

	for _, want := range []string{
		"auth_session",
		"로그인",
		"probe_paths",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("worker prompt missing %q", want)
		}
	}

	// A task without the web-attack tools must not advertise auth_session.
	plain := workerSystemWithWebAttack("127.0.0.1:8788", "", "data", "data/tasks/1", false, false, false)
	if strings.Contains(plain, "auth_session") {
		t.Fatal("auth_session advertised while the tool is not registered")
	}
	if strings.Contains(plain, "auth_bypass") {
		t.Fatal("auth_bypass advertised while the tool is not registered")
	}
}

func TestAuthBypassAppearsOnlyWithItsTool(t *testing.T) {
	withBypass := workerSystemWithWebAttackBypass("127.0.0.1:8788", "", "data", "data/tasks/1", true, true, false, true)
	if !strings.Contains(withBypass, "auth_bypass") {
		t.Fatal("auth_bypass procedure missing while the tool is registered")
	}
}
