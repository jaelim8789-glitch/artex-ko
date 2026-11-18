package agent

import (
	"strings"
	"testing"
)

// TestWorkerOpsecBlock pins the anti-detection tail distilled from upstream
// 2290acf: the three rules that are NOT already in shell_rules.go (which bans
// bare curl, inline python and re-curling a visited URL) and the 400-char /
// 3-line budget the prompt-size cap depends on.
func TestWorkerOpsecBlock(t *testing.T) {
	got := workerOpsecBlock
	if n := strings.Count(got, "\n") - 2; n > 3 {
		t.Fatalf("workerOpsecBlock has %d rules, budget is 3:\n%s", n, got)
	}
	if n := len([]rune(got)); n > 400 {
		t.Fatalf("workerOpsecBlock is %d runes, budget is 400", n)
	}
	// 403 no longer means "stop after two": the 5-step ladder comes first and the
	// gate (bypass_gate.go) enforces it on the wire; only 429/캡차 still stop a run.
	for _, want := range []string{"-A 'Mozilla/5.0", "traffic_get", "403/405/404", "bypass_debt", "429/캡차 2연속이면 중단", "ARTEX_HTTP_USER_AGENT"} {
		if !strings.Contains(got, want) {
			t.Fatalf("workerOpsecBlock missing %q:\n%s", want, got)
		}
	}
}

func TestWorkerOpsecGatedOnRecording(t *testing.T) {
	if workerOpsec(false) != "" {
		t.Fatal("workerOpsec(false) must be empty: traffic_get does not exist without capture")
	}
	if workerOpsec(true) != workerOpsecBlock {
		t.Fatal("workerOpsec(true) must return the block")
	}
	rec := workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/data")
	if !strings.Contains(rec, workerOpsecBlock) {
		t.Fatal("recording worker prompt missing workerOpsecBlock")
	}
	if strings.Contains(rec, workerOpsecBlock+workerOpsecBlock) {
		t.Fatal("workerOpsecBlock duplicated")
	}
	egress := workerSystem("127.0.0.1:8080", "", "/data", "/data")
	if strings.Contains(egress, workerOpsecBlock) {
		t.Fatal("egress-only worker prompt must not carry workerOpsecBlock")
	}
	web := workerSystemWithWebAttack("", "", "/d", "/d", true, true, true)
	if strings.Contains(web, workerOpsecBlock) {
		t.Fatal("web-attack worker without recording must not carry workerOpsecBlock")
	}
	webRec := workerSystemWithWebAttack("127.0.0.1:8080", "/ca.pem", "/d", "/d", true, true, false)
	if !strings.Contains(webRec, workerOpsecBlock) {
		t.Fatal("web-attack worker with recording missing workerOpsecBlock")
	}
}
