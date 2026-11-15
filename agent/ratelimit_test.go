package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTokenBucketAllowsUpToRateThenWaits(t *testing.T) {
	now := time.Unix(0, 0)
	clock := func() time.Time { return now }
	b := newTokenBucket(3, clock)
	for i := 0; i < 3; i++ {
		if ok, _, _ := b.take(); !ok {
			t.Fatalf("take #%d refused within the rate", i+1)
		}
	}
	ok, wait, rate := b.take()
	if ok || rate != 3 {
		t.Fatalf("4th take ok=%v rate=%d, want refused at rate 3", ok, rate)
	}
	if wait != 20 { // 3/min → 20s per token
		t.Fatalf("wait = %ds, want 20", wait)
	}
	// 20s later exactly one token is back.
	now = now.Add(20 * time.Second)
	if ok, _, _ := b.take(); !ok {
		t.Fatal("token should have refilled after 20s")
	}
	if ok, _, _ := b.take(); ok {
		t.Fatal("only one token refilled")
	}
}

func TestTokenBucketPartialRefillWait(t *testing.T) {
	now := time.Unix(0, 0)
	b := newTokenBucket(60, func() time.Time { return now }) // 1s per token
	for i := 0; i < 60; i++ {
		b.take()
	}
	now = now.Add(400 * time.Millisecond)
	ok, wait, _ := b.take()
	if ok {
		t.Fatal("should still be empty after 0.4s")
	}
	if wait != 1 { // 0.6s rounded up
		t.Fatalf("wait = %ds, want 1", wait)
	}
}

func TestTokenBucketUnlimitedAndRateChange(t *testing.T) {
	b := newTokenBucket(0, nil)
	for i := 0; i < 10; i++ {
		if ok, _, _ := b.take(); !ok {
			t.Fatal("rate 0 must be unlimited")
		}
	}
	// Raising the rate mid-run refills the bucket so the new value applies at once.
	b.setRate(1)
	if !b.bucketFull() {
		t.Fatal("setRate should refill")
	}
	if ok, _, _ := b.take(); !ok {
		t.Fatal("fresh 1/min bucket should allow one call")
	}
	if ok, _, _ := b.take(); ok {
		t.Fatal("second call should be refused at 1/min")
	}
	// Turning the limit off is immediate.
	b.setRate(0)
	if ok, _, _ := b.take(); !ok {
		t.Fatal("rate 0 must be unlimited again")
	}
}

func (b *tokenBucket) bucketFull() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tokens >= float64(b.rate)
}

func TestGlobalHaltBlocksBashAndScanTools(t *testing.T) {
	halt := true
	// The scope layer runs "out" (its own tests cover the fail-closed behavior);
	// here it must not judge Bash by an empty scope. safety(scope(x)) is the
	// order worker.go builds, so scope is the inner layer.
	h := withScopeGuard(nil, func() []string { return []string{"app.example.com"} }, func() bool { return false })
	h = withSafetyHooks(h, func() bool { return halt }, nil, nil)
	in := func(m map[string]string) []byte { b, _ := json.Marshal(m); return b }

	for _, tc := range []struct{ tool, body string }{
		{"Bash", `{"command":"echo hi > notes.txt"}`},
		{"Bash", `{"command":"curl https://app.example.com/"}`},
		{"nuclei_scan", `{"targets":["app.example.com"]}`},
		{"port_scan", `{"targets":["app.example.com"]}`},
		{"http_probe", `{"targets":["app.example.com"]}`},
	} {
		block, msg, _ := h.PreToolUse(context.Background(), tc.tool, []byte(tc.body))
		if !block {
			t.Fatalf("%s not blocked while halted", tc.tool)
		}
		if !strings.Contains(msg, "平台管控") || !strings.Contains(msg, "global_scan_halt") {
			t.Fatalf("%s halt message lost the guard framing: %q", tc.tool, msg)
		}
	}
	// A read-only tool is not an external execution and stays available.
	if block, _, _ := h.PreToolUse(context.Background(), "Read", in(map[string]string{"file_path": "/etc/passwd"})); block {
		t.Fatal("Read must not be blocked by the halt switch")
	}
	// Flipping the switch off mid-run takes effect on the next call.
	halt = false
	if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"cd /app"}`)); block {
		t.Fatal("halt off should allow the next call")
	}
}

func TestRateLimitBlocksScanToolsNotBash(t *testing.T) {
	lim := newToolRateLimiter()
	h := scopeGuardHooks{rateLimit: func() int { return 2 }, limiter: lim,
		allow: func() []string { return []string{"app.example.com"} }, active: func() bool { return false }}
	body := []byte(`{"targets":["app.example.com"]}`)

	for i := 0; i < 2; i++ {
		if block, _, _ := h.PreToolUse(context.Background(), "nuclei_scan", body); block {
			t.Fatalf("call %d blocked within the limit", i+1)
		}
	}
	block, msg, _ := h.PreToolUse(context.Background(), "port_scan", body)
	if !block {
		t.Fatal("third scan call should be rate limited")
	}
	if !strings.Contains(msg, "平台管控") || !strings.Contains(msg, "잠시") && !strings.Contains(msg, "稍等") {
		t.Fatalf("rate limit message missing framing/wait hint: %q", msg)
	}
	// Bash is never rate limited (it would stall the agent's own loop).
	for i := 0; i < 5; i++ {
		if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"ls"}`)); block {
			t.Fatal("Bash must not be rate limited")
		}
	}
}

func TestHooksChainKeepsBothLayers(t *testing.T) {
	deny := denyRunner{msg: "intercept-deny"}
	halt := false
	limited := 0
	// safety(scope(guard)) — the order worker.go builds.
	inner := withScopeGuard(deny, func() []string { return []string{"app.example.com"} }, nil)
	h := withSafetyHooks(inner, func() bool { return halt }, func() int { return limited }, nil)
	body := []byte(`{"command":"curl http://evil.example.net"}`)
	block, msg, _ := h.PreToolUse(context.Background(), "Bash", body)
	if !block || msg != "intercept-deny" {
		t.Fatalf("guard verdict must win: block=%v msg=%q", block, msg)
	}
	// The inner layer still runs the scope check behind the guard.
	inner2 := withScopeGuard(nil, func() []string { return []string{"app.example.com"} }, nil)
	h2 := withSafetyHooks(inner2, nil, func() int { return 100 }, nil)
	block, msg, _ = h2.PreToolUse(context.Background(), "Bash", []byte(`{"command":"curl http://other.example.org"}`))
	if !block || !strings.Contains(msg, "other.example.org") {
		t.Fatalf("scope check lost through the chain: block=%v msg=%q", block, msg)
	}
	// A scan tool under the same outer layer passes into the guard (which allows)
	// and then hits the rate limiter.
	block, _, _ = h2.PreToolUse(context.Background(), "nuclei_scan", []byte(`{"targets":["app.example.com"]}`))
	if block {
		t.Fatal("first scan call inside the limit should pass")
	}
}
