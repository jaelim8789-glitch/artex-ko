package agent

import (
	"sync"
	"time"
)

// scanToolNames are the external-tool tools the global halt switch and the
// global rate limit apply to. Bash is governed by the halt switch too (it can
// reach any host the model names), but is NOT rate-limited: throttling the
// agent's own shell would stall the whole run.
var scanToolNames = map[string]bool{
	"nuclei_scan": true,
	"port_scan":   true,
	"http_probe":  true,
}

// errRateLimited is the model-facing "try again shortly" text. It is a soft
// refusal (not a tool error) so the agent waits for the next turn instead of
// re-firing the same call in a tight loop.
const rateLimitMessage = "【ARTEX 平台管控·非目标防御】当前工具调用速率已达平台上限（每分钟 %d 次）。" +
	"请稍等约 %d 秒后再试；不要连续重试同一调用，先把已获得的输出处理完。"

// tokenBucket is a process-wide limiter for external tool runs. Zero rate means
// unlimited. now is injectable so tests can drive a fake clock.
type tokenBucket struct {
	mu     sync.Mutex
	rate   int
	window time.Duration
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newTokenBucket(rate int, now func() time.Time) *tokenBucket {
	if now == nil {
		now = time.Now
	}
	return &tokenBucket{rate: rate, window: time.Minute, tokens: float64(rate), last: now(), now: now}
}

// setRate changes the bucket rate per call (settings read live). A new rate
// refills/clamps the token count so a lowered rate takes effect immediately and
// a raised rate doesn't hand out a burst of stale credit.
func (b *tokenBucket) setRate(rate int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rate == b.rate {
		return
	}
	b.rate = rate
	b.tokens = float64(rate)
	if b.tokens < 0 {
		b.tokens = 0
	}
	b.last = b.now()
}

// take consumes one token. ok=false carries the seconds to wait.
func (b *tokenBucket) take() (ok bool, waitSeconds, rate int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rate <= 0 {
		return true, 0, 0
	}
	now := b.now()
	if el := now.Sub(b.last); el > 0 {
		b.tokens += el.Seconds() * float64(b.rate) / b.window.Seconds()
		if b.tokens > float64(b.rate) {
			b.tokens = float64(b.rate)
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0, b.rate
	}
	need := (1 - b.tokens) * b.window.Seconds() / float64(b.rate)
	wait := int(need)
	if float64(wait) < need {
		wait++
	}
	if wait < 1 {
		wait = 1
	}
	return false, wait, b.rate
}

// toolRateLimiter is the single process-wide bucket shared by every worker.
type toolRateLimiter struct {
	bucket *tokenBucket
}

func newToolRateLimiter() *toolRateLimiter {
	return &toolRateLimiter{bucket: newTokenBucket(0, nil)}
}

// allow consumes one token at the current rate. rate is read per call so a
// settings change applies to the next tool call.
func (l *toolRateLimiter) allow(rate int) (bool, int) {
	if rate <= 0 {
		return true, 0
	}
	l.bucket.setRate(rate)
	ok, wait, _ := l.bucket.take()
	return ok, wait
}

// defaultToolRateLimiter is used when a caller doesn't inject one.
var defaultToolRateLimiter = newToolRateLimiter()
