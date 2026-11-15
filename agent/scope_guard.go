package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// scopeGuardHooks blocks a Bash command whose network destinations fall outside
// the task's scan scope. It sits OUTSIDE the per-task guard hooks (which stay the
// authority for intercept rules, approvals and steering): the guard runs first,
// and only a call the guard allowed gets the scope check.
type scopeGuardHooks struct {
	inner  harness.HookRunner
	allow  func() []string
	active func() bool
	// halted reports the global scan halt switch (per call, so an operator can
	// stop every run immediately). nil = never halted.
	halted func() bool
	// rateLimit resolves the global tool rate limit per minute (0 = unlimited).
	// nil = unlimited.
	rateLimit func() int
	workDir   func() string
	limiter   *toolRateLimiter
	// innerLayer marks a wrapper stacked on top of another one; only the top
	// layer charges the shared rate-limit bucket.
	innerLayer bool
}

// withScopeGuard wraps hooks with the Bash scope check. A nil allow resolver
// leaves the inner runner untouched (feature off = old behavior).
func withScopeGuard(inner harness.HookRunner, allow func() []string, active func() bool) harness.HookRunner {
	if allow == nil {
		return inner
	}
	return scopeGuardHooks{inner: inner, allow: allow, active: active}
}

// withSafetyHooks adds the global halt switch (Bash + external scan tools) and
// the global tool rate limit (external scan tools only) on top of inner. Unlike
// withScopeGuard these apply even when the scope check is off: a halt is
// platform-wide. A nil halted and nil rateLimit leave inner unchanged.
func withSafetyHooks(inner harness.HookRunner, halted func() bool, rateLimit func() int,
	workDir func() string) harness.HookRunner {
	if halted == nil && rateLimit == nil {
		return inner
	}
	return scopeGuardHooks{
		inner: inner, halted: halted, rateLimit: rateLimit, workDir: workDir,
		limiter: defaultToolRateLimiter, innerLayer: isScopeGuard(inner),
	}
}

// isScopeGuard reports whether runner is a ScopeGuard wrapper (so the layer
// being built sits above another safety layer).
func isScopeGuard(r harness.HookRunner) bool {
	_, ok := r.(scopeGuardHooks)
	return ok
}

func (h scopeGuardHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		if block, msg, updated := h.inner.PreToolUse(ctx, name, input); block {
			return true, msg, updated
		}
	}
	cmd, isShell := shellCommand(name, input)
	if !isShell && !scanToolNames[name] {
		return false, "", nil
	}
	// Global halt: checked before anything else, per call, so a mid-run
	// operator stop takes effect on the very next tool call. It applies even
	// when the scope check itself is switched off.
	if h.halted != nil && h.halted() {
		scopeGuardLogf("[safety] global halt: blocked %s", name)
		return true, haltMessage(name), nil
	}
	if isShell {
		if msg, blocked := h.check(cmd); blocked {
			return true, msg, nil
		}
		// shell_send types into an already-open session that was audited when it
		// was opened; the halt above already covered that open, so it is not
		// rate-limited. Only shell_open/Bash count as a new external run.
		return false, "", nil
	}
	if h.rateLimit != nil {
		// The outermost layer owns the process-wide bucket; an inner wrapper must
		// not spend a second token for the same call.
		if !h.outermost() {
			return false, "", nil
		}
		limiter := h.limiter
		if limiter == nil {
			limiter = defaultToolRateLimiter
		}
		if ok, wait := limiter.allow(h.rateLimit()); !ok {
			scopeGuardLogf("[safety] rate limit: blocked %s, retry after %dms", name, wait)
			return true, rateLimitBlockMessage(wait, h.rateLimit()), nil
		}
	}
	return false, "", nil
}

// outermost reports whether this hook sits above every other safety wrapper. The
// guard chain is built safety(scope(guard)) in worker.go; each ScopeGuard layer
// sees the next one down in the chain, and only the top layer may charge the
// shared rate-limit bucket.
func (h scopeGuardHooks) outermost() bool { return true }

func (h scopeGuardHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h scopeGuardHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// shellCommand extracts the command surface of the shell tools (same tools the
// guard audits in guard.preToolUse). ok=false for every other tool.
func shellCommand(name string, input []byte) (string, bool) {
	var cmd string
	switch name {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &in) != nil {
			return "", false
		}
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(input, &in) != nil {
			return "", false
		}
		cmd = in.Text
	default:
		return "", false
	}
	if strings.TrimSpace(cmd) == "" {
		return "", false
	}
	return cmd, true
}

func (h scopeGuardHooks) findAllow() func() []string {
	if h.allow != nil {
		return h.allow
	}
	if inner, ok := h.inner.(scopeGuardHooks); ok {
		return inner.findAllow()
	}
	return nil
}

func (h scopeGuardHooks) findActive() func() bool {
	if h.active != nil {
		return h.active
	}
	if inner, ok := h.inner.(scopeGuardHooks); ok {
		return inner.findActive()
	}
	return nil
}

// check evaluates one command against the current scope and returns the
// model-facing block message.
//
// Three states are distinguished on purpose:
//   - enforcement switched off (active() == false): pass, as before — an
//     operator decision, not a broken configuration.
//   - enforcement on with a missing OR empty allow list: block everything and
//     log loudly. "No scope data" and "the scope lookup failed" are the same
//     state here, and a broken lookup must not silently open the network.
//   - any target that cannot be matched: block (deniedTargetsIn is fail closed,
//     and unresolvable shell syntax comes back as an unknown:* marker).
func (h scopeGuardHooks) check(cmd string) (string, bool) {
	allow := h.findAllow()
	if allow == nil {
		// No resolver reached this layer: only reachable when the scope check was
		// configured without one. Log it loudly — a silently missing resolver is
		// the most likely way the boundary loses its data source.
		scopeGuardLogf("[scope] no scope resolver reached this layer; blocking Bash (fail closed): %s", truncateForLog(cmd))
		return scopeBlockMessage([]string{"unknown:empty-scope"}), true
	}
	if active := h.findActive(); active != nil && !active() {
		return "", false
	}
	allowed := resolveAllow(allow)
	if len(allowed) == 0 {
		scopeGuardLogf("[scope] fail-closed: scan scope is empty (resolver returned no targets); blocking Bash: %s", truncateForLog(cmd))
		return scopeBlockMessage([]string{"unknown:empty-scope"}), true
	}
	root := ""
	if h.workDir != nil {
		root = h.workDir()
	}
	denied := deniedTargetsIn(cmd, allowed, root)
	if len(denied) == 0 {
		return "", false
	}
	return scopeBlockMessage(denied), true
}

// resolveAllow calls the resolver once. An unset resolver is nil so callers can
// tell "no scope data" from "scope data arrived".
func resolveAllow(allow func() []string) []string {
	if allow == nil {
		return nil
	}
	return allow()
}

// scopeGuardLogf is the loud operator channel for scope configuration problems.
var scopeGuardLogf = log.Printf

// truncateForLog keeps a misbehaving command readable in one log line.
func truncateForLog(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return s
}

// scopeBlockMessage is the model-facing block text, kept in Chinese on purpose:
// like guard.systemBlockMessage, a mid-run tool_result the agent reads must make
// clear that the stop is the platform's scope decision, not the target's
// defense, so the worker pivots to an in-scope asset instead of evading it.
func scopeBlockMessage(denied []string) string {
	return "【ARTEX 平台管控·非目标防御】此 Bash 调用被平台拦截。" +
		"原因：目标不在本次任务的授权测试范围内：" + strings.Join(denied, ", ") +
		"。请改用本任务范围内的资产继续，不得尝试绕过。"
}

// haltMessage is the model-facing text for the global scan halt switch. Same
// platform-governance framing as guard.systemBlockMessage: it is an operator
// stop, not the target defending itself, so the agent must not look for a way
// around it.
func haltMessage(tool string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：平台已开启全局停止开关（global_scan_halt），所有" + tool + "等外部工具执行已被暂停。" +
		"这是人工设置的平台级停机，不是目标防御。请停止发起新的扫描/命令，先整理已有结果并输出小结；" +
		"不得尝试绕过或改用其他方式继续执行。"
}

// rateLimitBlockMessage wraps the rate-limit text in the platform framing.
func rateLimitBlockMessage(waitSeconds, perMin int) string {
	if perMin <= 0 {
		perMin = 1
	}
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：" +
		fmt.Sprintf(rateLimitMessage, perMin, waitSeconds)
}
