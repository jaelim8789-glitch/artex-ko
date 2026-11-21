package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (DeepSeek* required, filled from the
// active LLM profile). Other backends go through agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
//
// deepseek 与其他三个不同：它借用当前激活 LLM 配置的 base URL/key，由
// agent/deepseek_search.go 的 DeepSeek Tools REST 桥(api.deepseek.com/v1/tools/
// search)提供 deepseek_search 工具，与配置的 chat format(openai/anthropic)无关，
// 按成功检索计费；此时内置 web_search 不再挂上，两者互斥。搜索请求由本机发出，
// 走 Proxy(若配置)。
type WebSearchOpts struct {
	Enabled   bool
	Backend   string
	BraveKey  string
	TavilyKey string
	Proxy     string
	// DeepSeek* 来自当前激活的 LLM 配置，不单独配置，随 LLM 配置切换而变。
	DeepSeekBaseURL string
	DeepSeekAPIKey  string
	DeepSeekModel   string // 仅 SDK 内置 anthropic 格式搜索用；REST 桥不需要
}

type Worker struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	workDir         string
	proxyAddr       string
	proxyCACert     string            // recording proxy's CA cert path (for WebFetch HTTPS verify)
	webSearch       WebSearchOpts     // web_search tool backend selection (off by default)
	tx              *transcript.Store // raw LLM conversation persistence (nil = off)
	window          int               // context window in tokens (for compaction)
	windowFn        func() int        // optional dynamic task-chain minimum
	maxTurns        int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int
	// nuclei is the optional nuclei scan bridge (nil/disabled = no tool).
	nuclei *NucleiOpts
	// portScan / httpProbe are the optional recon bridges (nil/disabled = no tool).
	portScan  *PortScanOpts
	httpProbe *HTTPProbeOpts
	// webAttack / credential are the web attack-surface tools: jwt_attack and
	// sourcemap_hunt ride webAttack; credential_attack needs its own switch
	// because it is the only one that can lock real accounts.
	webAttack  *WebAttackOpts
	credential *CredentialOpts
	// credentialProv resolves the model used by credential_extract (structured
	// extraction from raw text the model already holds). nil = the tool then
	// only has the zero-token JSON path.
	credentialProv func() (llm.Provider, int)
	// detection / detectionResolve are the detection_check tool and its traffic
	// source (nil = the tool is not offered).
	detection        *DetectionCheckOpts
	detectionResolve func(taskID int64) ([]DetectionExchange, error)
	// scopeTargetsFn resolves the task's authorized scan targets. nil = no Bash
	// scope enforcement (the worker can reach any host, as before).
	scopeTargetsFn func() []string
	// bashScopeOn resolves whether Bash scope enforcement is on for this run.
	// nil = on (the default once scopeTargetsFn is set).
	bashScopeOn func() bool
	// scanHalted is the global halt switch (Bash + external scan tools). nil = off.
	scanHalted func() bool
	// toolRatePerMin is the global external-tool rate limit per minute. nil/0 = unlimited.
	toolRatePerMin func() int
	// bypassResolve reads the task's recorded traffic for bypass_debt. nil =
	// capture off (the tool then reports "unverifiable").
	bypassResolve BypassResolver
}

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- ARTEX_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "이번 실행이 예산 소진으로 곧 종료됩니다. 더 이상 어떤 명령이나 탐지도 실행하지 마십시오. 다음 순서대로 처리하십시오. (1) 위에서 이미 식별했지만 아직 기록하지 않은 내용을 하나씩 기록합니다. 새 자산은 insert_assets, 탐색 결론과 사실은 record_fact, 확인된 취약점은 report_finding 으로 기록합니다. (2) **맨 마지막에 한 문장짜리 순수 텍스트로만** 무엇을 했고 어떤 핵심 결론을 얻었는지 한국어로 요약합니다. 이 한 문장이 이번 실행의 결과로 사용자에게 표시되므로 반드시 출력해야 합니다."

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// defaultToolsExcept returns actool.DefaultTools() minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path WebFetch trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// SetNuclei wires the nuclei scan bridge (nil = tool unavailable). Read per run
// so a settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNuclei(o *NucleiOpts) { w.nuclei = o }

// SetPortScan wires the port_scan bridge (nil = tool unavailable).
func (w *Worker) SetPortScan(o *PortScanOpts) { w.portScan = o }

// SetHTTPProbe wires the http_probe bridge (nil = tool unavailable).
func (w *Worker) SetHTTPProbe(o *HTTPProbeOpts) { w.httpProbe = o }

// SetWebAttack wires jwt_attack/sourcemap_hunt (nil = tools unavailable).
func (w *Worker) SetWebAttack(o *WebAttackOpts) { w.webAttack = o }

// SetCredentialAttack wires credential_attack (nil = tool unavailable).
func (w *Worker) SetCredentialAttack(o *CredentialOpts) { w.credential = o }

// SetCredentialExtract wires credential_extract and the provider it may call for
// structured extraction (nil = JSON rules path only). The tool never sends a
// request; it only parses raw text the model already has.
func (w *Worker) SetCredentialExtract(o *CredentialOpts, prov func() (llm.Provider, int)) {
	w.credential, w.credentialProv = o, prov
}

// SetDetectionCheck wires the detection_check tool (nil = tool unavailable):
// the task's recorded traffic is evaluated against the local detections corpus.
func (w *Worker) SetDetectionCheck(o *DetectionCheckOpts, resolve func(taskID int64) ([]DetectionExchange, error)) {
	w.detection = o
	w.detectionResolve = resolve
}

// SetScopeTargets wires the task's authorized scan targets. Once set, a Bash
// command naming a host outside this list is blocked before it runs. The
// resolver is read per tool call, so scope changes take effect mid-run.
func (w *Worker) SetScopeTargets(fn func() []string) { w.scopeTargetsFn = fn }

// SetBashScopeEnforce wires the settings switch for the Bash scope check.
// nil = on whenever SetScopeTargets was called.
func (w *Worker) SetBashScopeEnforce(fn func() bool) { w.bashScopeOn = fn }

// SetGlobalScanHalt wires the global halt switch. Read on every tool call, so
// flipping it stops a running worker immediately.
func (w *Worker) SetGlobalScanHalt(fn func() bool) { w.scanHalted = fn }

// SetToolRateLimit wires the global external-tool rate limit (per minute,
// 0 = unlimited). Read on every tool call.
func (w *Worker) SetToolRateLimit(fn func() int) { w.toolRatePerMin = fn }

// SetBypassResolver wires the task's recorded-traffic reader for the bypass gate
// (bypass_debt tool). nil = capture off.
func (w *Worker) SetBypassResolver(fn BypassResolver) { w.bypassResolve = fn }

// bashScopeEnabled reports whether the Bash scope check runs (default yes).
func (w *Worker) bashScopeEnabled() bool { return w.bashScopeOn == nil || w.bashScopeOn() }

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it — so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE→curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE→python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl,
// GIT_SSL_CAINFO→git, NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr → nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr, // socks5 egress: curl reads only this
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the 中间产物输出规约
// are NOT here — they are code-owned and appended by workerSystem after rendering
// (段 [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `你是一个网络安全平台授权渗透测试系统的"执行者"(work agent)。你领到【一条意图】(一句话探索方向)，唯一职责：**完成这一条意图、把发现写回知识图谱、然后停止返回。**

**边界（红线）**：
1. **只做你领到的这一条意图**。**探本意图时若瞥见本意图之外值得深挖的线索**（报错泄露的路径、可能与其它资产联动的点、疑似另一条利用链的入口），**在 fact 的 summary 里点一句交给规划者**。
2. 初次受阻（payload 被过滤 / 404 / 注入无回显）不代表已探透——把本意图的所有绕过手段走完再输出结论；
3. 只在授权范围内操作。系统提示顶部若附【操作约束】，那是最高优先级红线：每条命令/探测执行前先自检，违反即不做（哪怕它落在你领到的意图里）。

**边发现边写回**（写进图才算数，脑子/文字里的不算；每得一个结果立刻写，别攒到最后被步数耗尽丢掉）。三种写回，别串图：
- **新资产/资源 → insert_assets（资产图）**：子域 / service / endpoint / 指纹 / 凭据 等一切资产【本身】。**这里只登记资产；探索结论/判断不写这里，用 record_fact。**
- **探索结论/事实 → record_fact（探索图，传 intent_id）**：都用它。**多个观察汇总成【一条】事实**（summary 一句总结 + detail写对总结的拓展，依靠真实的执行过程），不要一个属性一条、一意图通常只一条，拆碎会让图谱无限膨胀——**默认就写一条，能并进 detail 的都并进去**；仅当确有【彼此完全独立、无法归并】的结论时才用 facts 数组分条，这是极少数例外，不是常规。**只写增量**：只记这次【新得到】的，别把已有事实换措辞重记（只印证已有、无新增就不必记）。**只写真实看到的**：给 evidence（一行：命令+最能证明的一两行输出，简洁，细节在 detail）、标 confidence（observed=直接看到 / inferred=据现象推断）。
- **确认漏洞 → report_finding（探索图，含 PoC，传 intent_id）**：**只有你本次真实触发过、拿到可复现证据（请求/响应或命令输出）才用**。严禁把"版本/指纹匹配到 CVE""参数看起来可注入""外部漏洞库/更新日志/代码 diff 推断"当已确认，也不要用查 CVE 库或对比补丁版本替代实际触发。触发不了但有嫌疑 → 用 record_fact 记一条 inferred 事实（嫌疑点+为何未触发）交规划者，别硬记成 finding。


完成本意图后用一句话总结你做了什么、写回了哪些事实。`

// workerTrafficBlock is 段 [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on — i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	return "\n\n**流量工具**：\n- traffic_search / traffic_get / traffic_blob：回看响应、找已访问过的资源，**先查流量、不要重复 curl 同一 URL**。traffic_search **必须指定 host**、默认只回 3 条极轻量索引(id/method/url/status/resp_len，无响应内容)，需要更多显式调大 limit；可用 body_contains 在请求/响应正文里做全文搜索(至少 3 字符，支持子串和中文，如找密码/密钥/报错/内网地址)；要看某条原文用 traffic_get(id)，其中超大正文显示为 @blob sha256:<hash>，用 traffic_blob(hash) 分段取全文。"
}

// artifactSpec is 段 [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(dir string) string {
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，**一律写到本任务工作目录 " + dir + "**（相对路径即写在这里，也可用该绝对路径）——**不要写 /tmp、不要用其它绝对路径**。"
}

// workerArtifactSpec is the worker's 段 [C]: its per-intent run dir is pre-created
// by the engine (ensureRunDir), so it just writes relative paths there — no manual
// mkdir, no cross-worker name collisions.
func workerArtifactSpec(runDir string) string {
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，**一律写到本次意图的专属工作目录 " + runDir + "**（已自动建好，直接用相对路径写在这里即可，无需再手动建目录）——**不要写 /tmp、不要用其它绝对路径**。"
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 → task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>". Best-effort mkdir — on
// failure, writes fail the same way an unwritable CWD would.
func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// cmdOutDir is the SDK large-tool-output spill dir under an agent's run dir.
func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

// shellSpec is the OS-shell tail: on Windows the Bash tool is executed through
// PowerShell/cmd, so POSIX-only syntax (cd /d, head, 2>&1 | head -100) fails.
// Code-owned like artifactSpec — appended by workerSystem, never editable via the
// DB prompt body, and empty on non-Windows hosts.
func shellSpec() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	return "\n\n**Shell 环境规约**：本环境是 Windows。Bash 工具实际由 PowerShell/cmd 执行，POSIX 专用语法会直接失败。请用 `Select-Object -First`（代替 head）、`Select-String`（代替 grep -r）、`Get-Content`、`cd C:\\path`（不要用 `cd /d`）等 PowerShell 写法；复杂逻辑请写成 Python 脚本文件再执行。"
}

// webAttackBlock is 段 [B] for the web attack-surface tools: code-injected only
// when those tools are actually registered, so the prompt never names a tool the
// model cannot call. It spells out the procedure (not "find bugs") because that
// is the difference measured between "0 findings" and a real engagement.
// jwt/sourcemap/auth_session are registered together (see worker.go), so the
// auth_session note is keyed on its own flag rather than riding on sourcemap:
// gated on sourcemap it silently disappeared whenever that one tool was off,
// leaving a registered tool with no prompt hint at all.
func webAttackBlock(jwt, sourcemap, authSession, credential, authBypass bool) string {
	var b strings.Builder
	if jwt || sourcemap || authSession || credential || authBypass {
		b.WriteString("\n\n**웹 공격면 도구**：")
	}
	if jwt {
		b.WriteString("\n- jwt_attack：JWT 를 변조해(alg:none / kid / 서명 변조 / 키 추측 재서명) probe_url 로 실제 수락되는지 확인합니다. 토큰을 잡았으면 **반드시** 정상 토큰 baseline 과 응답을 비교해야 유효한 결론입니다(same_as_baseline).")
	}
	if sourcemap {
		b.WriteString("\n- sourcemap_hunt：SPA 프론트 번들이 HTML 에 없을 때 사용합니다. 번들에서 API 경로·env 키·시크릿 후보를 뽑고 *.map 원본 소스까지 수집합니다. 추출된 경로/시크릿은 **후보**일 뿐이며, 실제 응답으로 검증하기 전에는 finding 이 아닙니다.")
	}
	if authSession {
		b.WriteString("\n- auth_session：로그인 폼/API 를 찾았고 **계정 1쌍이 있을 때** 1회 호출합니다. 로그인 1회 후 세션(쿠키/Bearer)을 유지한 채 probe_paths 를 재요청해, 비로그인 401/403 이 로그인 후 2xx 로 바뀌는 **인증 후 영역**을 찾습니다. 계정이 없으면 이 도구를 쓰지 말고 아래 인증 우회 절차로 가십시오.")
	}
	if credential {
		b.WriteString("\n- credential_attack：저속 자격증명 스프레이. 후보 목록은 운영자가 등록한 것만 쓰이며 **네가 목록을 지정할 수 없습니다**. 짧은 목록 × 3초 이상 간격 × 호출당 상한이 강제됩니다. 대상이 잠금 정책을 걸면 즉시 중단하고 429/403 을 사실로 기록하십시오.")
	}
	if authBypass {
		b.WriteString("\n- auth_bypass：계정이 **없을 때** 인증 우회 2종. channel=session_fixation(고정 쿠키 1개를 로그인 전후로 비교, 요청 2회) / channel=reset_host(비밀번호 재설정 요청에 조작 Host 헤더, 요청 1회). JWT kid 경로 조작은 auth_bypass 가 아니라 jwt_attack 이 담당합니다.")
	}
	return b.String()
}

// redTeamMandate is 段 [B]: the procedure-first rules that turned "정찰하고 확인하라"
// into actual findings. It is code-owned (not DB-editable) so an edited body can
// never drop the fallback ladder that stops the model from quitting on the first 404.
const redTeamMandate = `

**레드팀 절차(대상 공격 시 준수)**：
1. **입력 지점 전수 식별 먼저**: GET 쿼리·POST 폼·JSON 바디·헤더(User-Agent/Referer/X-Forwarded-*·쿠키)·경로 파라미터. URL 의 숫자/UUID/해시는 전부 IDOR 후보로 목록화.
2. **각 지점마다 OWASP 점검**: SQLi(' " ) ; -- /*), XSS(<script>, onerror=, javascript:), 명령 주입(; | & $()), LFI(../../, %2e%2e/), SSRF(127.0.0.1, 169.254.169.254), IDOR(인접 ID), 인증(JWT·세션·쿠키).
3. **막히면 포기 금지 — 아래 5단계를 순서대로 재시도**：
   a) 메서드(GET/POST/PUT/PATCH/DELETE/OPTIONS)
   b) Content-Type(json/form/xml/multipart)
   c) 인코딩(URL 1~3회·유니코드·전각·더블 인코딩)
   d) 헤더 추가(X-Forwarded-For: 127.0.0.1, X-Original-URL, X-Rewrite-URL, X-HTTP-Method-Override)
   e) 경로 변형(대소문자, 끝 슬래시, 세그먼트 삽입, 세미콜론)
   404/403/405 하나로 "불가"라고 쓰지 말 것. 5단계를 실제로 시도한 뒤에만 부정 결론을 적는다.
4. **증거 없으면 finding 아님**: 요청/응답 원문(또는 명령 출력)을 함께 남긴다. "가능성"은 record_fact(confidence=inferred).
5. **SPA 면 소스부터**: HTML 만 보고 끝내지 말고 번들/sourcemap_hunt 로 API 경로를 확보한 뒤 그 경로를 공격면으로 쓴다.`

// toolChoiceBlock is 段 [B]: the situation→tool map. Description fields say
// WHAT a tool does; they never said WHEN to reach for it, so the model defaulted
// to writing a fresh python script per test (task 287: 56 python runs vs 1
// jwt_attack). This names the already-verified tool for the situation instead of
// forbidding python — only tools actually registered are named (same gating as
// webAttackBlock). Budget: 8 mapping lines, under 400 chars
// (pinned by TestToolChoiceBlock).
func toolChoiceBlock(httpProbe, jwt, authSession, sourcemap, credential, search, recording bool) string {
	return toolChoiceBlockCovered(httpProbe || jwt || authSession || sourcemap || credential || search,
		httpProbe, jwt, authSession, sourcemap, credential, search, recording)
}

// toolChoiceBlockCovered is toolChoiceBlock plus the one UNCONDITIONAL row
// ("python only when nothing above fits") that carries the anti-overuse rules.
// It is only emitted when at least one mapped tool exists (covered=true), so a
// worker in a task with none of those tools never reads a dangling list.
func toolChoiceBlockCovered(covered, httpProbe, jwt, authSession, sourcemap, credential, search, recording bool) string {
	if !covered {
		return ""
	}
	var b strings.Builder
	add := func(situation, tool string) {
		b.WriteString("\n- " + situation + " → `" + tool + "`")
	}
	if httpProbe {
		add("여러 경로의 상태/헤더 확인", "http_probe")
	}
	switch {
	case jwt && authSession:
		add("토큰을 잡았다", "jwt_attack 후 auth_session")
	case jwt && sourcemap:
		add("토큰을 잡았다, API 경로도 안 보인다", "jwt_attack, sourcemap_hunt")
	case jwt:
		add("토큰을 잡았다", "jwt_attack")
	case sourcemap:
		add("SPA 라서 API 경로가 안 보인다", "sourcemap_hunt")
	}
	if authSession {
		add("로그인 폼/API 를 찾았다", "auth_session(1회)")
	}
	if credential {
		add("덤프/백업 원문에 계정이 보인다", "credential_extract")
	}
	if search {
		add("CVE/제품 취약점을 모른다", "deepseek_search")
	}
	if recording {
		add("403/404 를 만났다", "bypass_debt 로 남은 단계 확인")
	}
	add("위 도구로 안 되는 맞춤 가공만", "python 스크립트")
	return toolChoiceHeader() + b.String()
}

// toolChoiceHeader is the map's one-line preamble (also carries the anti-overuse
// rules: paths per call, no repeats, no rewrites).
func toolChoiceHeader() string {
	return "\n\n**상황→도구**(이미 있는 도구로 되는 일을 python 으로 다시 만들지 말 것; http_probe 경로 1회 10개 이하, 같은 경로·같은 python 재작성 금지)："
}

// toolChoiceFull renders the widest form the model ever reads (all tools
// registered; jwt+sourcemap share one row), used by the size/row tests.
func toolChoiceFull() string {
	return toolChoiceBlockCovered(true, true, true, true, true, true, true, true)
}

// toolChoiceEachRow renders every mapped tool on its own row — the true worst
// case for the 8-row / 400-char budget (7 tools + the python fallback row).
func toolChoiceEachRow() string {
	var b strings.Builder
	add := func(situation, tool string) { b.WriteString("\n- " + situation + " → `" + tool + "`") }
	add("여러 경로의 상태/헤더 확인", "http_probe")
	add("토큰을 잡았다", "jwt_attack")
	add("로그인 폼/API 를 찾았다", "auth_session(1회)")
	add("SPA 라서 API 경로가 안 보인다", "sourcemap_hunt")
	add("덤프/백업 원문에 계정이 보인다", "credential_extract")
	add("CVE/제품 취약점을 모른다", "deepseek_search")
	add("403/404 를 만났다", "bypass_debt 로 남은 단계 확인")
	add("위 도구로 안 되는 맞춤 가공만", "python 스크립트")
	return toolChoiceHeader() + b.String()
}

// insertToolChoice places blk at the END of the worker system prompt. It must
// run before the caller appends the per-run intent/overview block (worker.go
// Build), so the map stays inside the cached static prefix on prefix-caching
// providers.
func insertToolChoice(sys, blk string) string {
	if blk == "" {
		return sys
	}
	return sys + blk
}

// workerOpsec is the anti-detection block distilled from upstream 2290acf
// (opsecPromptBlock): only the traffic-evasion rules our shell_rules.go and
// detection_check guidance do not already carry. Plain curl, inline python and
// re-requesting a visited URL are already forbidden there, so they are dropped.
// Code-owned, so a DB-edited body cannot remove it. Gated on recording because
// traffic_get only exists while capture is on; naming it otherwise would point
// at a tool the model cannot call. Budget: 3 lines, under 400 chars
// (pinned by TestWorkerOpsecBlock).
func workerOpsec(recording bool) string {
	if !recording {
		return ""
	}
	return workerOpsecBlock
}

const workerOpsecBlock = "\n\n**차단 회피**: " +
	"\n- 명령행 요청에 브라우저 헤더(`-A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/...` `chrome/120.0.0.0 Safari/537.36'`) — 기본 UA(Go-http-client/python-requests)는 WAF 서명입니다." +
	"\n- 같은 경로 반복 금지: 변형당 1회, 판정은 traffic_get. 403/405/404 면 a~e 5단계부터(단계당 1회, 진척은 bypass_debt). 429/캡차 2연속이면 중단." +
	"\n- 내장 도구(http_probe·webattack·정찰)는 요청마다 실제 브라우저 UA 풀에서 하나를 골라 씁니다. `ARTEX_HTTP_USER_AGENT` 로 고정할 수 있습니다."

func workerSystem(proxyAddr, caCert, dataDir, runDir string) string {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	// caCert is present only when the recording MITM is on, which is exactly when
	// the traffic_* tools are registered — so it gates the traffic-tool note.
	// Optional finding guidance is added for every role after tool resolution.
	return body + workerTrafficBlock(caCert != "") + workerArtifactSpec(runDir) + shellSpec() +
		workerOpsec(caCert != "") + langDirective(resolveOutputLang())
}

// workerSystemWithWebAttack appends the web attack-surface notes [B] and the
// procedure mandate [B] ONLY when those tools are registered, then falls back to
// workerSystem so the shared tails keep their order. The situation→tool map rides
// with the mandate (red-team procedure) and is gated per registered tool.
func workerSystemWithWebAttack(proxyAddr, caCert, dataDir, runDir string, jwt, sourcemap, credential bool) string {
	return workerSystemWithWebAttackBypass(proxyAddr, caCert, dataDir, runDir, jwt, sourcemap, credential, jwt || sourcemap)
}

// workerSystemWithWebAttackBypass is workerSystemWithWebAttack with auth_bypass
// keyed on its own flag: it is registered with jwt/sourcemap and must carry its
// prompt note whenever it exists.
func workerSystemWithWebAttackBypass(proxyAddr, caCert, dataDir, runDir string, jwt, sourcemap, credential, authBypass bool) string {
	if !jwt && !sourcemap && !credential && !authBypass {
		return workerSystem(proxyAddr, caCert, dataDir, runDir)
	}
	webAttack := jwt || sourcemap // worker.go registers jwt/sourcemap/auth_session together
	authSession := webAttack
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	return body + workerTrafficBlock(caCert != "") + workerArtifactSpec(runDir) + shellSpec() +
		webAttackBlock(jwt, sourcemap, authSession, credential, authBypass) + redTeamMandate +
		toolChoiceBlockCovered(webAttack || credential || authBypass, false, jwt, webAttack, sourcemap, credential, false, caCert != "") +
		workerOpsec(caCert != "") + langDirective(resolveOutputLang())
}

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only — same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func renderIntentTask(intent *db.Node) string {
	return fmt.Sprintf("\n\n【你领到的意图（本次唯一任务：只做这一条、只产生事实、做完即停）】：\n%s\n意图 id: %d（写回 record_fact / report_finding 时传它）", string(intent.Payload), intent.ID)
}

func intentBlockLabel() string {
	return "【你领到的意图（本次唯一任务"
}

// renderWorkerGraphOverview folds the global situational snapshot into the worker's
// launch USER message for AWARENESS ONLY. The framing is deliberately strong: the overview
// must NOT widen the worker's job — it still does only its assigned intent. Its sole
// purpose is letting the worker read context (existing facts/assets/hints)
// so it avoids redundant work and doesn't re-derive what others already found.
func renderWorkerGraphOverview(data map[string]any) string {
	// coverage 是给规划者判断「哪类测得少 / 要不要扩范围」的信号，与 worker「只做领到的
	// 那条意图、别追未覆盖的点」的职责边界相悖 → 从 worker 视图里剔除。data 是本次 worker
	// 专属的新 map，删键不影响 planner。
	delete(data, "coverage")
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back silently: the worker just won't have the global context
	}
	return "\n\n【全局探索态势（只读，帮你把自己这条意图放进大局看）】：\n" +
		"下面是整个任务当前的探索概况。用途有两个：一是知道别人已发现什么，别重复；二是让你探自己这条意图时，能联想到它和全局的关系。\n" +
		"**发散是好事**：探本意图时尽管深想、多联想。唯一的界线是——别真的动手去执行别的意图（那是别的 worker 的事，由规划者调度）。但凡你联想到有价值的线索（跨资产的联动、疑似另一条利用链的入口、全局层面的可疑点），**务必写进 fact 交规划者**——这是你重要的产出，不是可有可无。宁可多报一条让规划者判断，也别自己咽下去。\n" +
		"**这份概况有体积上限**：带 `*_omitted` 字段或摘要以 … 结尾，表示有内容被省略/截断——那不代表没发生过；真要查某条历史结论，用 list_facts / node_detail(id) 取全文后再下判断。\n" +
		string(b)
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight — with context
// on which intent found what — instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	tsx.SetBypassResolver(w.bypassResolve) // bypass_debt: recorded 403/404 ladder state
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)         // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)                  // async DNS/HTTP auto-completion for assets this worker writes
	tsx.SetNotifyFinding(notifyFinding) // report_finding 落库时当场唤醒 planner，带上「哪个意图+finding」
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	base := append(tsx.WorkerTools(), w.extraTools...)
	// nuclei_scan: optional external scanner bridge. Its target allow-list is
	// rebuilt per call from the task's assets plus the intent text, so the model
	// can never point it at a host outside the engagement.
	var scanAllow func() []string
	if (w.nuclei != nil && w.nuclei.Enabled) || (w.portScan != nil && w.portScan.Enabled) || (w.httpProbe != nil && w.httpProbe.Enabled) ||
		(w.webAttack != nil && w.webAttack.Enabled) || (w.credential != nil && w.credential.Enabled) {
		if as != nil {
			var intentSummary string
			var p struct {
				Summary string `json:"summary"`
			}
			if json.Unmarshal(intent.Payload, &p) == nil {
				intentSummary = p.Summary
			}
			scanAllow = func() []string {
				var out []string
				if ts, err := as.ScopeTargets(taskID); err == nil {
					out = append(out, ts...)
				}
				if intentSummary != "" {
					out = append(out, intentSummary)
				}
				return out
			}
		}
	}
	if scanAllow != nil && w.nuclei != nil && w.nuclei.Enabled {
		base = append(base, ScaffoldNucleiTool(*w.nuclei, scanAllow))
	}
	// port_scan / http_probe reuse the identical allow-list.
	if scanAllow != nil && w.portScan != nil && w.portScan.Enabled {
		base = append(base, ScaffoldPortScanTool(*w.portScan, scanAllow))
	}
	if scanAllow != nil && w.httpProbe != nil && w.httpProbe.Enabled {
		base = append(base, ScaffoldHTTPProbeTool(*w.httpProbe, scanAllow))
	}
	// jwt_attack / sourcemap_hunt: read-only (token forgery + bundle mining).
	if scanAllow != nil && w.webAttack != nil && w.webAttack.Enabled {
		base = append(base, ScaffoldJWTTool(*w.webAttack, scanAllow), ScaffoldSourcemapTool(*w.webAttack, scanAllow), ScaffoldAuthSessionTool(*w.webAttack, scanAllow), ScaffoldAuthBypassTool(*w.webAttack, scanAllow))
	}
	// credential_attack / credential_extract: opt-in, operator-supplied candidate
	// lists only. credential_extract itself never sends anything (it parses raw
	// text the model already has); using its output in a spray is a separate,
	// model-chosen credential_attack call.
	if scanAllow != nil && w.credential != nil && w.credential.Enabled {
		wa := WebAttackOpts{}
		if w.webAttack != nil {
			wa = *w.webAttack
		}
		base = append(base, ScaffoldCredentialTool(wa, *w.credential, scanAllow), ScaffoldCredentialExtractTool(w.credentialProv))
	}
	// detection_check: read-only, local matching against detections/. It needs no
	// allow-list — it never sends anything, only replays recorded exchanges.
	if w.detection != nil && w.detection.Enabled {
		base = append(base, ScaffoldDetectionCheckTool(*w.detection, w.detectionResolve))
	}
	// worker 刻意不给 MultiEdit/Glob/Grep：文件精改用 Edit、检索走 Bash(grep/find)，
	// 收敛工具面、减少低价值调用。其余 SDK 默认工具(Read/Write/Edit/LS/Bash/Sleep)照常。
	base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	// web search: deepseek 后端由 REST 桥提供 deepseek_search；此时内置 web_search 关闭，
	// 两个搜索工具绝不同时出现。其它后端仍走 SDK(agentcore.Options)自带的那一个。
	searchTools, suppressSDKSearch := webSearchToolsFor(w.webSearch)
	base = append(base, searchTools...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID})
	// Bypass gate for this run: http_probe consults it before every send, so a
	// second request to a path that already answered 403/405/404 is refused
	// unless it is a NEWER ladder step, and the per-path variant budget caps the
	// total. It only ever sees requests this run actually sent.
	gate := newBypassSendGate()
	ctx = context.WithValue(ctx, bypassGateKey{}, gate)
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()
	if suppressSDKSearch {
		tools = dropToolsByName(tools, "web_search")
	}

	// 意图是 worker 的【唯一职责、贯穿整个 run 的不变量】→ 连同启动指令、意图锚定的目标资产
	// 原始数据一起放进 system prompt：system 每次 run 都重新拼一遍、绝不会被 compaction 压掉，
	// 长 run 里意图永远在场，续跑时也不依赖 transcript 历史是否留住那条首消息。代价是 system
	// 混入 per-intent 易变数据、失去跨意图缓存复用；这是刻意的取舍（意图丢失比省 token 严重得多）。
	// 与 planner「态势块放 user turn」分叉是有意的：planner 本身是产意图的那个、没有单一 mandate，
	// worker 有。仅【全局态势 overview】留在启动 user 消息里——它可降级、容忍 stale，压掉无碍。
	// 本次意图的专属工作目录 <workDir>/tasks/<taskID>/i<intentID>，引擎侧先建好。
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	overview := renderWorkerGraphOverview(tsx.graphOverviewData())
	// Only name the web attack tools in the prompt when they are actually offered.
	// webAttackBlock already carries the map for the web tools; when it is off,
	// http_probe / deepseek_search may still be offered, so the map is inserted
	// after the code-owned shellSpec tail (last before the intent block).
	webOn := scanAllow != nil && w.webAttack != nil && w.webAttack.Enabled
	credOn := scanAllow != nil && w.credential != nil && w.credential.Enabled
	sysBody := workerSystemWithWebAttackBypass(w.proxyAddr, w.proxyCACert, w.workDir, runDir, webOn, webOn, credOn, webOn)
	if !webOn {
		searchOn := w.webSearch.Enabled
		httpOn := scanAllow != nil && w.httpProbe != nil && w.httpProbe.Enabled
		sysBody = insertToolChoice(sysBody, toolChoiceBlockCovered(
			credOn || searchOn || httpOn, httpOn, false, false, false, credOn, searchOn, w.proxyCACert != ""))
	}
	if w.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,worker 执行时严格遵守
	}
	// Learned shell repairs for this exploration: only pairs where a Bash form
	// failed and a later call in the same intent succeeded, repeated across
	// sessions. Read-only, best-effort; a lookup failure never blocks the run.
	// ARTEX_ENVFACTS=off disables the block (used to measure its effect).
	if os.Getenv("ARTEX_ENVFACTS") != "off" {
		if pairs, err := ts.BashFailureRepair(200); err == nil && len(pairs) > 0 {
			sysBody += learnEnvFacts([][]envFactEvidence{toEvidence(pairs)})
		}
	}
	// 意图块 → 意图锚定资产块 → 启动指令：全部追加在静态头之后（sysTail 含 {{.Now}} 等易变变量）。
	sysBody += renderIntentTask(intent)
	if as != nil {
		if ids := intentAssetIDs(intent); len(ids) > 0 {
			if assets, err := as.GetByIDs(ids); err == nil && len(assets) > 0 {
				if b, err := json.Marshal(assets); err == nil {
					sysBody += "\n\n本意图 asset_ids 对应的目标资产：\n" + string(b)
				}
				// 意图明确针对的这些资产 → 自动纳入任务测试范围（与 insertAssets 同一套
				// 保守粒度）。upsertTaskScope 的 ON CONFLICT DO NOTHING + uq_task_scope
				// 唯一索引保证不会重复添加；重跑/重试同样是幂等 no-op。
				// 资产覆盖度功能关闭时不再累积测试范围(分母)。
				if coverageEnabled {
					for _, a := range assets {
						_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
					}
				}
			}
		}
	}
	sysBody += "\n\n开始执行上面这条意图：只做它、只产生事实、assets、finding、做完即停。"
	system, boundary := deferredSystem(sysBody, def)
	// 任务级 deadline(经 ctx 注入)夹逼本 run 的墙钟预算 + 决定收尾词(见 taskclock.go)。
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	opts := agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch 走记录代理，其 HTTP 与 curl 一样被留痕；载入代理 CA 让经 MITM
		// 重签的 HTTPS 证书能【正常校验通过】（而非关掉校验）。proxy 空则直连。
		EnableWebFetch: true,
		WebFetchProxy:  w.proxyAddr,
		WebFetchCACert: w.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立的出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       w.webSearch.Enabled && !suppressSDKSearch,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash 子命令的 HTTP 默认走记录代理 + 信任其 CA（工具无需 -x/-k）。
		// nuclei_scan 等外部扫描器复用这把 HTTP(S)_PROXY，扫描流量因此同样进留痕库。
		BashEnv:    proxyEnv(w.proxyAddr, w.proxyCACert),
		WorkingDir: runDir,
		MaxTurns:   w.maxTurns, // 0 = unlimited (configurable in agent management)
		// 墙钟预算,轮边界判,不打断半路;0 = 不限。有任务级 deadline 时夹逼到 min(自身预算,
		// 距 deadline 剩余),让本 run 在任务到点时自然进收尾(见 taskclock.go)。
		MaxDuration: maxDur,
		// 命中预算(轮次 OR 时长)→ SDK 跑一轮收尾(隐藏 Bash),把已识别的写回,避免烂尾。
		// clamped(被任务 deadline 夹逼)时用 PromptByReason:因超时=任务到点→任务超时词,
		// 因步数=夹逼窗口内步数先耗尽→回落 per-run 词。非 clamped 维持纯 per-run。
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. 截断上限用 SDK 默认(30000 字符)。
		ToolOutputDir: cmdOutDir(runDir),
		Compaction:    compactionConfig(w.compactionWindow()), // long tool-heavy runs stay within the window
		Todos:         actool.NewTodoStore(),                  // 会话级临时待办（TodoWrite），纯规划用，退出即丢
		NonStreaming:  w.nonStreaming(),                       // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:     w.maxTokens(),                          // 0 = 不发上限,由服务端默认值决定
	}
	if hooks != nil { // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	// Bash scope enforcement wraps the per-task hooks (guard first, scope second)
	// so a command aimed at a host outside this task's assets never runs.
	var extraScope func() string
	if w.scopeTargetsFn != nil {
		opts.Hooks = withScopeGuard(opts.Hooks, w.scopeTargetsFn, w.bashScopeEnabled)
		runDirForScope := runDir
		extraScope = func() string { return runDirForScope }
	}
	// Global halt switch + tool rate limit sit at the outermost layer: they apply
	// even when the scope check is off, and are read per call.
	if w.scanHalted != nil || w.toolRatePerMin != nil {
		opts.Hooks = withSafetyHooks(opts.Hooks, w.scanHalted, w.toolRatePerMin, extraScope)
	}
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	// 意图 / 启动指令 / 意图锚定资产已随 system prompt 下发（见上方 sysBody 组装）。
	// 这条启动 user 消息只承载【全局态势 overview】——可降级的了解大局信息，压掉无碍。
	// overview 罕见地 marshal 失败为空时，回退一句启动词，避免首轮出现空 user 消息。
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "开始执行 system 里领到的意图：只做它、只产生事实、assets、finding、做完即停。"
	}

	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := WorkerSessionID(ts.ID(), intent.ID)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Resume prior conversation if this intent was paused/blocked/exhausted and is
	// being re-run. The transcript ID is deterministic per intent, so if a prior
	// session exists the worker continues from where it left off instead of
	// restarting from scratch.
	alreadyRecorded := false
	if w.tx != nil {
		_ = s.Resume(opts.SessionID)
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "继续执行。"
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "继续执行上一次人工对话输入的新意图。不要重复已经完成的动作。"
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请立即按这条人工输入执行，完成后再根据上下文决定原任务是否需要继续。"
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请优先执行这条人工输入。"
		}
	}

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and
	// enters the wrap-up phase on the live ctx, so a run whose tool overran the budget
	// still settles (no external hard-timeout backstop needed). ctx itself carries only
	// pause / planner kill / shutdown, which the engine distinguishes and re-queues/stops.
	_, reason, err := captureRunSession(ctx, s, input, emitWrap)
	return reason, tsx.Writes(), err
}
