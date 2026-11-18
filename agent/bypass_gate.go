package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// Bypass gate (docs/TODO-upgrades.md #2): the 5-step bypass ladder (method /
// content-type / encoding / header / path) used to live only in prompt text.
// This file makes it checkable from what was ACTUALLY recorded and enforces it
// three ways:
//
//   - http_probe: every GET/HEAD the worker sends is tracked; a repeat whose
//     form was already sent to a blocked path is refused (nothing goes on the
//     wire), and once the path's variant budget is spent escalation is refused.
//   - bypass_debt (planner + worker tool): reads the task's recorded traffic and
//     lists blocked paths whose 5-step ladder is still incomplete.
//   - planner prompt: a round with open debt carries a code-owned warning block;
//     the worker prompt instructs the same ladder instead of "stop on 403".
//
// Judgements come from recorded request text (method, path, headers, body keys),
// never from a fact summary, and a path is grouped by its shape (case folded,
// query dropped) because that is how traffic's template groups it. The raw path
// is what the path rung compares.

// bypassStep is one rung of the 5-step ladder. Order is the recommended order.
type bypassStep string

const (
	stepMethod      bypassStep = "method"
	stepContentType bypassStep = "content_type"
	stepEncoding    bypassStep = "encoding"
	stepHeader      bypassStep = "header"
	stepPath        bypassStep = "path"
)

var bypassSteps = []bypassStep{stepMethod, stepContentType, stepEncoding, stepHeader, stepPath}

// bypassRequiredSteps is how many distinct rungs must be tried before a blocked
// path counts as "tested" and the direction may close.
const bypassRequiredSteps = 3

// BypassRequiredSteps is bypassRequiredSteps for callers outside agent (the
// failure-map API reports the same floor it judges by).
const BypassRequiredSteps = bypassRequiredSteps

// bypassVariantBudget caps distinct bypass variants per blocked path. The 5
// steps produce at most 10 variants, so the budget covers two full ladders and
// no more; once spent, escalation is refused (and the debt released).
const bypassVariantBudget = 10

// BypassVariantBudget is bypassVariantBudget for callers outside agent.
const BypassVariantBudget = bypassVariantBudget

// bypassHeaderMarkers are the header names the header rung may be evidenced by.
var bypassHeaderMarkers = []string{
	"x-forwarded-for", "x-original-url", "x-rewrite-url", "x-http-method-override",
	"x-forwarded-host", "x-host", "x-custom-ip-authorization",
}

// bypassContentTypeKeys are form field names that evidence a content-type
// switch (the same data sent as a form instead of JSON).
var bypassContentTypeKeys = []string{"username", "user", "email", "password", "passwd", "pass", "login"}

// bypassRecord is one recorded request reduced to what the ladder check needs.
// Request bodies are not kept (only their top-level keys).
type bypassRecord struct {
	Method string
	// Path is the RAW request path as sent (case preserved): the path rung
	// compares forms, so this must not be folded.
	Path string
	// Group is the shape the record is counted under: case folded, query
	// dropped, "//" and "/./" collapsed — the same grouping traffic templates
	// use. Variants of one resource therefore share a group.
	Group       string
	RawURI      string            // request-target exactly as sent
	Headers     map[string]string // lower-cased name → first value
	BodyKeys    []string          // lower-cased top-level JSON keys, or form fields
	ContentType string
	// FormOnly marks a body sent as a URL-encoded form: a login field name can
	// only evidence the content-type rung when it was NOT sent as JSON.
	FormOnly bool
}

// bypassOutcome pairs a record with the status it received. Records without a
// status (the pre-request snapshot http_probe keeps) carry 0.
type bypassOutcome struct {
	bypassRecord
	Status int
}

// bypassGroupOf is the group a record is counted under.
func bypassGroupOf(r bypassRecord) string {
	if r.Group != "" {
		return r.Group
	}
	return bypassCanonicalPath(r.Path)
}

// bypassCanonicalPath folds a path to its grouping shape. Case IS folded here
// (traffic templates group that way, and a worker that varies case is targeting
// the same resource); the path rung itself still compares raw forms, so a case
// variant counts as a path variant even though it lands in the same group.
// Trailing "/." and "//" are ordinary normalization and carry no signal.
func bypassCanonicalPath(p string) string {
	c := strings.ToLower(p)
	if i := strings.IndexAny(c, "?#"); i >= 0 {
		c = c[:i]
	}
	if len(c) > 1 {
		c = strings.TrimRight(c, "/")
	}
	for strings.Contains(c, "//") {
		c = strings.ReplaceAll(c, "//", "/")
	}
	for strings.Contains(c, "/./") {
		c = strings.ReplaceAll(c, "/./", "/")
	}
	if c == "" {
		c = "/"
	}
	return c
}

// bypassDebt is one blocked path whose ladder is still incomplete (or spent).
type bypassDebt struct {
	Path      string   `json:"path"`            // group the variants were sent to
	Statuses  []int    `json:"statuses"`        // blocking statuses observed on it
	Steps     []string `json:"steps_done"`      // rungs already evidenced
	Missing   []string `json:"steps_missing"`   // rungs still untried
	Variants  int      `json:"bypass_variants"` // distinct path-rung variants seen
	Budget    int      `json:"variant_budget"`  // bypassVariantBudget
	Exhausted bool     `json:"budget_exhausted"`
}

// bypassAssessment is the full ladder verdict for a set of outcomes.
type bypassAssessment struct {
	Debt []bypassDebt
}

// bypassVariantSet is one group's record of what was sent: rungs evidenced, the
// path variants seen and the blocking statuses received.
type bypassVariantSet struct {
	blocked  map[int]bool
	variants map[string]bool
	rungs    map[bypassStep]bool
}

func newBypassVariantSet() *bypassVariantSet {
	return &bypassVariantSet{blocked: map[int]bool{}, variants: map[string]bool{}, rungs: map[bypassStep]bool{}}
}

// note records one outcome against this path. It is the single place both the
// recorded-traffic assessment and the per-run send gate fold state, so the two
// can never disagree about what "a tried step" means.
func (v *bypassVariantSet) note(r bypassRecord, status int) {
	key := bypassGroupOf(r)
	for step := range bypassRungs(r) {
		v.rungs[step] = true
	}
	if key != "" && v.addPathVariant(strings.ToLower(key), r.Path) {
		v.rungs[stepPath] = true
	}
	if status == 403 || status == 405 || status == 404 {
		v.blocked[status] = true
	}
}

// addPathVariant records a path-rung variant and reports whether it was new.
// A form is a variant when it differs from the grouped resource shape in a way
// a bypass would (case, trailing slash, ";" parameters, dot segments) — the
// literal "$path/" form counts even though it folds to the same path, and a case
// variant counts even for a case-folding server (different bytes, same lookup).
func (v *bypassVariantSet) addPathVariant(canonical, path string) bool {
	if path == "" || path == "/" {
		return false
	}
	folded := bypassCanonicalPath(path)
	// Canonical already drops a trailing "/" and folds case, so anything still
	// differing from it (trailing slash, case, encoded slash, ";") is a variant.
	// The literal "$canonical/" form covers a case-typed base.
	switch {
	case path == canonical+"/" || path == strings.ToUpper(canonical)+"/":
	case folded != path:
	default:
		return false // the baseline form itself
	}
	if v.variants[path] {
		return false
	}
	v.variants[path] = true
	return true
}

// debt renders this group's ladder state. keep=false means it needs no further
// bypass work: the required rungs are done, every rung was tried, or the
// variant budget is spent.
func (v *bypassVariantSet) debt(key string) (bypassDebt, bool) {
	d := bypassDebt{Path: key, Variants: len(v.variants), Budget: bypassVariantBudget}
	for st := range v.blocked {
		d.Statuses = append(d.Statuses, st)
	}
	sort.Ints(d.Statuses)
	for _, step := range bypassSteps {
		if v.rungs[step] {
			d.Steps = append(d.Steps, string(step))
		} else {
			d.Missing = append(d.Missing, string(step))
		}
	}
	d.Exhausted = d.Variants >= bypassVariantBudget
	return d, len(d.Steps) < bypassRequiredSteps && len(d.Steps) < len(bypassSteps) && !d.Exhausted
}

// bypassRungs maps a record to the ladder rungs it evidences.
func bypassRungs(r bypassRecord) map[bypassStep]bool {
	out := map[bypassStep]bool{}
	if r.Method != "" && r.Method != "GET" && r.Method != "HEAD" {
		out[stepMethod] = true
	}
	// A JSON or XML body is the baseline; a form/multipart body (or a known
	// credential-shaped form field under an unspecified encoder) evidences the
	// switch. A JSON body with the same field names is NOT a switch.
	ct := r.ContentType
	if strings.Contains(ct, "x-www-form-urlencoded") || strings.Contains(ct, "multipart/form-data") {
		out[stepContentType] = true
	} else if r.FormOnly {
		for _, k := range r.BodyKeys {
			for _, want := range bypassContentTypeKeys {
				if k == want {
					out[stepContentType] = true
					break
				}
			}
		}
	}
	for _, m := range bypassHeaderMarkers {
		if v, ok := r.Headers[m]; ok && v != "" && !strings.EqualFold(v, "false") {
			out[stepHeader] = true
			break
		}
	}
	return out
}

// parseBypassRecord parses the raw request text the traffic store keeps
// ("METHOD URI HTTP/1.1\nHeader: v\n\nbody"). Path keeps the raw case; Group is
// the folded shape. ok=false when the request line is unreadable.
func parseBypassRecord(raw string) (bypassRecord, bool) {
	var r bypassRecord
	br := bufio.NewReader(strings.NewReader(raw))
	line, err := br.ReadString('\n')
	if err != nil && line == "" {
		return r, false
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return r, false
	}
	r.Method = strings.ToUpper(fields[0])
	path, ok := requestPath(fields[1])
	if !ok {
		return r, false
	}
	r.Path = path
	r.Group = bypassCanonicalPath(path)
	r.RawURI = fields[1]
	r.Headers = map[string]string{}
	for {
		hl, herr := br.ReadString('\n')
		trimmed := strings.TrimRight(hl, "\r\n")
		if strings.TrimSpace(trimmed) == "" {
			break
		}
		if k, v, found := strings.Cut(trimmed, ":"); found {
			r.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
		if herr != nil {
			break
		}
	}
	r.ContentType = strings.ToLower(r.Headers["content-type"])
	body, _ := io.ReadAll(io.LimitReader(br, 4096))
	r.BodyKeys = bypassBodyKeys(body)
	if len(r.BodyKeys) == 0 && !strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
		r.FormOnly = true
		r.BodyKeys = bypassFormKeys(body)
	}
	return r, true
}

// bypassBodyKeys extracts the lower-cased top-level keys of a JSON object body.
func bypassBodyKeys(body []byte) []string {
	s := strings.TrimSpace(string(body))
	if !strings.HasPrefix(s, "{") {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) != nil {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, strings.ToLower(k))
	}
	sort.Strings(keys)
	return keys
}

// bypassFormKeys extracts URL-encoded form field names (lower-cased).
func bypassFormKeys(body []byte) []string {
	vals, err := url.ParseQuery(string(body))
	if err != nil || len(vals) == 0 {
		return nil
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, strings.ToLower(k))
	}
	sort.Strings(keys)
	return keys
}

// requestPath normalizes a request target to a path: absolute-form URIs are
// reduced to their path and query/fragment dropped; case and trailing slash are
// KEPT — those are the path rung.
func requestPath(target string) (string, bool) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", false
	}
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil {
			return "", false
		}
		t = u.EscapedPath()
	} else if i := strings.IndexAny(t, "?#"); i >= 0 {
		t = t[:i]
	}
	if t == "" {
		t = "/"
	}
	if !strings.HasPrefix(t, "/") {
		return "", false
	}
	return t, true
}

// assessBypass builds the debt list from recorded outcomes.
func assessBypass(outcomes []bypassOutcome) bypassAssessment {
	groups := map[string]*bypassVariantSet{}
	var order []string
	for _, o := range outcomes {
		path, ok := requestPath(o.Path)
		if !ok {
			continue
		}
		key := bypassCanonicalPath(path)
		o.Group = key
		v := groups[key]
		if v == nil {
			v = newBypassVariantSet()
			groups[key] = v
			order = append(order, key)
		}
		v.note(o.bypassRecord, o.Status)
	}
	var out []bypassDebt
	for _, key := range order {
		v := groups[key]
		if len(v.blocked) == 0 {
			continue // nothing blocked here: no debt, no influence
		}
		if d, keep := v.debt(key); keep {
			out = append(out, d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return bypassAssessment{Debt: out}
}

// bypassSendDecision is what the http_probe gate tells a pending request to do.
type bypassSendDecision struct {
	Block  bool
	Reason string // model-facing refusal (block only)
}

// bypassSendGate is the per-run tracker for http_probe: a request whose form
// was already sent to a blocked path is refused (it cannot prove a new step),
// and once the path's variant budget is spent every further try is refused.
type bypassSendGate struct {
	paths    map[string]*bypassVariantSet
	attempts map[string]map[string]bool // form keys already sent, per group
}

func newBypassSendGate() *bypassSendGate {
	return &bypassSendGate{paths: map[string]*bypassVariantSet{}, attempts: map[string]map[string]bool{}}
}

// bypassAttemptKeys returns the form keys a record carries.
func bypassAttemptKeys(r bypassRecord) []string {
	var keys []string
	if r.Method != "" {
		// Every method is remembered (GET/HEAD "0" included): the bare repeat is
		// then refused, and any other method counts as a new step.
		keys = append(keys, "method:"+r.Method)
	}
	for _, m := range bypassHeaderMarkers {
		if v, ok := r.Headers[m]; ok && v != "" && !strings.EqualFold(v, "false") {
			keys = append(keys, "header:"+m)
		}
	}
	if p := r.Path; p != "" && p != "/" && bypassCanonicalPath(p) != p {
		keys = append(keys, "path:"+p)
	}
	return keys
}

// check decides whether a pending request may go. Consulted BEFORE the request;
// the outcome is fed back through note.
func (g *bypassSendGate) check(r bypassRecord) bypassSendDecision {
	if g == nil || r.Path == "" {
		return bypassSendDecision{}
	}
	key := bypassGroupOf(r)
	v := g.paths[key]
	if v == nil || len(v.blocked) == 0 {
		return bypassSendDecision{}
	}
	if len(v.variants) >= bypassVariantBudget {
		return bypassSendDecision{
			Block: true,
			Reason: fmt.Sprintf("우회 게이트: %s 의 변형 상한(%d회)을 모두 썼습니다. 더 이상의 우회 요청은 부하/탐지 위험이 커서 막습니다. 이 경로는 【5단계 소진 후에도 차단】으로 사실 기록하고 방향을 닫으십시오.",
				key, bypassVariantBudget),
		}
	}
	// A plain repeat proves no new step: refuse it before anything goes out.
	// Only a form never sent here (another method, an unseen marker header, a
	// new path variant) passes.
	seen := g.attempts[key]
	attempts := bypassAttemptKeys(r)
	if len(attempts) == 0 {
		// The baseline form itself. First send of it passes; once it has been
		// answered with a block, repeating it proves nothing and is refused.
		if len(seen) == 0 {
			return bypassSendDecision{}
		}
		return bypassSendDecision{
			Block: true,
			Reason: fmt.Sprintf("우회 게이트: %s 의 같은 형태 요청은 이미 차단되었습니다. 같은 것으로 다시 보내지 마십시오. %s",
				key, bypassNextStepHint(g.probeLadderStep(key))),
		}
	}
	newStep := false
	for _, k := range attempts {
		if !seen[k] {
			newStep = true
		}
	}

	if !newStep {
		last := 403
		for st := range v.blocked {
			last = st
			break
		}
		_ = last
		return bypassSendDecision{
			Block: true,
			Reason: fmt.Sprintf("우회 게이트: %s 는 이미 %d 로 차단되었습니다. 같은 형태로 다시 보내지 마십시오. %s 5단계를 다 썼으면 방향을 닫고 다른 공격면으로 넘어가십시오(bypass_debt 로 진행을 확인할 수 있습니다).",
				key, last, bypassNextStepHint(g.probeLadderStep(key))),
		}
	}
	// Admit the form; note() records it when the send completes, and check()
	// re-asks before every later send, so the same form cannot slip through twice.
	return bypassSendDecision{}
}

// note records a completed send.
func (g *bypassSendGate) note(o bypassOutcome) {
	if g == nil || o.Path == "" {
		return
	}
	key := bypassGroupOf(o.bypassRecord)
	v := g.paths[key]
	if v == nil {
		v = newBypassVariantSet()
		g.paths[key] = v
	}
	if g.attempts[key] == nil {
		g.attempts[key] = map[string]bool{}
	}
	for _, k := range bypassAttemptKeys(o.bypassRecord) {
		g.attempts[key][k] = true
	}
	v.note(o.bypassRecord, o.Status)
}

// probeLadderStep names the next step the http_probe gate is waiting for on a
// group (method → header → path), or "" when nothing is pending. Encoding and
// content-type are ignored: a probe cannot evidence them (encoding variants fold
// to the same request; the probe sends no body), so they stay with the
// planner/worker side instead of demanding something unsendable.
func (g *bypassSendGate) probeLadderStep(key string) bypassStep {
	v := g.paths[key]
	if v == nil || len(v.blocked) == 0 {
		return ""
	}
	if len(v.variants) >= bypassVariantBudget {
		return "" // budget spent: release, see check()
	}
	for _, step := range []bypassStep{stepMethod, stepHeader, stepPath} {
		if !v.rungs[step] {
			return step
		}
	}
	return ""
}

// assessment renders what this run sent as a debt list, same rules as
// assessBypass.
func (g *bypassSendGate) assessment() bypassAssessment {
	if g == nil {
		return bypassAssessment{}
	}
	var keys []string
	for key := range g.paths {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []bypassDebt
	for _, key := range keys {
		v := g.paths[key]
		if len(v.blocked) == 0 {
			continue
		}
		if d, keep := v.debt(key); keep {
			out = append(out, d)
		}
	}
	return bypassAssessment{Debt: out}
}

// bypassNextStepHint names the concrete next step the gate is waiting for.
// "" (nothing pending) falls back to the generic 5-step wording.
func bypassNextStepHint(step bypassStep) string {
	switch step {
	case stepMethod:
		return "다음은 a) 다른 메서드(GET/POST/PUT/PATCH/DELETE/OPTIONS)."
	case stepHeader:
		return "다음은 d) 헤더 우회(X-Forwarded-For/X-Original-URL/X-HTTP-Method-Override 등)."
	case stepPath:
		return "다음은 e) 경로 변형(끝 슬래시/대소문자/;/%2f)."
	}
	return "a→e(메서드/Content-Type/인코딩/헤더/경로) 중 아직 안 쓴 단계."
}

// formatStepList joins rung names for prompts/output.
func formatStepList(steps []string) string {
	if len(steps) == 0 {
		return "없음"
	}
	return strings.Join(steps, ", ")
}

// bypassGateKey is the ctx key under which the worker's per-run bypass gate
// rides (see bypassSendGateFor).
type bypassGateKey struct{}

// bypassSendGateFor returns the per-run gate attached to ctx, or nil.
func bypassSendGateFor(ctx context.Context) *bypassSendGate {
	g, _ := ctx.Value(bypassGateKey{}).(*bypassSendGate)
	return g
}

// BypassOutcome is one recorded request as the gate consumes it: the raw request
// text plus the status the target answered with. Exported so the server can
// build the list from the recording proxy without the agent package depending
// on the traffic store's layout.
type BypassOutcome struct {
	TS     int64
	Status int
	Raw    string // "METHOD URI HTTP/1.1\nHeader: v\n\nbody"
}

// ParseBypassOutcome validates a recorded request/status pair. ok=false when the
// request line cannot be parsed — an unreadable row must not silently count as
// "no record".
func ParseBypassOutcome(raw string, status int) (BypassOutcome, bool) {
	if _, ok := parseBypassRecord(raw); !ok {
		return BypassOutcome{}, false
	}
	return BypassOutcome{Status: status, Raw: raw}, true
}

// BypassResolver reads what a task actually sent, as the gate needs it. The
// server supplies it from the recording proxy (see server/bypass_debt.go); nil
// means capture is off and the ladder cannot be verified.
type BypassResolver func(taskID int64) ([]BypassOutcome, error)

var errBypassUnverifiable = errors.New("녹화 트래픽이 없어 우회 5단계 시도 여부를 검증할 수 없습니다(트래픽 녹화 꺼짐 또는 호스트 미연결)")

// bypassMaxReported bounds how many debt paths one tool result / prompt block
// names — a page of blocked paths must not flood the context.
const bypassMaxReported = 8

// bypassDebtLines renders debt as one line per path (prompt block + tool text).
func bypassDebtLines(debt []bypassDebt, limit int) []string {
	if limit <= 0 || limit > len(debt) {
		limit = len(debt)
	}
	lines := make([]string, 0, limit)
	for _, d := range debt[:limit] {
		lines = append(lines, fmt.Sprintf("%s — 차단 %v, 시도 %d/%d(%s), 남은 단계 %s, 변형 %d/%d",
			d.Path, d.Statuses, len(d.Steps), len(bypassSteps), formatStepList(d.Steps), formatStepList(d.Missing), d.Variants, d.Budget))
	}
	return lines
}

// SetBypassResolver wires the task's recorded-traffic reader used by the bypass
// gate (bypass_debt tool + planner round warning). nil = capture off, so the
// gate stays silent rather than guessing.
func (t *ToolSet) SetBypassResolver(fn BypassResolver) { t.bypassResolve = fn }

// bypassDebt runs the ladder assessment over the task's recorded traffic.
// err ≠ nil means the record could not be read (capture off / lookup failed) and
// the caller must NOT treat the silence as "no debt".
func (t *ToolSet) bypassDebt() (bypassAssessment, error) {
	if t.bypassResolve == nil || t.taskID <= 0 {
		return bypassAssessment{}, errBypassUnverifiable
	}
	recorded, err := t.bypassResolve(t.taskID)
	if err != nil {
		return bypassAssessment{}, err
	}
	outcomes := make([]bypassOutcome, 0, len(recorded))
	for _, r := range recorded {
		rec, ok := parseBypassRecord(r.Raw)
		if !ok {
			continue
		}
		outcomes = append(outcomes, bypassOutcome{bypassRecord: rec, Status: r.Status})
	}
	return assessBypass(outcomes), nil
}

// bypassDebtTool exposes the ladder verdict to the planner (and worker) as a
// read-only tool: it answers "which blocked paths were abandoned before the
// 5-step ladder was tried", from recorded requests only.
func (t *ToolSet) bypassDebtTool() actool.CoreTool {
	return t.readExpTool("bypass_debt",
		"녹화된 실제 요청 기록으로 【403/405/404 로 막힌 경로가 우회 5단계(메서드/Content-Type/인코딩/헤더/경로)를 실제로 시도했는지】 판정합니다. 판정은 기록된 요청의 메서드·헤더·본문키·경로에서만 나오며 추측하지 않습니다. JSON: {debt:[{path,statuses,steps_done,steps_missing,bypass_variants,variant_budget}], verified}. debt 가 비어 있지 않으면 그 경로는 아직 【미탐】이 아니라 【미검증】입니다 — 방향을 닫거나 다른 곳으로 넘어가기 전에 부족한 단계를 지시하는 의도를 내십시오.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("bypass_debt: task_id 가 없고 현재 작업도 확인할 수 없습니다"), nil
			}
			assessment, err := t.bypassDebt()
			if err != nil {
				return jsonResult(map[string]any{"debt": []any{}, "verified": false, "note": err.Error()})
			}
			debt := assessment.Debt
			if debt == nil {
				debt = []bypassDebt{}
			}
			out := map[string]any{
				"verified":       true,
				"debt":           debt,
				"required_steps": bypassRequiredSteps,
				"variant_budget": bypassVariantBudget,
				"guidance":       "debt 항목은 5단계 중 3단계 미만만 시도된 경로입니다. planner: 그 경로를 닫지 말고 steps_missing 의 단계를 명시한 우회 의도를 내십시오. worker: 다음 요청은 남은 단계 중 하나로 보내십시오.",
			}
			if len(debt) > bypassMaxReported {
				out["debt"] = debt[:bypassMaxReported]
				out["debt_omitted"] = len(debt) - bypassMaxReported
			}
			return jsonResult(out)
		})
}

// renderBypassDebtBlock is the planner's round warning: a code-owned block
// naming the blocked paths whose ladder is incomplete, so "close the direction"
// cannot be decided in the same breath as "we saw a 403".
func renderBypassDebtBlock(assessment bypassAssessment) string {
	if len(assessment.Debt) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【우회 게이트(코드 판정, 기록된 요청 기준)】아직 5단계 우회가 끝나지 않은 차단 경로가 있습니다. 이 경로들은【미탐】이 아니라【미검증】입니다 — 다른 방향으로 넘어가기 전에 아래 남은 단계를 지시하는 의도를 내거나, 해당 work 에 steer_work 로 지시하십시오:")
	for _, line := range bypassDebtLines(assessment.Debt, bypassMaxReported) {
		b.WriteString("\n- ")
		b.WriteString(line)
	}
	if n := len(assessment.Debt) - bypassMaxReported; n > 0 {
		fmt.Fprintf(&b, "\n- (및 %d건 더 — bypass_debt 로 확인)", n)
	}
	return b.String()
}
