package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// NucleiOpts configures the nuclei scanner bridge. Disabled=false leaves the
// nuclei_scan tool off the worker's tool list entirely.
//
// The bridge runs nuclei in JSONL mode (-jsonl -silent) against an explicitly
// authorized target, parses every match line into a normalized hit, and hands
// the result back as a structured tool result so the worker can write the
// findings back into the exploration graph with record_fact / report_finding.
// It never writes to the graph itself: writing is the agent's job, so severity
// and confidence decisions stay with the model (and its evidence rules).
type NucleiOpts struct {
	Enabled      bool
	Binary       string        // nuclei executable path or name (default "nuclei")
	TemplatesDir string        // template/ directory or single template file
	Timeout      time.Duration // whole-scan wall clock (0 = 10m)
	MaxTargets   int           // cap on targets per call (0 = 8)
	RateLimit    int           // requests/second (0 = nuclei default)
	ExtraArgs    []string      // appended verbatim (e.g. -severity,critical,high)
}

// nucleiBinary resolves the configured binary, falling back to "nuclei" on PATH
// and then to %GOPATH%/bin/nuclei(.exe).
func (o NucleiOpts) ResolveBinary() string {
	if b := strings.TrimSpace(o.Binary); b != "" {
		return b
	}
	if p, err := exec.LookPath("nuclei"); err == nil {
		return p
	}
	if gp := os.Getenv("GOPATH"); gp != "" {
		name := "nuclei"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		cand := filepath.Join(gp, "bin", name)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return "nuclei"
}

// nucleiHit is one parsed nuclei match line, reduced to the fields that matter
// for graph write-back.
type nucleiHit struct {
	TemplateID       string   `json:"template_id"`
	Name             string   `json:"name"`
	Severity         string   `json:"severity"`
	MatcherName      string   `json:"matcher_name,omitempty"`
	Type             string   `json:"type,omitempty"`
	Host             string   `json:"host,omitempty"`
	MatchedAt        string   `json:"matched_at,omitempty"`
	ExtractedResults []string `json:"extracted_results,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	CURLCommand      string   `json:"curl_command,omitempty"`
	Description      string   `json:"description,omitempty"`
	Reference        []string `json:"reference,omitempty"`
}

// nucleiRaw is the subset of nuclei's JSONL output we decode.
type nucleiRaw struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Tags        []string `json:"tags"`
		Description string   `json:"description"`
		Reference   []string `json:"reference"`
	} `json:"info"`
	MatcherName      string   `json:"matcher-name"`
	Type             string   `json:"type"`
	Host             string   `json:"host"`
	MatchedAt        string   `json:"matched-at"`
	ExtractedResults []string `json:"extracted-results"`
	CURLCommand      string   `json:"curl-command"`
}

func (r nucleiRaw) hit() nucleiHit {
	return nucleiHit{
		TemplateID: r.TemplateID, Name: r.Info.Name, Severity: r.Info.Severity,
		MatcherName: r.MatcherName, Type: r.Type, Host: r.Host, MatchedAt: r.MatchedAt,
		ExtractedResults: r.ExtractedResults, Tags: r.Info.Tags,
		CURLCommand: r.CURLCommand, Description: r.Info.Description, Reference: r.Info.Reference,
	}
}

// scanSummary aggregates a nuclei run so the agent sees a per-severity count
// even when individual hits are truncated.
type scanSummary struct {
	Targets    []string       `json:"targets"`
	Hits       int            `json:"hits"`
	BySeverity map[string]int `json:"by_severity"`
	ElapsedMS  int64          `json:"elapsed_ms"`
	Truncated  bool           `json:"truncated,omitempty"`
	Stderr     string         `json:"stderr_tail,omitempty"`
	ExitCode   int            `json:"exit_code"`
}

type nucleiOutcome struct {
	Summary scanSummary `json:"summary"`
	Hits    []nucleiHit `json:"hits"`
}

// maxNucleiHits caps how many hit objects ride in one tool result; the rest are
// counted but dropped so a broad severity sweep can't blow the context window.
const maxNucleiHits = 60

// RunNuclei executes one scan. ctx bounds the subprocess; opts.Timeout adds a
// hard deadline on top. The nuclei run is killed if either fires, and whatever
// was parsed before the kill is still returned.
func RunNuclei(ctx context.Context, o NucleiOpts, targets []string, templatesDir string) (nucleiOutcome, error) {
	targets = normalizeTargets(targets, o.MaxTargets)
	if len(targets) == 0 {
		return nucleiOutcome{}, fmt.Errorf("nuclei_scan: 최소 1개의 대상(URL/호스트)이 필요합니다")
	}
	if err := validateScanTargets(targets); err != nil {
		return nucleiOutcome{}, fmt.Errorf("nuclei_scan: 대상을 거부했습니다: %v", err)
	}
	bin := o.ResolveBinary()
	if _, err := exec.LookPath(bin); err != nil && !filepath.IsAbs(bin) {
		return nucleiOutcome{}, fmt.Errorf("nuclei 실행 파일을 찾을 수 없습니다(%q). 설치 후 PATH에 추가하거나 설정에서 절대 경로를 지정하세요", bin)
	}
	tdir := strings.TrimSpace(templatesDir)
	if tdir == "" {
		tdir = strings.TrimSpace(o.TemplatesDir)
	}
	// Validate the template path BEFORE spawning: nuclei treats a bad -t path as
	// "no templates provided", which reads like a clean 0-hit scan and would make
	// the agent conclude "target is clean" from a scan that never ran.
	if tdir != "" {
		if fi, err := os.Stat(tdir); err != nil {
			return nucleiOutcome{}, fmt.Errorf("nuclei_scan: 템플릿 경로를 찾을 수 없습니다(%q). 스캔은 실행되지 않았습니다", tdir)
		} else if fi.IsDir() {
			n := 0
			var walkErr error
			filepath.Walk(tdir, func(p string, info os.FileInfo, err error) error {
				if err != nil {
					// 권한/IO 실패를 "템플릿 없음"으로 오진하지 않도록 첫 에러를 보존한다.
					if walkErr == nil {
						walkErr = err
					}
					return nil
				}
				if p != tdir && info != nil && !info.IsDir() && n < 1 {
					if strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml") {
						n++
					}
				}
				return nil
			})
			if n == 0 {
				if walkErr != nil {
					return nucleiOutcome{}, fmt.Errorf("nuclei_scan: 템플릿 디렉터리를 순회할 수 없습니다(%q): %v. 스캔은 실행되지 않았습니다", tdir, walkErr)
				}
				return nucleiOutcome{}, fmt.Errorf("nuclei_scan: 템플릿 디렉터리에 템플릿이 없습니다(%q). 스캔은 실행되지 않았습니다", tdir)
			}
		}
	} else {
		return nucleiOutcome{}, fmt.Errorf("nuclei_scan: 템플릿 경로가 지정되지 않았습니다. nuclei 는 -t 없이 실행되면 결과를 내지 않습니다")
	}
	args := []string{"-jsonl", "-silent", "-no-color", "-disable-update-check"}
	if tdir != "" {
		args = append(args, "-t", tdir)
	}
	if o.RateLimit > 0 {
		args = append(args, "-rate-limit", fmt.Sprintf("%d", o.RateLimit))
	}
	args = append(args, o.ExtraArgs...)
	args = append(args, "-target")
	for _, t := range targets {
		arg, err := safeArgvTarget(t)
		if err != nil {
			return nucleiOutcome{}, fmt.Errorf("nuclei_scan: 대상을 거부했습니다: %v", err)
		}
		args = append(args, arg)
	}

	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	started := time.Now()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Env = append(os.Environ(), "NUCLEI_DISABLE_UPDATE_CHECK=true")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nucleiOutcome{}, err
	}
	if err := cmd.Start(); err != nil {
		return nucleiOutcome{}, err
	}

	out := nucleiOutcome{Summary: scanSummary{Targets: targets, BySeverity: map[string]int{}}}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var raw nucleiRaw
		if json.Unmarshal([]byte(line), &raw) != nil || raw.TemplateID == "" {
			continue
		}
		h := raw.hit()
		out.Summary.Hits++
		sev := strings.TrimSpace(h.Severity)
		if sev == "" {
			sev = "unknown"
		}
		out.Summary.BySeverity[sev]++
		if len(out.Hits) < maxNucleiHits {
			out.Hits = append(out.Hits, h)
		} else {
			out.Summary.Truncated = true
		}
	}
	waitErr := cmd.Wait()
	out.Summary.ElapsedMS = time.Since(started).Milliseconds()
	if ee, ok := waitErr.(*exec.ExitError); ok {
		out.Summary.ExitCode = ee.ExitCode()
	} else if waitErr != nil {
		out.Summary.ExitCode = -1
	}
	if tail := strings.TrimSpace(stderr.String()); tail != "" {
		if r := []rune(tail); len(r) > 600 {
			tail = string(r[len(r)-600:])
		}
		out.Summary.Stderr = tail
	}
	if cctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("nuclei_scan: %v 내에 완료되지 않아 중단했습니다(부분 결과만 반환)", timeout)
	}
	return out, nil
}

// normalizeTargets trims, drops empties, de-duplicates and caps the target list.
func normalizeTargets(in []string, max int) []string {
	if max <= 0 {
		max = 8
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		for _, t := range strings.Split(raw, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			key := strings.ToLower(t)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, t)
			if len(out) >= max {
				return out
			}
		}
	}
	return out
}

// reNucleiTag is a single nuclei tag: lowercase alphanumerics, '-', '_' or '.'.
var reNucleiTag = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// reNucleiTemplateID is a nuclei template id such as "CVE-2017-5638" or
// "apache-detect". A leading '-' would turn the value into a flag, so it is
// refused before it can reach the argv.
var reNucleiTemplateID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// maxNucleiTags bounds how many tags one call may carry.
const maxNucleiTags = 12

// safeTagList validates a comma-separated tag filter and returns it normalized.
func safeTagList(in string) (string, error) {
	in = strings.TrimSpace(in)
	if in == "" {
		return "", nil
	}
	var out []string
	for _, raw := range strings.Split(in, ",") {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" {
			continue
		}
		if !reNucleiTag.MatchString(t) {
			return "", fmt.Errorf("허용되지 않는 nuclei 태그입니다: %q", t)
		}
		out = append(out, t)
		if len(out) >= maxNucleiTags {
			break
		}
	}
	return strings.Join(out, ","), nil
}

// safeTemplateID validates a nuclei template id before it becomes an -id value.
func safeTemplateID(in string) (string, error) {
	in = strings.TrimSpace(in)
	if in == "" {
		return "", nil
	}
	if !reNucleiTemplateID.MatchString(in) {
		return "", fmt.Errorf("허용되지 않는 nuclei template_id 입니다: %q", in)
	}
	return in, nil
}

// ScaffoldNucleiTool returns the nuclei_scan CoreTool. sessionTargets is the
// scan allow-list: a target may only be scanned when it appears in the task's
// assets or in the current intent's text, so the tool can never be pointed at
// an arbitrary host by the model alone. A nil allow-list disables the check
// (caller's responsibility — the server always passes one for real tasks).
func ScaffoldNucleiTool(o NucleiOpts, sessionTargets func() []string) actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"targets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "스캔할 대상 URL/호스트 (최대 8개). 반드시 현재 작업 범위 내 자산이어야 합니다.",
			},
			"templates": map[string]any{
				"type":        "string",
				"description": "nuclei 템플릿 경로 또는 디렉터리(선택). 비우면 전역 설정값을 사용합니다.",
			},
			"severity": map[string]any{
				"type":        "string",
				"description": "쉼표 구분 심각도 필터(예: critical,high). 비우면 전체.",
			},
			"tags": map[string]any{
				"type":        "string",
				"description": "쉼표 구분 nuclei 태그 필터(예: apache,nginx,struts). CVE 검색으로 얻은 제품을 지정해 관련 템플릿만 돌릴 때 사용합니다.",
			},
			"template_id": map[string]any{
				"type":        "string",
				"description": "nuclei template-id(예: CVE-2017-5638). 지정하면 해당 템플릿만 실행해 후보 CVE 를 실제로 검증합니다.",
			},
		},
		"required": []any{"targets"},
	}
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var a struct {
			Targets    []string `json:"targets"`
			Templates  string   `json:"templates"`
			Severity   string   `json:"severity"`
			Tags       string   `json:"tags"`
			TemplateID string   `json:"template_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Text("nuclei_scan: 인자를 해석할 수 없습니다: " + err.Error()), nil
		}
		targets := normalizeTargets(a.Targets, o.MaxTargets)
		if len(targets) == 0 {
			return actool.Errorf("nuclei_scan: 대상이 비어 있습니다"), nil
		}
		if err := validateScanTargets(targets); err != nil {
			return actool.Text("nuclei_scan: 대상을 거부했습니다: " + err.Error()), nil
		}
		if sessionTargets != nil {
			allowed := sessionTargets()
			var denied []string
			for _, t := range targets {
				if !targetAllowed(t, allowed) {
					denied = append(denied, t)
				}
			}
			if len(denied) > 0 {
				return actool.Text("nuclei_scan: 작업 범위 밖 대상은 스캔할 수 없습니다: " + strings.Join(denied, ", ")), nil
			}
		}
		tid, err := safeTemplateID(a.TemplateID)
		if err != nil {
			return actool.Text("nuclei_scan: " + err.Error()), nil
		}
		tags, err := safeTagList(a.Tags)
		if err != nil {
			return actool.Text("nuclei_scan: " + err.Error()), nil
		}
		opts := o
		extra := append([]string{}, o.ExtraArgs...)
		if sev := strings.TrimSpace(a.Severity); sev != "" {
			extra = append(extra, "-severity", sev)
		}
		if tags != "" {
			extra = append(extra, "-tags", tags)
		}
		if tid != "" {
			extra = append(extra, "-id", tid)
		}
		opts.ExtraArgs = extra
		res, err := RunNucleiSerialized(ctx, opts, targets, a.Templates)
		if err != nil && res.Summary.Hits == 0 {
			return actool.Text(err.Error()), nil
		}
		b, _ := json.Marshal(res)
		out := string(b)
		if err != nil {
			out += "\n\n경고: " + err.Error()
		}
		return actool.Text(out), nil
	}
	return actool.Build(actool.Spec{
		Name:        "nuclei_scan",
		Description: "nuclei 취약점 스캐너 실행. 템플릿 기반으로 대상의 기술 스택·노출 설정·알려진 CVE 를 탐지하고 JSON 결과(히트별 template_id/severity/matched_at/curl-command)를 돌려줍니다. 결과를 그대로 믿지 말고, 실제 확인한 것만 record_fact / report_finding 으로 그래프에 기록하세요.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// targetAllowed reports whether t matches any entry in allow by host, URL or
// domain suffix. An empty allow list denies everything (fail closed).
func targetAllowed(t string, allow []string) bool {
	ht := hostOf(t)
	for _, a := range allow {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if strings.EqualFold(t, a) {
			return true
		}
		ha := hostOf(a)
		if ht != "" && ha != "" {
			if strings.EqualFold(ht, ha) {
				return true
			}
			if strings.HasSuffix(strings.ToLower(ht), "."+strings.ToLower(ha)) ||
				strings.HasSuffix(strings.ToLower(ha), "."+strings.ToLower(ht)) {
				return true
			}
		}
	}
	return false
}

func hostOf(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	// IPv6 literals keep their brackets when they had a port: [::1]:8080 → [::1].
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i >= 0 {
			return s[:i+1]
		}
		return s
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	return s
}

// nucleiMu serializes scans inside one process: nuclei is heavy (template
// loading + connection pools) and parallel workers would otherwise spawn N
// competing processes against the same target set.
var nucleiMu sync.Mutex

// RunNucleiSerialized wraps RunNuclei with the process-wide scan lock.
func RunNucleiSerialized(ctx context.Context, o NucleiOpts, targets []string, templatesDir string) (nucleiOutcome, error) {
	nucleiMu.Lock()
	defer nucleiMu.Unlock()
	return RunNuclei(ctx, o, targets, templatesDir)
}
