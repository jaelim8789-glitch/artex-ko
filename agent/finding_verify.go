package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/httpidentity"
)

// Deterministic (zero-token) finding verification, modelled on XBOW's validator:
// after a finding is recorded the platform re-sends the one request the evidence
// names and checks the answer still matches what the evidence quoted. It never
// blocks a report — the verdict is attached to the finding and a human/planner
// decides. Only what can be re-observed without a model is checked; everything
// else stays "unverified".

const (
	FindingVerified   = "verified"
	FindingFailed     = "failed"
	FindingUnverified = "unverified"

	findingVerifyMaxRequests = 2
	findingVerifyGap         = 500 * time.Millisecond
	findingVerifyTimeout     = 10 * time.Second
	findingVerifyMaxBody     = 256 * 1024
	findingVerifyMaxStrings  = 3
	findingVerifyMinString   = 6 // shorter quoted values collide with page chrome
)

// FindingVerificationEnabled is supplied by the host (settings key
// finding_verify_enabled, default on). nil = off.
var FindingVerificationEnabled func() bool

// FindingAutoFalsePositiveEnabled is supplied by the host (settings key
// finding_verify_auto_fp, default off): a finding that fails the re-check twice
// in a row is flipped to false_positive. nil = off, so the old display-only
// behaviour survives unless an operator turns it on.
var FindingAutoFalsePositiveEnabled func() bool

func findingVerificationEnabled() bool {
	return FindingVerificationEnabled != nil && FindingVerificationEnabled()
}

func findingAutoFalsePositiveEnabled() bool {
	return FindingAutoFalsePositiveEnabled != nil && FindingAutoFalsePositiveEnabled()
}

// FindingVerification is the verdict attached to a recorded finding.
type FindingVerification struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	URL     string `json:"url,omitempty"`
	Method  string `json:"method,omitempty"`
	Status  int    `json:"status,omitempty"`
}

// webFindingVerifier re-sends the evidence request through the same scope
// allow-list the web attack tools use. Report_finding calls it right after the
// write commits: it never fails the report, and a failed save only loses the
// verdict.
type webFindingVerifier struct {
	allowed   []string
	client    *http.Client
	gap       time.Duration
	db        *db.DB
	findingID int64
}

func newWebFindingVerifier(allowed []string) *webFindingVerifier {
	return &webFindingVerifier{allowed: allowed, gap: findingVerifyGap,
		client: webAttackClient(WebAttackOpts{Timeout: findingVerifyTimeout})}
}

// findingVerifier builds the re-checker for one recorded finding. The
// allow-list is the same one report_finding could reach: the task's scan scope
// plus the finding's own anchored assets' domains/URLs (report_finding can
// anchor an asset itself, so those hosts are by definition in the engagement).
func (t *ToolSet) findingVerifier(recorded *db.RecordedFinding, input db.RecordFindingInput) *webFindingVerifier {
	var allowed []string
	if t.as != nil {
		if ts, err := t.as.ScopeTargets(t.taskID); err == nil {
			allowed = append(allowed, ts...)
		}
	}
	if recorded != nil {
		allowed = append(allowed, t.findingAssetTargets(recorded.NodeID)...)
	}
	for _, id := range input.AssetIDs {
		if t.as == nil || id <= 0 {
			continue
		}
		if assets, err := t.as.GetByIDs([]int64{id}); err == nil {
			for _, a := range assets {
				allowed = append(allowed, a.URL, a.Domain, a.IP)
			}
		}
	}
	v := newWebFindingVerifier(allowed)
	if recorded != nil {
		v.findingID = recorded.FindingID
	}
	if db, err := t.ts.DB(); err == nil {
		v.db = db
	}
	return v
}

// verifyAndSave runs the re-check and persists it. It must stay side-effect
// free for the report itself: any error only means the verdict is missing.
func (v *webFindingVerifier) verifyAndSave(ctx context.Context, in db.RecordFindingInput) FindingVerification {
	fv := v.Verify(ctx, in)
	v.Save(ctx, v.findingID, fv)
	return fv
}

// findingAssetTargets resolves the domains/URLs/IPs anchored to this finding.
// The finding node id (not the finding id) is what exploration_anchors keys on.
func (t *ToolSet) findingAssetTargets(nodeID int64) []string {
	if t.as == nil || t.ts == nil || nodeID <= 0 {
		return nil
	}
	byNode, err := t.ts.NodeAssets([]int64{nodeID})
	if err != nil {
		return nil
	}
	ids := byNode[nodeID]
	if len(ids) == 0 {
		return nil
	}
	assets, err := t.as.GetByIDs(ids)
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range assets {
		out = append(out, a.URL, a.Domain, a.IP)
	}
	return out
}

func (v *webFindingVerifier) Save(ctx context.Context, findingID int64, fv FindingVerification) {
	if findingID <= 0 || fv.Verdict == "" || v.db == nil {
		return
	}
	if _, _, err := v.db.ApplyFindingVerification(ctx, findingID, encodeFindingVerification(fv), findingAutoFalsePositiveEnabled(), db.DefaultAutoFalsePositiveAttempts); err != nil {
		scopeGuardLogf("[finding-verify] 저장 실패 finding=%d: %v", findingID, err)
	}
}

// evidenceRequest is the single request a finding's evidence points at.
type evidenceRequest struct {
	Method     string
	URL        string
	Status     int
	highlights []string
}

var (
	verifyURLRe    = regexp.MustCompile(`https?://[^\s"'<>()\[\]{}|\\^` + "`" + `]+`)
	verifyStatusRe = regexp.MustCompile(`(?i)(?:status(?:\s*code)?|응답\s*코드|상태\s*코드|状态码)\s*[:=]?\s*(\d{3})\b|\bHTTP/?[\d.]*\s+(\d{3})\b`)
	verifyMethodRe = regexp.MustCompile(`(?im)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*|https?://\S+)`)
	verifyCVEMRe   = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
	verifyFlagRe   = regexp.MustCompile(`(?i)\b(?:flag|ctf)\{[^}\s]{4,}\}`)
)

// parseEvidenceRequest pulls the method, URL, claimed status and quoted values
// out of free-form evidence. ok=false means there is nothing to re-send.
func parseEvidenceRequest(evidence string) (evidenceRequest, bool) {
	var req evidenceRequest
	if strings.TrimSpace(evidence) == "" {
		return req, false
	}
	if m := verifyURLRe.FindString(evidence); m != "" {
		req.URL = strings.TrimRight(m, ".,;:!?")
	}
	if m := verifyMethodRe.FindStringSubmatch(evidence); len(m) > 2 {
		req.Method = strings.ToUpper(m[1])
		if req.URL == "" {
			req.URL = strings.TrimRight(m[2], ".,;:!?")
		}
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if m := verifyStatusRe.FindStringSubmatch(evidence); len(m) > 2 {
		s := m[1]
		if s == "" {
			s = m[2]
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 100 && n <= 599 {
			req.Status = n
		}
	}
	req.highlights = evidenceHighlights(evidence)
	if req.URL == "" {
		return req, false
	}
	return req, true
}

// evidenceHighlights returns the specific values a finding claims came back:
// CVE/flag tokens plus quoted strings long enough not to be page boilerplate.
func evidenceHighlights(evidence string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len([]rune(s)) < findingVerifyMinString || seen[s] || len(out) >= findingVerifyMaxStrings {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, re := range []*regexp.Regexp{verifyCVEMRe, verifyFlagRe} {
		for _, m := range re.FindAllString(evidence, -1) {
			add(m)
		}
	}
	for _, q := range []string{"`", `"`, "'"} {
		parts := strings.Split(evidence, q)
		for i := 1; i < len(parts); i += 2 {
			add(parts[i])
		}
	}
	return out
}

// Verify re-sends the evidence request (at most findingVerifyMaxRequests
// times, findingVerifyGap apart). A network error leaves the finding unverified
// — never failed — so a flaky target cannot be mislabelled a false positive.
func (v *webFindingVerifier) Verify(ctx context.Context, in db.RecordFindingInput) FindingVerification {
	req, ok := parseEvidenceRequest(in.Evidence)
	if !ok {
		return FindingVerification{Verdict: FindingUnverified, Reason: "evidence 에 재확인 가능한 요청 URL 이 없습니다"}
	}
	if !strings.Contains(req.URL, "://") {
		return FindingVerification{Verdict: FindingUnverified, Reason: "상대 경로만 있어 대상 호스트를 확정할 수 없습니다", URL: req.URL, Method: req.Method}
	}
	if d := webAttackAllow(func() []string { return v.allowed }, []string{req.URL}); len(d) > 0 {
		return FindingVerification{Verdict: FindingUnverified, Reason: "범위 밖 대상(재요청 거부): " + strings.Join(d, ", "), URL: req.URL, Method: req.Method}
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return FindingVerification{Verdict: FindingUnverified, Reason: "재확인은 GET/HEAD 만 지원합니다(method=" + req.Method + ")", URL: req.URL, Method: req.Method}
	}

	var lastErr error
	requests := 0
	var status int
	var body []byte
	for attempts := 0; attempts < findingVerifyMaxRequests; attempts++ {
		if ctx.Err() != nil {
			return FindingVerification{Verdict: FindingUnverified, Reason: "컨텍스트 종료로 재확인 중단", URL: req.URL, Method: req.Method}
		}
		if attempts > 0 {
			select {
			case <-ctx.Done():
				return FindingVerification{Verdict: FindingUnverified, Reason: "컨텍스트 종료로 재확인 중단", URL: req.URL, Method: req.Method}
			case <-time.After(v.gap):
			}
		}
		requests++
		status, body, lastErr = v.fetch(ctx, req)
		if lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		return FindingVerification{Verdict: FindingUnverified, URL: req.URL, Method: req.Method,
			Reason: fmt.Sprintf("재확인 요청 실패(%d회): %s — 오탐으로 단정하지 않음", requests, abbreviate(lastErr.Error(), 160))}
	}

	fv := FindingVerification{URL: req.URL, Method: req.Method, Status: status}
	if status >= 400 {
		fv.Verdict = FindingFailed
		fv.Reason = fmt.Sprintf("재요청이 %d 를 돌려줬습니다: evidence 의 요청이 더 이상 재현되지 않음", status)
		return fv
	}
	if req.Status > 0 && status != req.Status {
		fv.Verdict = FindingFailed
		fv.Reason = fmt.Sprintf("응답 상태가 evidence(%d)와 다릅니다(실제 %d)", req.Status, status)
		return fv
	}
	if len(req.highlights) == 0 {
		fv.Verdict = FindingUnverified
		fv.Reason = "응답 상태는 일치하지만 evidence 에 대조할 추출값이 없습니다"
		return fv
	}
	text := string(body)
	missing := make([]string, 0, len(req.highlights))
	for _, h := range req.highlights {
		if !strings.Contains(text, h) {
			missing = append(missing, abbreviate(h, 60))
		}
	}
	if len(missing) > 0 {
		fv.Verdict = FindingFailed
		fv.Reason = "evidence 의 추출값이 응답에 없습니다: " + strings.Join(missing, ", ")
		return fv
	}
	fv.Verdict = FindingVerified
	fv.Reason = fmt.Sprintf("재요청 %d: 상태 %d 일치, evidence 값 %d건이 응답에 재현됨", status, status, len(req.highlights))
	return fv
}

func (v *webFindingVerifier) fetch(ctx context.Context, req evidenceRequest) (int, []byte, error) {
	r, err := http.NewRequestWithContext(ctx, req.Method, req.URL, nil)
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("User-Agent", httpidentity.UserAgent())
	resp, err := v.client.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, findingVerifyMaxBody))
	return resp.StatusCode, body, err
}

// encodeFindingVerification returns the JSON stored in findings.verification.
func encodeFindingVerification(fv FindingVerification) string {
	b, _ := json.Marshal(fv)
	return string(b)
}
