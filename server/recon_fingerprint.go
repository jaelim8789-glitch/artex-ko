package server

// 정찰 시드 확장: 등록된 웹 자산의 HTTP 지문과 흔한 노출 경로를 비파괴·수동적으로 관찰한다.
// 침투/스캔이 아니라 "표면 파악"이며, 결과는 새 fact 가 아니라 기존 정찰 fact 의 detail 뒤에
// 덧붙인다(그래프 팽창 방지). 내용 다운로드·저장은 하지 않고 상태코드/길이/제목/헤더만 본다.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const reconFingerprintUserAgent = "artex-recon/1.0 (+passive-recon)"

// reconFPPolicy 는 범위 판정에 쓸 규칙 묶음이다(collectRecon 과 동일: 전역 block ∪ 작업
// block, 작업 allow). 규칙이 하나도 없으면 사전 판정을 생략해 비용을 줄인다.
type reconFPPolicy struct {
	block []db.AssetInterceptRule
	allow []db.AssetInterceptRule
}

func (p reconFPPolicy) empty() bool {
	if len(p.block) > 0 {
		return false
	}
	for _, r := range p.allow {
		if r.Enabled {
			return false
		}
	}
	return true
}

// allowed 는 요청 하나가 정찰 범위 안인지 본다. 호스트를 도메인/IP 후보와 URL 로 함께 넘겨
// collectRecon 이 쓰는 게이트와 같은 판정을 한다.
func (p reconFPPolicy) allowed(host, rawURL string) bool {
	if p.empty() {
		return true
	}
	var domains, ips []string
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		ips = []string{host}
	} else {
		domains = []string{host}
	}
	return db.EvaluateAssetGate(p.block, p.allow, domains, ips, []string{rawURL}).Allowed
}

// reconFPSite 는 지문 수집 대상 하나(웹 자산)다.
type reconFPSite struct {
	assetID int64
	url     string
	host    string
}

// reconFPResult 는 관찰 GET 1회의 결과다. technologies 는 fact 에만 쓰고 DB 에는 쓰지 않는다.
type reconFPResult struct {
	url       string
	status    int
	length    int64
	title     string
	server    string
	powered   string
	generator string
	cookies   []string
	tech      []string
	err       string
	elapsed   time.Duration
}

// reconFPOutcome 은 지문 수집 전체 결과다(섹션 텍스트 + 갱신된 자산 id).
type reconFPOutcome struct {
	section string
	touched []int64
	probed  int
	exposed int
	blocked int
}

// buildReconFPClient 는 정찰 전용 클라이언트다. 프록시 없음, 리다이렉트 최대 3회,
// TLS 검증 생략(자기서명 서버의 지문만 보는 목적), keep-alive 끔.
func buildReconFPClient() *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: reconFingerprintPerRequest * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   reconFingerprintPerRequest * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// reconBaseURL 은 URL 에서 스킴+호스트만 남긴다(경로/쿼리 제거, 끝 슬래시 없음).
func reconBaseURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	base := *u
	base.Path, base.RawPath, base.RawQuery, base.Fragment = "", "", "", ""
	return strings.TrimRight(base.String(), "/")
}

// reconFPTargets 는 등록된 웹 자산(host 또는 URL 기준, 중복 제거)과 정찰 시드가 원래 가진
// URL(seedTargets, root_domain 으로만 등록된 경우에도 지문 대상이 되게)을 합친다. IP 전용
// 자산은 건너뛰고, URL 이 없으면 https 를 먼저 시도한다. seedTargets 는 이미 범위 게이트를
// 통과한 대상이므로 여기서 재판정하지 않는다.
func reconFPTargets(as *db.AssetStore, assetIDs []int64, seedTargets []reconTarget) []reconFPSite {
	seen := map[string]bool{}
	out := make([]reconFPSite, 0, len(assetIDs)+len(seedTargets))
	appendSite := func(assetID int64, host, rawURL string) bool {
		host = strings.ToLower(strings.TrimSpace(host))
		raw := strings.TrimSpace(rawURL)
		// An IP literal is a perfectly good observation target when the seed
		// carried an explicit scheme+port (http://127.0.0.1:8099). Rebuilding it
		// as https://<ip> would probe the wrong port, so keep the original URL and
		// only fall back to the host when no URL exists.
		isIP := net.ParseIP(strings.Trim(host, "[]")) != nil
		if host == "" || isIP {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				host = strings.ToLower(u.Hostname())
				isIP = net.ParseIP(strings.Trim(host, "[]")) != nil
			}
		}
		if host == "" {
			return false
		}
		// Bare IPs (no explicit port/scheme) are only reachable on a default port
		// we do not know; skipping them keeps a dataless IP from forcing a guess.
		if isIP && raw == "" {
			return false
		}
		key := host + "|" + raw
		if seen[key] {
			return false
		}
		seen[key] = true
		if raw == "" {
			raw = "https://" + host
		}
		out = append(out, reconFPSite{assetID: assetID, url: raw, host: host})
		return len(out) >= reconMaxFingerprintSites
	}
	if len(assetIDs) > 0 {
		if assets, err := as.GetByIDs(assetIDs); err == nil {
			for _, a := range assets {
				if a == nil || !isWebReconAsset(a) {
					continue
				}
				if appendSite(a.ID, a.Domain, a.URL) {
					break
				}
			}
		}
	}
	for _, t := range seedTargets {
		if len(out) >= reconMaxFingerprintSites {
			break
		}
		if appendSite(0, t.host, t.url) {
			break
		}
	}
	return out
}

// isWebReconAsset 은 HTTP 로 관찰할 만한 자산 종류인지 본다(app/endpoint/ip 제외).
func isWebReconAsset(a *db.Asset) bool {
	switch a.Type {
	case "root_domain", "subdomain":
		return true
	case "service":
		return a.ServiceType == "" || strings.EqualFold(a.ServiceType, "http")
	}
	return false
}

// probeReconSite 는 URL 하나를 GET 1회 관찰한다. 응답은 최대 256KiB 만 읽어 제목/기술
// 힌트를 뽑은 뒤 버린다(내용 저장 없음).
func probeReconSite(ctx context.Context, c *http.Client, site reconFPSite) reconFPResult {
	res := reconFPResult{url: site.url}
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, site.url, nil)
	if err != nil {
		res.err = shortReconErr(err)
		return res
	}
	req.Header.Set("User-Agent", reconFingerprintUserAgent)
	resp, err := c.Do(req)
	if err != nil {
		res.err = shortReconErr(err)
		res.elapsed = time.Since(start)
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, reconFingerprintBodyCap))
	res.elapsed = time.Since(start)
	res.status = resp.StatusCode
	res.length = int64(len(body))
	if resp.ContentLength > 0 {
		res.length = resp.ContentLength
	}
	res.title = fingerprintTitle(body)
	res.server = strings.TrimSpace(resp.Header.Get("Server"))
	res.powered = strings.TrimSpace(resp.Header.Get("X-Powered-By"))
	res.generator = strings.TrimSpace(resp.Header.Get("X-Generator"))
	for _, ck := range resp.Cookies() {
		res.cookies = append(res.cookies, ck.Name)
	}
	res.tech = fingerprintTech(resp.Header, body, res.cookies)
	return res
}

// reconReTitle 은 <title> 내용을 뽑는 정규식이다(enrich.extractTitle 과 같은 형태이지만 패키지
// 경계를 넘지 않도록 로컬에 둔다).
var reconReTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// fingerprintTitle 은 <title> 텍스트만 뽑는다(HTML 엔티티 해제, 120자 제한).
func fingerprintTitle(body []byte) string {
	m := reconReTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.TrimSpace(html.UnescapeString(string(m[1])))
	if r := []rune(t); len(r) > 120 {
		t = string(r[:120]) + "…"
	}
	return t
}

// fingerprintTech 는 헤더/쿠키/스크립트·링크 경로에서 기술 힌트를 모아 정렬해 돌려준다.
func fingerprintTech(h http.Header, body []byte, cookieNames []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	lowerBody := strings.ToLower(string(body))
	for _, hint := range reconTechHints {
		for _, n := range hint.needles {
			if strings.Contains(lowerBody, n) {
				add(hint.tech)
				break
			}
		}
	}
	server := strings.ToLower(h.Get("Server"))
	for _, tok := range []string{"nginx", "openresty", "apache", "caddy", "iis", "tomcat"} {
		if strings.Contains(server, tok) {
			add(tok)
		}
	}
	xp := strings.ToLower(h.Get("X-Powered-By"))
	for _, tok := range []string{"php", "asp.net", "express", "servlet", "java"} {
		if strings.Contains(xp, tok) {
			add(tok)
		}
	}
	if gen := strings.ToLower(strings.TrimSpace(h.Get("X-Generator"))); gen != "" {
		add(gen)
	}
	for _, name := range cookieNames {
		n := strings.ToLower(name)
		switch {
		case strings.HasPrefix(n, "phpsessid"):
			add("php")
		case strings.HasPrefix(n, "jsessionid"):
			add("java")
		case strings.HasPrefix(n, "asp.net"):
			add("asp.net")
		case strings.HasPrefix(n, "laravel"):
			add("laravel")
		case strings.HasPrefix(n, "_next"):
			add("next.js")
		}
	}
	sort.Strings(out)
	return out
}

// checkReconExposedPaths 는 GET 만으로 노출 경로의 상태코드/길이를 본다. 200 이면 노출 후보로
// 줄을 남긴다(finding 아님). 그 밖의 상태는 노이즈라 3xx/204 만 한 줄로 남긴다.
func checkReconExposedPaths(ctx context.Context, c *http.Client, base string, halt *reconHaltChecker) (lines []string, hits int) {
	for i, p := range reconExposedPaths {
		if halt != nil && halt.check() {
			lines = append(lines, fmt.Sprintf("- 전역 정지 스위치로 중단됨 (노출 경로 확인, 남은 %d개 생략)", len(reconExposedPaths)-i))
			return lines, hits
		}
		if ctx.Err() != nil {
			lines = append(lines, fmt.Sprintf("- 경로 확인 중단: 전체 상한 초과, 남은 %d개 생략", len(reconExposedPaths)-i))
			return lines, hits
		}
		reqCtx, cancel := context.WithTimeout(ctx, reconFingerprintPerRequest*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+p, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", reconFingerprintUserAgent)
		resp, err := c.Do(req)
		if err != nil {
			cancel()
			continue
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, reconFingerprintBodyCap))
		length := n
		if resp.ContentLength > 0 {
			length = resp.ContentLength
		}
		resp.Body.Close()
		cancel()
		switch resp.StatusCode {
		case http.StatusOK:
			hits++
			lines = append(lines, fmt.Sprintf("- %s → 200, %d bytes · 노출 후보(악용 전 사람 확인)", p, length))
		case http.StatusNoContent, http.StatusMovedPermanently, http.StatusFound, http.StatusForbidden:
			lines = append(lines, fmt.Sprintf("- %s → %d", p, resp.StatusCode))
		}
	}
	return lines, hits
}

// reconFPJob 은 동시 실행 단위다(kind: "probe" 또는 "paths").
type reconFPJob struct {
	kind string
	site reconFPSite
}

// runReconFingerprint 는 대상별 관찰을 동시 4개·요청 간 최소 지연으로 돌리고 섹션 텍스트를
// 만든다. 각 요청은 5초 타임아웃 + 전체 상한(ctx)을 함께 따른다.
func runReconFingerprint(ctx context.Context, c *http.Client, sites []reconFPSite, halt *reconHaltChecker) (section string, touched []int64, probed, exposed int) {
	jobs := make(chan reconFPJob)
	var (
		mu       sync.Mutex
		sections []string
		wg       sync.WaitGroup
	)
	// 제출 goroutine 은 요청 사이 최소 지연을 지키고, 워커 4개가 소비하므로 동시 요청은 4개 이하다.
	go func() {
		defer close(jobs)
		last := time.Now()
		for _, st := range sites {
			for _, kind := range []string{"probe", "paths"} {
				if halt != nil && halt.check() {
					return
				}
				if gap := reconFingerprintMinGap - time.Since(last); gap > 0 {
					select {
					case <-time.After(gap):
					case <-ctx.Done():
						return
					}
				}
				select {
				case jobs <- reconFPJob{kind: kind, site: st}:
				case <-ctx.Done():
					return
				}
				last = time.Now()
			}
		}
	}()
	for i := 0; i < reconFingerprintWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				switch j.kind {
				case "probe":
					if halt != nil && halt.check() {
						continue
					}
					res := probeReconSite(ctx, c, j.site)
					mu.Lock()
					sections = append(sections, formatReconProbe(res))
					probed++
					if res.status != 0 {
						touched = append(touched, j.site.assetID)
					}
					mu.Unlock()
				case "paths":
					base := reconBaseURL(j.site.url)
					if base == "" {
						continue
					}
					if halt != nil && halt.check() {
						mu.Lock()
						sections = append(sections, fmt.Sprintf("%s 노출 경로 확인:\n- 전역 정지 스위치로 중단됨", j.site.host))
						mu.Unlock()
						continue
					}
					lines, hits := checkReconExposedPaths(ctx, c, base, halt)
					mu.Lock()
					if len(lines) > 0 {
						sections = append(sections, fmt.Sprintf("%s 노출 경로 확인:\n%s", j.site.host, strings.Join(lines, "\n")))
					}
					exposed += hits
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if halt != nil && halt.check() {
		sections = append(sections, "- 전역 정지 스위치로 중단됨 (지문 수집)")
	}
	if len(sections) == 0 {
		return "", touched, probed, exposed
	}
	sort.Strings(sections)
	return strings.Join(sections, "\n"), touched, probed, exposed
}

func formatReconProbe(res reconFPResult) string {
	line := fmt.Sprintf("%s: ", res.url)
	if res.err != "" {
		return line + "관찰 실패 (" + res.err + ")"
	}
	line += fmt.Sprintf("%d, %d bytes", res.status, res.length)
	if res.elapsed > 0 {
		line += fmt.Sprintf(", %dms", res.elapsed.Milliseconds())
	}
	var bits []string
	if res.title != "" {
		bits = append(bits, "title="+strconv.Quote(res.title))
	}
	if res.server != "" {
		bits = append(bits, "Server="+res.server)
	}
	if res.powered != "" {
		bits = append(bits, "X-Powered-By="+res.powered)
	}
	if res.generator != "" {
		bits = append(bits, "X-Generator="+res.generator)
	}
	if len(res.cookies) > 0 {
		bits = append(bits, "cookies="+strings.Join(res.cookies, ","))
	}
	if len(res.tech) > 0 {
		bits = append(bits, "tech="+strings.Join(res.tech, ","))
	}
	if len(bits) > 0 {
		line += " · " + strings.Join(bits, " · ")
	}
	return line
}

// shortReconErr 는 오류 문자열을 한 줄·짧게 만든다(url.Error 의 중복 URL 접두 제거).
func shortReconErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "시간 초과"
	}
	if ue, ok := err.(*url.Error); ok && ue.Err != nil {
		err = ue.Err
	}
	msg := err.Error()
	if i := strings.Index(msg, ": "); i > 0 && i < 60 {
		msg = msg[i+2:]
	}
	if r := []rune(msg); len(r) > 80 {
		msg = string(r[:80])
	}
	return msg
}

// fingerprintRecon 은 정찰 fact 의 detail 에 덧붙일 섹션을 만든다. 설정이 꺼져 있으면
// section 이 빈 문자열이라 기존 동작이 그대로 유지된다.
func (s *Server) fingerprintRecon(ctx context.Context, taskID int64, as *db.AssetStore, assetIDs []int64, seedTargets []reconTarget) reconFPOutcome {
	if s == nil || as == nil || !s.reconFingerprintEnabled() {
		return reconFPOutcome{}
	}
	halt := newReconHaltChecker(s, reconFingerprintWorkers)
	if halt.check() {
		return reconFPOutcome{section: reconFingerprintSummaryHeader + "\n- 전역 정지 스위치로 중단됨"}
	}
	policy := reconFPPolicy{}
	if rules, err := as.ListAssetInterceptRules(); err == nil {
		policy.block = append(policy.block, rules...)
	}
	if tb, ta, err := as.TaskInterceptRulesSplit(taskID); err == nil {
		policy.block = append(policy.block, tb...)
		policy.allow = ta
	}
	sites := reconFPTargets(as, assetIDs, seedTargets)
	allowedSites := make([]reconFPSite, 0, len(sites))
	var blocked int
	for _, st := range sites {
		if policy.allowed(st.host, st.url) {
			allowedSites = append(allowedSites, st)
		} else {
			blocked++
		}
	}

	header := fmt.Sprintf("%s (대상 %d개, 상한 %ds, 동시 %d)", reconFingerprintSummaryHeader,
		len(allowedSites), int(s.reconFingerprintTimeout().Seconds()), reconFingerprintWorkers)
	if blocked > 0 {
		header += fmt.Sprintf(", 범위 차단 %d개", blocked)
	}
	out := reconFPOutcome{section: header, blocked: blocked}

	switch {
	case len(sites) == 0:
		out.section += "\n- 관찰할 웹 자산 없음(IP 자산만 등록됨 또는 DNS 실패)"
		return out
	case len(allowedSites) == 0:
		out.section += "\n- 대상이 모두 범위 규칙으로 차단되어 관찰 생략"
		return out
	}

	ctx, cancel := context.WithTimeout(ctx, s.reconFingerprintTimeout())
	defer cancel()
	section, touched, probed, exposed := runReconFingerprint(ctx, buildReconFPClient(), allowedSites, halt)
	if section == "" {
		section = "- 관찰 결과 없음"
	}
	out.section += "\n" + section
	out.touched = touched
	out.probed = probed
	out.exposed = exposed
	return out
}
