package server

// 정찰 시드 확장: root_domain 자산에 대해 서브도메인을 열거한다. passive(외부 DNS 조회)만
// 하며 침투/스캔이 아니다. subfinder 가 있으면 JSON 출력을 쓰고, 없으면 내장 워드리스트
// 폴백(후보 이름 + DNS A 조회)을 쓴다. 결과는 UpsertSubdomain 으로 자산에 등록하고 fact
// detail 에 섹션으로 덧붙인다(새 fact 금지).

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// settingReconSubdomainEnabled 는 서브도메인 열거를 할지 여부다. 키가 없으면 켜진 것으로 본다.
const settingReconSubdomainEnabled = "recon_subdomain_enabled"

// settingReconSubdomainWordlist 는 폴백 열거에 쓸 후보 이름 목록(쉼표 구분)이다. 비우면 내장 목록.
const settingReconSubdomainWordlist = "recon_subdomain_wordlist"

const (
	reconSubdomainTimeout      = 60 * time.Second
	reconSubdomainMax          = 100
	reconSubdomainWorkers      = 8
	reconSubdomainMinGap       = 100 * time.Millisecond
	reconSubdomainLevels       = 2 // "www" 와 "dev.api" 같은 2단계 라벨을 둘 다 시도
	reconSubdomainSubfinderFil = 5
	reconSubdomainSummaryHead  = "서브도메인 열거 결과"
)

// reconSubdomainWordlist 는 subfinder 가 없을 때 쓰는 내장 후보 목록이다.
var reconSubdomainWordlist = []string{
	"www", "api", "admin", "dev", "staging", "test", "mail", "vpn", "cdn", "static",
	"docs", "blog", "shop", "app", "portal", "jenkins", "gitlab", "nacos", "swagger", "graphql",
	"m", "mobile", "beta", "demo", "uat", "pre", "prod", "ops", "monitor", "status",
	"dashboard", "assets", "img", "media", "upload", "uploads", "download", "ftp", "sftp", "ns1",
	"ns2", "mx", "smtp", "pop", "imap", "webmail", "git", "svn", "jira", "wiki",
	"confluence", "grafana", "prometheus", "kibana", "elk", "redis", "db", "mysql", "postgres", "mongo",
	"k8s", "rancher", "registry", "docker", "ci", "cd", "build", "jenkins-dev", "gray", "internal",
	"intranet", "oa", "crm", "erp", "pay", "payment", "auth", "sso", "login", "account",
	"wap", "mapi", "open", "openapi", "gateway", "gw", "proxy", "edge", "redis-cache", "search",
}

// reconSubdomainHit 는 발견된 서브도메인 하나다.
type reconSubdomainHit struct {
	host   string
	ips    []string
	source string // "subfinder" 또는 "wordlist"
}

// reconSubdomainOutcome 은 열거 전체 결과다(섹션 텍스트 + 등록된 자산 id).
type reconSubdomainOutcome struct {
	section string
	assets  []int64
	found   int
	blocked int
}

// reconSubdomainNames 는 설정된 워드리스트(쉼표 구분)를 정규화해 돌려준다. 비었으면 내장 목록.
func reconSubdomainNames(configured string) []string {
	raw := strings.TrimSpace(configured)
	if raw == "" {
		return append([]string(nil), reconSubdomainWordlist...)
	}
	seen := map[string]bool{}
	out := make([]string, 0, 48)
	for _, piece := range strings.Split(strings.ReplaceAll(raw, " ", ","), ",") {
		name := normalizeReconSubdomainLabel(piece)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// normalizeReconSubdomainLabel 은 후보 라벨 하나를 다듬는다(소문자, 스킴/경로/끝점 제거,
// 라벨 문자만 허용). 점이 있으면 다단계 라벨로 보고 각 단계를 정규화한다.
func normalizeReconSubdomainLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#*"); i >= 0 {
		s = s[:i]
	}
	s = strings.Trim(s, ".-_")
	if s == "" || len(s) > 200 {
		return ""
	}
	parts := strings.Split(s, ".")
	kept := parts[:0]
	for _, p := range parts {
		if p == "" {
			continue
		}
		if len(p) > 63 || !reconReLabel.MatchString(p) {
			return ""
		}
		kept = append(kept, p)
	}
	if len(kept) == 0 || len(kept) > reconSubdomainLevels {
		return ""
	}
	return strings.Join(kept, ".")
}

// normalizeReconSubdomainHost 는 열거 결과 호스트를 정규화한다(소문자, 끝점/스킴/경로 제거,
// 루트 도메인 하위인지 확인). 루트 도메인과 같거나 다른 도메인은 빈 문자열.
func normalizeReconSubdomainHost(raw, root string) string {
	root = strings.ToLower(strings.TrimSpace(root))
	root = strings.TrimSuffix(root, ".")
	h := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	h = strings.Trim(h, ".")
	if root == "" || h == "" || h == root {
		return ""
	}
	if !strings.HasSuffix(h, "."+root) {
		return ""
	}
	if !validReconHost(h, false) || isPrivateReconHost(h) {
		return ""
	}
	return h
}

// mergeReconSubdomainResults 는 발굴 결과(도구/폴백)와 DNS 해석 결과를 합친다. 같은 호스트가
// 두 출처에 있으면 한 번만 남기고, IP 목록은 출처 순서대로 합치며 중복을 제거한다.
func mergeReconSubdomainResults(root string, found []reconSubdomainHit, resolved []reconSubdomainHit) []reconSubdomainHit {
	order := make([]string, 0, len(found)+len(resolved))
	byHost := map[string]*reconSubdomainHit{}
	add := func(h reconSubdomainHit) {
		if cur, ok := byHost[h.host]; ok {
			for _, ip := range h.ips {
				if !containsString(cur.ips, ip) {
					cur.ips = append(cur.ips, ip)
				}
			}
			if cur.source == "" {
				cur.source = h.source
			}
			return
		}
		h.ips = append([]string(nil), h.ips...)
		order = append(order, h.host)
		cp := h
		byHost[h.host] = &cp
	}
	for _, h := range found {
		if host := normalizeReconSubdomainHost(h.host, root); host != "" {
			h.host = host
			add(h)
		}
	}
	for _, h := range resolved {
		if host := normalizeReconSubdomainHost(h.host, root); host != "" {
			h.host = host
			add(h)
		}
	}
	out := make([]reconSubdomainHit, 0, len(order))
	for _, host := range order {
		out = append(out, *byHost[host])
	}
	return out
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// reconSubfinderBinary 는 PATH 를 먼저, 없으면 %GOPATH%/bin 을 본다(nuclei 브리지와 같은 방식).
// 못 찾으면 빈 문자열.
func reconSubfinderBinary() string {
	if p, err := exec.LookPath("subfinder"); err == nil {
		return p
	}
	gp := os.Getenv("GOPATH")
	if gp == "" {
		if home, err := os.UserHomeDir(); err == nil {
			gp = filepath.Join(home, "go")
		}
	}
	if gp == "" {
		return ""
	}
	name := "subfinder"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	cand := filepath.Join(gp, "bin", name)
	if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
		return cand
	}
	return ""
}

// runReconSubfinder 는 subfinder -d <domain> -silent -timeout 5 -json 을 돌려 호스트를 모은다.
// subfinder 의 JSON 은 줄마다 {"host":"...","input":"...","source":"..."} 형태다.
func runReconSubfinder(ctx context.Context, bin, root string) ([]reconSubdomainHit, error) {
	if bin == "" {
		return nil, fmt.Errorf("subfinder 없음")
	}
	cctx, cancel := context.WithTimeout(ctx, reconSubdomainTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "-d", root, "-silent", "-timeout", fmt.Sprint(reconSubdomainSubfinderFil), "-json")
	cmd.Env = append(os.Environ(), "SUBFINDER_CONFIG_DISABLE_UPDATE_CHECK=true")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var out []reconSubdomainHit
	seen := map[string]bool{}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 16*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		host := ""
		if strings.HasPrefix(line, "{") {
			var raw struct {
				Host string `json:"host"`
			}
			if json.Unmarshal([]byte(line), &raw) == nil {
				host = raw.Host
			}
		} else {
			host = line // -json 이 아닌 버전 대비: 한 줄에 호스트 하나
		}
		h := normalizeReconSubdomainHost(host, root)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, reconSubdomainHit{host: h, source: "subfinder"})
		if len(out) >= reconSubdomainMax {
			break
		}
	}
	waitErr := cmd.Wait()
	if cctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("시간 초과")
	}
	if waitErr != nil {
		// subfinder 는 결과를 내고도 비정상 종료할 수 있다(업로드/레이트리밋 등). 부분 결과는
		// 살리되 종료코드를 사실대로 알려 호출자가 경고 줄을 남기게 한다.
		code := -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		return out, fmt.Errorf("종료코드 %d: %v", code, waitErr)
	}
	return out, nil
}

// reconSubdomainCandidates 는 루트 도메인과 후보 라벨로 시도할 호스트 이름을 만든다.
func reconSubdomainCandidates(root string, names []string) []string {
	root = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
	if root == "" {
		return nil
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name == "" {
			continue
		}
		out = append(out, name+"."+root)
	}
	return out
}

// reconHostResolver 는 정찰용 DNS 조회 인터페이스다(테스트에서 대체 가능).
type reconHostResolver interface {
	lookup(host string) []string
}

// nativeReconResolver 는 기존 recon 코드가 쓰는 dnsx 를 감싼다. 생성 실패 시 nil.
func nativeReconResolver() reconHostResolver {
	r := newReconResolver()
	if r == nil {
		return nil
	}
	return r
}

// resolveReconHosts 는 후보 호스트를 동시 8개·요청 간 100ms 간격으로 A 조회하고, 레코드가
// 있는 것만 돌려준다. halt 가 있으면 조회 전마다 확인해 켜지면 즉시 멈춘다.
func resolveReconHosts(ctx context.Context, r reconHostResolver, hosts []string, perRequest time.Duration, halt *reconHaltChecker) []reconSubdomainHit {
	if r == nil || len(hosts) == 0 {
		return nil
	}
	jobs := make(chan string)
	var (
		mu  sync.Mutex
		out []reconSubdomainHit
		wg  sync.WaitGroup
	)
	go func() {
		defer close(jobs)
		last := time.Time{}
		for _, h := range hosts {
			if halt != nil && halt.check() {
				return
			}
			if gap := reconSubdomainMinGap - time.Since(last); gap > 0 {
				select {
				case <-time.After(gap):
				case <-ctx.Done():
					return
				}
			}
			select {
			case jobs <- h:
			case <-ctx.Done():
				return
			}
			last = time.Now()
		}
	}()
	for i := 0; i < reconSubdomainWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				if halt != nil && halt.check() {
					continue
				}
				ips := r.lookup(host)
				if len(ips) == 0 {
					continue
				}
				mu.Lock()
				out = append(out, reconSubdomainHit{host: host, ips: ips, source: "wordlist"})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

// reconSubdomainNames 는 설정값을 읽어 후보 목록을 만든다(s 설정이 없으면 내장 목록).
func (s *Server) reconSubdomainEnabled() bool {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return false
	}
	return s.m.PG().GetBool(settingReconSubdomainEnabled, true)
}

func (s *Server) reconSubdomainWordlist() string {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return ""
	}
	return reconSubdomainSetting(s.m.PG(), settingReconSubdomainWordlist)
}

// reconSubdomainSetting 은 설정 문자열을 그대로 읽는다(설정 페이지 표시와 열거가 같은 값을 본다).
func reconSubdomainSetting(pg *db.DB, key string) string {
	v, _, _ := pg.GetSetting(key)
	return strings.TrimSpace(v)
}

// reconSubdomainRoots 는 열거 대상 root_domain 목록을 자산에서 뽑는다. IP/사설 호스트는 제외,
// 최대 3개.
func reconSubdomainRoots(as *db.AssetStore, assetIDs []int64) []string {
	if as == nil || len(assetIDs) == 0 {
		return nil
	}
	assets, err := as.GetByIDs(assetIDs)
	if err != nil {
		log.Printf("[recon] 서브도메인 대상 자산 조회 실패: %v", err)
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range assets {
		if a == nil || a.Type != "root_domain" {
			continue
		}
		host := db.DomainKey(a.Domain)
		if host == "" || net.ParseIP(host) != nil || seen[host] || isPrivateReconHost(host) {
			continue
		}
		seen[host] = true
		out = append(out, host)
		if len(out) >= 3 {
			break
		}
	}
	sort.Strings(out)
	return out
}

// reconReusedPolicy 는 collectRecon 과 같은 규칙 묶음(전역 block ∪ 작업 block, 작업 allow)을
// 읽는다. 지문 단계의 reconFPPolicy 를 그대로 재사용한다.
func (s *Server) reconPolicy(as *db.AssetStore, taskID int64) reconFPPolicy {
	policy := reconFPPolicy{}
	if as == nil {
		return policy
	}
	if rules, err := as.ListAssetInterceptRules(); err == nil {
		policy.block = append(policy.block, rules...)
	}
	if tb, ta, err := as.TaskInterceptRulesSplit(taskID); err == nil {
		policy.block = append(policy.block, tb...)
		policy.allow = ta
	}
	return policy
}

// formatReconSubdomainSection 은 열거 결과를 fact detail 용 여러 줄로 만든다.
func formatReconSubdomainSection(root, mode string, hits []reconSubdomainHit, blocked int) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("- %s: %s 방식, %d개 발견", root, mode, len(hits)))
	if blocked > 0 {
		b.WriteString(fmt.Sprintf(" (범위 차단 %d개)", blocked))
	}
	for _, h := range hits {
		b.WriteString("\n  · " + h.host)
		if len(h.ips) > 0 {
			b.WriteString(" → " + strings.Join(h.ips, ", "))
		}
	}
	return b.String()
}

// enumerateReconSubdomains 은 루트 도메인 하나에 대해 subfinder(있으면) 또는 워드리스트
// 폴백으로 후보를 모으고, 게이트를 통과한 것만 UpsertSubdomain 으로 등록한다. 등록된 자산 id
// 와 섹션 텍스트를 돌려준다. DNS 해석기는 인자로 받아 테스트에서 대체할 수 있다.
func (s *Server) enumerateReconSubdomains(ctx context.Context, as *db.AssetStore, taskID int64, policy reconFPPolicy, root string, names []string, resolver reconHostResolver, halt *reconHaltChecker) ([]int64, string, int) {
	var (
		found   []reconSubdomainHit
		mode    string
		blocked int
	)
	halted := func(what string) ([]int64, string, int) {
		return nil, fmt.Sprintf("- %s: %s — 전역 정지 스위치로 중단됨", root, what), 0
	}
	if halt != nil && halt.check() {
		return halted("서브도메인 열거")
	}
	var warnLine string
	if bin := reconSubfinderBinary(); bin != "" {
		hits, err := runReconSubfinder(ctx, bin, root)
		if err != nil {
			log.Printf("[recon] subfinder(%s) 실패, 워드리스트 폴백: %v", root, err)
			warnLine = fmt.Sprintf("\n  · 경고: subfinder 실패(%s) — 워드리스트 폴백 결과", err)
		}
		if len(hits) > 0 {
			found, mode = hits, "subfinder"
			// subfinder 결과에도 IP 를 붙여야 자산 등록 가치가 있다(동시 8, 상한 100).
			hosts := make([]string, 0, len(hits))
			for _, h := range hits {
				hosts = append(hosts, h.host)
			}
			resolved := resolveReconHosts(ctx, resolver, hosts, reconSubdomainTimeout/2, halt)
			found = mergeReconSubdomainResults(root, found, resolved)
		}
	}
	if len(found) == 0 {
		if halt != nil && halt.check() {
			return halted("서브도메인 열거")
		}
		mode = "워드리스트 폴백"
		if resolver == nil {
			return nil, formatReconSubdomainSection(root, mode+"(DNS 해석 불가)", nil, 0) + warnLine, 0
		}
		if len(names) > reconSubdomainMax {
			names = names[:reconSubdomainMax]
		}
		resolved := resolveReconHosts(ctx, resolver, reconSubdomainCandidates(root, names), reconSubdomainTimeout/2, halt)
		found = mergeReconSubdomainResults(root, nil, resolved)
	}
	if len(found) > reconSubdomainMax {
		found = found[:reconSubdomainMax]
	}

	allowed := make([]reconSubdomainHit, 0, len(found))
	for _, h := range found {
		if policy.allowed(h.host, "") {
			allowed = append(allowed, h)
		} else {
			blocked++
		}
	}
	var ids []int64
	registered := make([]reconSubdomainHit, 0, len(allowed))
	for _, h := range allowed {
		id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain: h.host, RecordType: "A", RecordValue: h.ips, TaskID: taskID,
		})
		if err != nil || id <= 0 {
			continue
		}
		_ = as.SetTaskAssetSource(taskID, id, "task", reconSubdomainAssetSummary, nil)
		ids = append(ids, id)
		registered = append(registered, h)
	}
	return ids, formatReconSubdomainSection(root, mode, registered, blocked) + warnLine, blocked
}

// subdomainRecon 은 정찰 fact detail 에 덧붙일 서브도메인 섹션을 만든다. 설정이 꺼져 있거나
// root_domain 자산이 없으면 section 이 빈 문자열이라 기존 동작이 유지된다.
func (s *Server) subdomainRecon(ctx context.Context, taskID int64, as *db.AssetStore, assetIDs []int64) reconSubdomainOutcome {
	if s == nil || as == nil || !s.reconSubdomainEnabled() {
		return reconSubdomainOutcome{}
	}
	roots := reconSubdomainRoots(as, assetIDs)
	if len(roots) == 0 {
		return reconSubdomainOutcome{}
	}
	policy := s.reconPolicy(as, taskID)
	names := reconSubdomainNames(s.reconSubdomainWordlist())
	resolver := nativeReconResolver()
	halt := newReconHaltChecker(s, reconSubdomainWorkers)

	var (
		lines   []string
		assets  []int64
		total   int
		blocked int
	)
	for _, root := range roots {
		if halt.check() {
			lines = append(lines, "- 서브도메인 열거 중단: 전역 정지 스위치로 중단됨")
			break
		}
		if ctx.Err() != nil {
			lines = append(lines, "- 서브도메인 열거 중단: 전체 상한 초과")
			break
		}
		ids, line, blk := s.enumerateReconSubdomains(ctx, as, taskID, policy, root, names, resolver, halt)
		assets = append(assets, ids...)
		blocked += blk
		total += len(ids)
		lines = append(lines, line)
	}
	out := reconSubdomainOutcome{assets: assets, found: total, blocked: blocked}
	if len(lines) == 0 {
		return out
	}
	out.section = fmt.Sprintf("%s (대상 %d개 도메인, 최대 %d개, 상한 %ds, 동시 %d)",
		reconSubdomainSummaryHead, len(roots), reconSubdomainMax, int(reconSubdomainTimeout.Seconds()), reconSubdomainWorkers)
	out.section += "\n" + strings.Join(lines, "\n")
	return out
}
