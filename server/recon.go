package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

// reconExtendTimeout 은 서브도메인 열거 + 디렉토리 발견 단계 전체의 상한이다. 각 단계는
// 자기 상한(60s/45s)으로 한 번 더 잘린다.
const reconExtendTimeout = 2 * time.Minute

// settingReconSeedEnabled 는 태스크 최초 실행 시 목표 텍스트에서 호스트를 뽑아 자산 그래프에
// 정찰 시드를 넣을지 여부다. 키가 없으면 켜진 것으로 본다(db.GetBool 기본값 true).
const settingReconSeedEnabled = "recon_seed_enabled"

// settingReconFingerprintEnabled 는 시드 등록 뒤 등록된 서비스의 HTTP 지문(비파괴 GET 1회)과
// 흔한 노출 경로 확인을 할지 여부다. 키가 없으면 켜진 것으로 본다.
const settingReconFingerprintEnabled = "recon_fingerprint_enabled"

// settingReconFingerprintTimeoutSecs 는 지문 수집 전체 상한(초)이다. 키가 없으면 기본 60초.
const settingReconFingerprintTimeoutSecs = "recon_fingerprint_timeout_seconds"

const (
	reconFactOrigin  = "system"
	reconDNSTimeout  = 4
	reconMaxTargets  = 20
	reconFactSummary = "정찰 시드: %d개 자산 등록"
)

const (
	reconFingerprintTimeoutDefault = 60
	reconMaxFingerprintSites       = 8 // 지문 수집 대상 service 상한(폭주 방지)
	reconFingerprintWorkers        = 4 // 동시 요청 수
	reconFingerprintPerRequest     = 5 // 요청 1건 타임아웃(초)
	reconFingerprintMinGap         = 100 * time.Millisecond
	reconFingerprintBodyCap        = 256 << 10
	reconFingerprintUAPrefix       = "artex-recon/1.0"

	reconFingerprintSummaryHeader = "지문 수집 결과"
)

// reconExposedPaths 는 "흔한 노출 경로" 확인 목록이다. GET 1회로 상태코드/길이만 보고,
// 200 이면 fact 에 노출 후보로 남긴다(finding 이 아니다). 내용은 절대 저장하지 않는다.
var reconExposedPaths = []string{
	"/robots.txt",
	"/.well-known/security.txt",
	"/sitemap.xml",
	"/.git/HEAD",
	"/server-status",
	"/.env",
	"/actuator/health",
}

// reconTechHints 는 리소스 경로/헤더/쿠키 이름에서 기술 스택을 추정하는 부분 문자열 목록이다.
var reconTechHints = []struct {
	needles []string
	tech    string
}{
	{[]string{"jquery"}, "jquery"},
	{[]string{"bootstrap"}, "bootstrap"},
	{[]string{"react"}, "react"},
	{[]string{"vue"}, "vue"},
	{[]string{"_next", "/next/"}, "next.js"},
	{[]string{"angular"}, "angular"},
	{[]string{"wp-content", "wordpress"}, "wordpress"},
	{[]string{"drupal"}, "drupal"},
	{[]string{"_nuxt"}, "nuxt"},
	{[]string{"svelte"}, "svelte"},
}

var (
	reconReURL    = regexp.MustCompile(`https?://[^\s'"<>()\\[\],，。；;]+`)
	reconReIP     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reconReDomain = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b`)
	reconReLocal  = regexp.MustCompile(`\b([a-zA-Z0-9-]+\.localhost|localhost)\b`)
	reconReLabel  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
	reconReTLD    = regexp.MustCompile(`^[a-z]{2,}$`)
	// 파일 확장자와 같은 TLD 는 도메인이 아니라 파일명 조각(README.md, main.go)이다.
	reconFileExts = map[string]bool{
		"md": true, "go": true, "py": true, "js": true, "ts": true, "json": true, "yaml": true,
		"yml": true, "txt": true, "log": true, "exe": true, "sh": true, "bat": true, "png": true,
		"jpg": true, "jpeg": true, "gif": true, "svg": true, "html": true, "htm": true, "css": true,
		"zip": true, "tar": true, "gz": true, "pdf": true, "doc": true, "docx": true,
	}
	reconPrivateNets = func() []*net.IPNet {
		var out []*net.IPNet
		for _, c := range []string{
			"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
			"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
		} {
			if _, n, err := net.ParseCIDR(c); err == nil {
				out = append(out, n)
			}
		}
		return out
	}()
)

// reconTarget is one host candidate pulled out of free goal text.
type reconTarget struct {
	host   string // lowercase; no scheme/port/path
	url    string // full URL when the text carried one (scheme + host[:port])
	scheme string
	port   int
	isIP   bool
}

// isPrivateReconHost 는 자동 등록은 하되 "사설/루프백"으로 별도 표기해야 하는 호스트인지 판단한다.
func isPrivateReconHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "local" || h == "localdomain" {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range reconPrivateNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// validReconHost 필터: 도메인처럼 보이나 확장자/키워드인 조각(README.md, main.go 등)과
// IP 오타(999.1.1.1)를 걸러낸다.
func validReconHost(host string, isIP bool) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || len(h) > 253 {
		return false
	}
	if isIP {
		return net.ParseIP(h) != nil
	}
	var labels []string
	for _, piece := range strings.Split(h, ".") {
		if piece == "localhost" {
			return true
		}
		if piece != "" {
			labels = append(labels, piece)
		}
	}
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if len(l) > 63 || !reconReLabel.MatchString(l) {
			return false
		}
	}
	tld := labels[len(labels)-1]
	if !reconReTLD.MatchString(tld) || reconFileExts[tld] {
		return false
	}
	return true
}

// extractReconTargets 는 목표/설명 텍스트에서 URL/IP/도메인 후보를 뽑아 중복 제거해 돌려준다.
// URL 이 먼저 수집되므로 같은 호스트가 bare 도메인으로 다시 나와도 URL 정보가 유지된다.
func extractReconTargets(text string) []reconTarget {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	out := make([]reconTarget, 0, 8)
	seen := map[string]int{} // host -> index in out

	add := func(t reconTarget) {
		if !validReconHost(t.host, t.isIP) {
			return
		}
		if i, ok := seen[t.host]; ok {
			if out[i].url == "" && t.url != "" {
				out[i] = t
			}
			return
		}
		seen[t.host] = len(out)
		out = append(out, t)
	}

	for _, raw := range reconReURL.FindAllString(text, -1) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:!?"))
		if err != nil || u.Hostname() == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		normalized := *u
		normalized.Host = strings.ToLower(u.Host)
		add(reconTarget{host: host, url: normalized.String(), scheme: scheme,
			port: portOr(u.Port(), defaultPort(scheme)), isIP: net.ParseIP(host) != nil})
	}
	// IP 리터럴은 정확히 4개의 옥텟으로만 인정한다(도메인 정규식이 203.0.113.7 을 도메인처럼
	// 물어도 여기서 IP 로 먼저 등록되며, 뒤의 도메인 루프는 IP 를 건너뛴다).
	for _, ip := range reconReIP.FindAllString(text, -1) {
		add(reconTarget{host: ip, isIP: true})
	}
	for _, d := range reconReDomain.FindAllString(text, -1) {
		host := strings.ToLower(strings.TrimSuffix(d, "."))
		if net.ParseIP(host) != nil {
			continue
		}
		add(reconTarget{host: host})
	}
	// `localhost:3000` 같은 host:port 표기는 도메인 정규식이 `:port` 때문에 매치를 포기하므로
	// 여기서 따로 줍는다(localhost 는 TLD 가 없어 도메인 정규식으로는 원래 못 잡는다).
	for _, m := range reconReLocal.FindAllString(text, -1) {
		add(reconTarget{host: strings.ToLower(m)})
	}
	if len(out) > reconMaxTargets {
		out = out[:reconMaxTargets]
	}
	return out
}

// reconResolver 는 도메인 → A/AAAA 를 푼다. nil 이면 DNS 단계를 건너뛴다.
type reconResolver interface {
	lookup(host string) []string
}

type dnsxReconResolver struct{ x *dnsx.DNSX }

func (r dnsxReconResolver) lookup(host string) []string {
	data, err := r.x.QueryMultiple(host)
	if err != nil || data == nil {
		return nil
	}
	return append(append([]string{}, data.A...), data.AAAA...)
}

func newReconResolver() reconResolver {
	x, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA},
		Timeout:       reconDNSTimeout,
	})
	if err != nil {
		log.Printf("[recon] dnsx 初始化 실패, DNS 해석 생략: %v", err)
		return nil
	}
	return dnsxReconResolver{x: x}
}

func (s *Server) reconSeedEnabled() bool {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return false
	}
	return s.m.PG().GetBool(settingReconSeedEnabled, true)
}

// reconFingerprintEnabled 은 정찰 시드 이후 지문 수집(HTTP 관찰)을 할지 여부다. 기본 켜짐.
func (s *Server) reconFingerprintEnabled() bool {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return false
	}
	return s.m.PG().GetBool(settingReconFingerprintEnabled, true)
}

// reconFingerprintTimeout 은 지문 수집 전체 상한(초)이다. 설정이 없거나 비정상이면 기본값.
func (s *Server) reconFingerprintTimeout() time.Duration {
	secs := reconFingerprintTimeoutDefault
	if s != nil && s.m != nil && s.m.PG() != nil {
		if v, ok, err := s.m.PG().GetSetting(settingReconFingerprintTimeoutSecs); err == nil && ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n <= 600 {
				secs = n
			}
		}
	}
	return time.Duration(secs) * time.Second
}

// mustParseTaskID 는 Task.ID(십진 문자열)을 int64 로 바꾼다. 실패하면 0.
func mustParseTaskID(raw string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

type reconCounters struct {
	blocked int
	failed  int
}

// haltGatedResolver wraps a recon resolver so every DNS lookup stops once the
// global halt switch is on. It is the only outbound step inside collectRecon.
type haltGatedResolver struct {
	inner reconResolver
	halt  *reconHaltChecker
}

func (r haltGatedResolver) lookup(host string) []string {
	if r.halt != nil && r.halt.check() {
		return nil
	}
	if r.inner == nil {
		return nil
	}
	return r.inner.lookup(host)
}

// collectRecon 은 후보마다 자산 게이트를 먼저 통과시킨 뒤 자산을 등록하고, 요약 줄과 등록된
// 자산 id 를 모은다. DB 쓰기만 하며 fact 작성은 호출자(seedRecon)가 한다.
func (s *Server) collectRecon(taskID int64, goal string, as *db.AssetStore, resolver reconResolver) (lines []string, assetIDs []int64, c reconCounters) {
	targets := extractReconTargets(goal)
	if len(targets) == 0 {
		return nil, nil, c
	}
	// 拦截规则 = 全局 ∪ 任务级 block；允许规则 = 任务级 allow (agent/tools_insert.go 와 동일 순서).
	blockRules, err := as.ListAssetInterceptRules()
	if err != nil {
		log.Printf("[recon] task %d: 자산 차단 규칙 읽기 실패, 이번 시드에서 게이트 판정 생략: %v", taskID, err)
		blockRules = nil
	}
	var allowRules []db.AssetInterceptRule
	if tb, ta, err := as.TaskInterceptRulesSplit(taskID); err == nil {
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}

	for _, t := range targets {
		var domains, ips, urls []string
		if t.isIP {
			ips = []string{t.host}
		} else {
			domains = []string{t.host}
		}
		if t.url != "" {
			urls = []string{t.url}
		}
		if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			c.blocked++
			lines = append(lines, fmt.Sprintf("- %s: 건너뜀 (%s)", t.host, d.Reason))
			continue
		}

		var ids []int64
		var dnsIPs []string
		if t.isIP {
			id, err := as.UpsertIP(db.UpsertIPReq{IP: t.host, TaskID: taskID})
			if err != nil || id <= 0 {
				c.failed++
				lines = append(lines, fmt.Sprintf("- %s: IP 등록 실패", t.host))
				continue
			}
			ids = append(ids, id)
		} else {
			if resolver != nil {
				dnsIPs = resolver.lookup(t.host)
			}
			var rootID int64
			if t.url != "" {
				rootID, err = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: t.url, TaskID: taskID})
				if err == nil && rootID > 0 {
					_ = as.AddAutoScope(taskID, "service", t.host, t.url, "")
				}
			}
			if err != nil || rootID <= 0 {
				rootID, err = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: t.host, TaskID: taskID})
			}
			if err != nil || rootID <= 0 {
				c.failed++
				lines = append(lines, fmt.Sprintf("- %s: 도메인 등록 실패", t.host))
				continue
			}
			ids = append(ids, rootID)
			if len(dnsIPs) > 0 {
				for _, ip := range dnsIPs {
					id, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: []string{t.host}, TaskID: taskID})
					if err == nil && id > 0 {
						ids = append(ids, id)
					}
				}
				if id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: t.host, RecordType: "A", RecordValue: dnsIPs, TaskID: taskID}); err == nil && id > 0 {
					ids = append(ids, id)
				}
			}
		}
		for _, id := range ids {
			_ = as.SetTaskAssetSource(taskID, id, "task", taskAssetSourceTaskSummary, nil)
			assetIDs = append(assetIDs, id)
		}
		switch {
		case t.isIP:
			lines = append(lines, fmt.Sprintf("- %s: IP 자산 등록", t.host))
		case len(dnsIPs) > 0:
			lines = append(lines, fmt.Sprintf("- %s: 자산 등록 + DNS %s", t.host, strings.Join(dnsIPs, ", ")))
		case resolver == nil:
			lines = append(lines, fmt.Sprintf("- %s: 자산 등록 (DNS 해석 불가)", t.host))
		default:
			lines = append(lines, fmt.Sprintf("- %s: 자산 등록 (DNS 해석 결과 없음)", t.host))
		}
		if isPrivateReconHost(t.host) {
			lines = append(lines, fmt.Sprintf("  · %s 는 사설/루프백 주소다: 자동 등록했지만 실제 도달성·범위(scope)를 먼저 확인하라", t.host))
		}
	}
	return lines, assetIDs, c
}

// seedReconOnLaunch 는 launchTask(생성/스폰 공통 경로)에서 첫 실행 직전에 정찰 시드를 넣는다.
// 엔진 시작(startTaskEngine)보다 먼저 실행되므로 planner 첫 라운드가 이 fact 와 자산을 본다.
// 자식 태스크는 부모 그래프를 상속하므로 대상 태스크에 이미 fact 가 있으면 생략한다.
// best-effort: 실패해도 태스크 실행은 계속된다.
func (s *Server) seedReconOnLaunch(t *Task, seedText string) {
	if s == nil || t == nil || t.Store == nil {
		return
	}
	taskID := mustParseTaskID(t.ID)
	if taskID <= 0 {
		return
	}
	// The graph always carries an origin fact, so "has facts" cannot gate this:
	// only a prior recon seed (identified by its summary) means recon already ran.
	if facts, err := t.Store.ListByKind(db.KindFact, 200); err == nil {
		for _, f := range facts {
			var p struct {
				Summary string `json:"summary"`
			}
			if json.Unmarshal(f.Payload, &p) == nil && strings.Contains(p.Summary, "정찰 시드") {
				return
			}
		}
	}
	if err := s.seedRecon(taskID, seedText, s.m.Assets(), t.Store); err != nil {
		log.Printf("[recon] task %d: 정찰 시드 실패(계속 진행): %v", taskID, err)
	}
}

// reconHaltReadTTL 은 정찰 단계가 전역 정지 스위치를 다시 읽는 최소 간격이다. 요청마다 DB 를
// 때리지 않으면서, 스위치를 켠 뒤 최대 1초 안에 정찰이 멈추게 한다.
const reconHaltReadTTL = time.Second

// reconHaltChecker 는 정찰 각 단계의 요청 전에 global_scan_halt 를 확인한다. 여러 워커
// goroutine 이 동시에 읽으므로 mutex 로 캐시를 보호한다.
type reconHaltChecker struct {
	s        *Server
	every    int // 요청 5회마다 한 번씩 확인(0 이면 매번)
	n        int // 다음 확인까지 남은 요청 수
	halted   bool
	lastRead time.Time
	mu       sync.Mutex
}

func newReconHaltChecker(s *Server, every int) *reconHaltChecker {
	return &reconHaltChecker{s: s, every: every}
}

// check 는 요청 하나를 보내도 되는지 본다. 스위치 읽기는 reconHaltReadTTL 캐시로 묶고,
// every 개 요청마다 확인한다. 한 번 true 를 본 뒤에는 계속 true 를 돌려준다.
func (h *reconHaltChecker) check() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.halted {
		return true
	}
	if h.n > 0 {
		h.n--
		return false
	}
	h.n = h.every
	if time.Since(h.lastRead) >= reconHaltReadTTL {
		h.lastRead = time.Now()
		h.halted = h.s != nil && h.s.globalScanHalt()
	}
	return h.halted
}

// dedupeReconIDs 는 자산 id 목록의 중복을 없앤다(지문 수집 결과를 합치면서 생길 수 있다).
func dedupeReconIDs(ids []int64) []int64 {
	seen := make(map[int64]bool, len(ids))
	out := ids[:0]
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// seedRecon 은 첫 실행 직후 planner 가 빈 그래프에서 시작하지 않도록 목표 텍스트에서 호스트를
// 뽑아 자산 그래프에 등록하고 DNS 결과를 IP 자산과 잇은 뒤, 초기 fact 1건을 남긴다.
// 대상이 하나도 없으면 조용히 no-op. ts 가 nil 이면 자산 등록만 하고 fact 는 쓰지 않는다.
func (s *Server) seedRecon(taskID int64, goal string, as *db.AssetStore, ts *db.ExplorationStore) error {
	if s == nil || taskID <= 0 || as == nil {
		return nil
	}
	if !s.reconSeedEnabled() {
		// 설정이 꺼져 있으면 정찰 시드(자산 등록 + 시작 fact)를 모두 건너뛴다. 이 검사가 없으면
		// recon_seed_enabled=false 인데도 정찰 fact 가 계속 쌓인다.
		return nil
	}
	if len(extractReconTargets(goal)) == 0 {
		return nil
	}
	// Global halt covers the entry points too: a new task must not perform DNS
	// resolution or asset registration while the operator has stopped all
	// outbound work. Checked before collectRecon, which is what actually queries.
	if s.globalScanHalt() {
		log.Printf("[recon] task %d: 전역 정지 스위치가 켜져 있어 정찰을 건너뜁니다", taskID)
		if ts != nil {
			if origin, _ := ts.OriginFactID(); origin > 0 {
				_, _ = ts.AddNode(db.KindFact, map[string]any{
					"summary":    "정찰 시드 건너뜀: 전역 정지 스위치",
					"detail":     "global_scan_halt=true 인 동안에는 정찰(자산 등록·DNS·지문)을 실행하지 않습니다.",
					"confidence": "observed",
				}, 5, "confirmed", reconFactOrigin, nil)
			}
		}
		return nil
	}
	// The resolver performs the only outbound work in collectRecon (DNS lookups),
	// so it carries the same halt check the later stages use.
	halt := newReconHaltChecker(s, 1)
	lines, assetIDs, c := s.collectRecon(taskID, goal, as, haltGatedResolver{inner: newReconResolver(), halt: halt})
	if ts == nil {
		return nil
	}
	reconCtx, cancel := context.WithTimeout(context.Background(), reconExtendTimeout)
	defer cancel()
	if len(assetIDs) == 0 {
		lines = append(lines, fmt.Sprintf("등록된 자산 없음 (차단 %d건, 실패 %d건)", c.blocked, c.failed))
	}
	// 관찰 단계: 등록된 웹 자산의 HTTP 지문 + 흔한 노출 경로(비파괴 GET). 결과는 아래 fact
	// detail 에 덧붙이기만 한다(별도 fact 를 만들지 않는다).
	fp := s.fingerprintRecon(reconCtx, taskID, as, assetIDs, extractReconTargets(goal))
	if fp.section != "" {
		lines = append(lines, fp.section)
	}
	// 지문 수집으로 관찰(응답 수신)된 서비스만 fact 앵커에 추가한다.
	assetIDs = dedupeReconIDs(append(assetIDs, fp.touched...))
	// 확장 단계: root_domain 서브도메인 열거 + service 디렉토리 발견. 둘 다 설정 스위치가 있고
	// 결과는 같은 fact 의 detail 에 섹션으로만 덧붙인다. 생성된 자산은 앵커 대상에 넣는다.
	sd := s.subdomainRecon(reconCtx, taskID, as, assetIDs)
	if sd.section != "" {
		lines = append(lines, sd.section)
	}
	dbOut := s.dirbustRecon(reconCtx, taskID, as, assetIDs)
	if dbOut.section != "" {
		lines = append(lines, dbOut.section)
	}
	assetIDs = dedupeReconIDs(append(assetIDs, append(sd.assets, dbOut.assets...)...))
	// lineage/provenance: 작업 시작 fact 에 등록 자산을 앵커링(자산 그래프는 전역 공유).
	if origin, _ := ts.OriginFactID(); origin > 0 {
		_ = ts.AnchorAll(origin, assetIDs)
	}
	id, err := ts.AddNode(db.KindFact, map[string]any{
		"summary":    fmt.Sprintf(reconFactSummary, len(assetIDs)),
		"detail":     strings.Join(lines, "\n"),
		"confidence": "observed",
	}, 5, "confirmed", reconFactOrigin, assetIDs)
	if err != nil {
		log.Printf("[recon] task %d: 초기 fact 작성 실패: %v", taskID, err)
		return err
	}
	log.Printf("[recon] task %d: 정찰 시드 자산 %d건 등록(차단 %d), 초기 fact #%d 작성", taskID, len(assetIDs), c.blocked, id)
	return nil
}
