package server

// 정찰 시드 확장: 등록된 서비스 자산에 대해 흔한 디렉터리/파일 경로를 HEAD 로 확인한다.
// ffuf/gobuster 같은 외부 도구를 쓰지 않고 Go 내장 구현만 쓴다(설정이 단순하고, 응답 본문을
// 저장하지 않으며, 스캔이 아니라 "존재 확인"이 목적이다). 결과는 UpsertEndpoint 로 등록하고
// fact detail 에 섹션으로 덧붙인다(새 fact 금지). 부하가 있으므로 기본은 꺼짐.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/httpidentity"
)

const (
	settingReconDirbustEnabled = "recon_dirbust_enabled"
	settingReconDirbustMax     = "recon_dirbust_max"

	reconDirbustTimeout      = 45 * time.Second
	reconDirbustDefaultMax   = 200
	reconDirbustHardMax      = 200
	reconDirbustWorkers      = 4
	reconDirbustMinGap       = 50 * time.Millisecond
	reconDirbustPerRequest   = 5 * time.Second
	reconDirbustMaxSites     = 4
	reconDirbustSummaryHead  = "디렉토리 발견 결과"
	reconDirbustFoundPerSite = 40
)

// reconDirbustWordlist 는 내장 경로 워드리스트다(선행 슬래시 없이 저장).
var reconDirbustWordlist = []string{
	// 관리/진단
	"admin", "administrator", "adm", "manager", "manage", "management", "console", "panel",
	"admin/login", "wp-admin", "wp-login.php", "login", "logout", "signin", "signup", "register",
	"dashboard", "cp", "controlpanel", "webadmin", "adminpanel", "sysadmin", "root",
	// API/문서
	"api", "api/v1", "api/v2", "api/v3", "api/docs", "api/swagger", "api-docs", "swagger",
	"swagger-ui", "swagger-ui.html", "swagger.json", "openapi.json", "v2/api-docs", "v3/api-docs",
	"docs", "redoc", "graphql", "graphiql", "rest", "rpc", "soap", "wsdl", "jsonrpc",
	"actuator", "actuator/health", "actuator/env", "actuator/info", "actuator/metrics",
	"actuator/mappings", "env", "info", "health", "healthz", "healthcheck", "ready", "readyz",
	"live", "livez", "metrics", "status", "ping", "version", "about",
	// 설정/백업/시크릿
	"config", "config.php", "configuration", "conf", "settings", "setup", "install", "installer",
	"setup.php", "config.json", "config.yml", "config.yaml", "config.xml", "web.config", "appsettings.json",
	"backup", "backups", "bak", "old", "old-backup", "backup.zip", "backup.tar.gz", "backup.sql",
	"db.sql", "dump.sql", "database.sql", "site.zip", "www.zip", "web.zip", "app.zip",
	".git", ".git/config", ".git/HEAD", ".git/index", ".gitignore", ".svn", ".hg", ".bzr",
	".env", ".env.local", ".env.production", ".env.dev", ".env.bak", ".env.old", ".env.example",
	".ds_store", ".htaccess", ".htpasswd", ".travis.yml", ".gitlab-ci.yml", ".aws/credentials",
	"id_rsa", "id_rsa.pub", ".ssh", "credentials", "credentials.json", "secrets", "secret",
	"passwords.txt", "password.txt", "users.txt",
	// 업로드/데이터
	"uploads", "upload", "files", "file", "download", "downloads", "assets", "static", "media",
	"images", "img", "css", "js", "fonts", "audio", "video", "data", "docs-files",
	"logs", "log", "tmp", "temp", "cache", "private", "pub", "public", "storage", "content",
	// 앱/비즈니스
	"app", "apps", "application", "portal", "internal", "intranet", "extranet", "ext",
	"user", "users", "profile", "account", "accounts", "my", "home", "main", "index",
	"search", "sitemap.xml", "robots.txt", "crossdomain.xml", "favicon.ico",
	"phpinfo.php", "info.php", "test.php", "shell.php", "cmd.php", "aspinfo.asp", "server-status",
	"server-info", "phpmyadmin", "pma", "myadmin", "webmail", "mail", "email",
	"jenkins", "gitlab", "jira", "confluence", "wiki", "grafana", "kibana", "prometheus",
	"nacos", "consul", "etcd", "zabbix", "sentry", "rabbitmq", "minio",
	"wordpress", "wp-content", "wp-includes", "wp-json", "drupal", "joomla", "typo3",
	"shop", "store", "cart", "checkout", "order", "orders", "pay", "payment", "invoice",
	"crm", "erp", "oa", "hr", "finance", "report", "reports", "export", "import",
	"debug", "dev", "test", "testing", "staging", "demo", "sandbox", "beta", "new", "old-app",
	"node_modules", "vendor", "src", "lib", "bin", "dist", "build", "target", "releases",
	"crossdomain", "security.txt", ".well-known", ".well-known/security.txt",
	"graphql-playground", "altair", "swagger-resources", "api/health", "api/status",
}

// reconDirbustResult 는 경로 하나의 확인 결과다.
type reconDirbustResult struct {
	path   string
	status int
}

// reconDirbustSite 는 확인 대상 서비스다.
type reconDirbustSite struct {
	assetID int64
	host    string
	base    string
}

// reconDirbustLimit 은 최대 요청 수 설정을 정규화한다(기본 200, 1..200).
func reconDirbustLimit(configured int) int {
	if configured <= 0 {
		return reconDirbustDefaultMax
	}
	if configured > reconDirbustHardMax {
		return reconDirbustHardMax
	}
	return configured
}

// reconDirbustPaths 는 워드리스트를 요청 경로("/admin" 형태)로 바꾸고, 설정 상한까지 자른다.
func reconDirbustPaths(list []string, limit int) []string {
	limit = reconDirbustLimit(limit)
	seen := map[string]bool{}
	out := make([]string, 0, len(list))
	for _, raw := range list {
		p := strings.TrimSpace(raw)
		p = strings.TrimPrefix(p, "/")
		p = strings.TrimSuffix(p, "/")
		if p == "" || strings.ContainsAny(p, " ?#") || len(p) > 120 {
			continue
		}
		p = "/" + p
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// isReconDirbustHit 은 관심 있는 응답인지 본다. 400/404(및 410)는 스킵, 200/301/302/401/403
// 은 결과로 본다. 그 밖의 4xx/5xx 는 노이즈라 버린다.
func isReconDirbustHit(status int) bool {
	switch status {
	case http.StatusOK, http.StatusMovedPermanently, http.StatusFound,
		http.StatusUnauthorized, http.StatusForbidden:
		return true
	}
	return false
}

// buildReconDirbustClient 는 HEAD 위주의 확인용 클라이언트다. 리다이렉트를 따라가지 않고
// (302 자체가 결과 신호), TLS 검증은 생략하며 지문 수집과 코드를 공유하기 위해 같은 것을 쓴다.
func buildReconDirbustClient() *http.Client {
	return buildReconFPClient()
}

// checkReconDirbustPath 는 경로 하나를 HEAD 로 확인한다. HEAD 가 405/501(미지원)이면 GET 1회로
// 한 번만 재시도한다(본문은 버린다). 테스트에서 직접 호출한다.
func checkReconDirbustPath(ctx context.Context, c *http.Client, base, path, ua string) (int, error) {
	status, err := reconDirbustRequest(ctx, c, http.MethodHead, base+path, ua)
	if err != nil {
		return 0, err
	}
	if status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
		return reconDirbustRequest(ctx, c, http.MethodGet, base+path, ua)
	}
	return status, nil
}

// reconDirbustRequest 는 메서드 하나로 URL 을 호출하고 상태코드만 돌려준다(본문 버림).
func reconDirbustRequest(ctx context.Context, c *http.Client, method, rawURL, ua string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, reconFingerprintBodyCap))
	resp.Body.Close()
	return resp.StatusCode, nil
}

// runReconDirbust 는 한 사이트에 대해 경로 목록을 동시 4개·50ms 간격·요청당 5초 상한으로
// 확인하고, 관심 상태의 경로만 돌려준다. halt 가 있으면 요청 전마다 확인해 켜지면 즉시 멈춘다.
func runReconDirbust(ctx context.Context, c *http.Client, site reconDirbustSite, paths []string, maxRequests int, halt *reconHaltChecker) []reconDirbustResult {
	if len(paths) > maxRequests {
		paths = paths[:maxRequests]
	}
	jobs := make(chan string)
	var (
		mu  sync.Mutex
		out []reconDirbustResult
		wg  sync.WaitGroup
	)
	ua := httpidentity.UserAgent()
	go func() {
		defer close(jobs)
		var last time.Time
		for _, p := range paths {
			if halt != nil && halt.check() {
				return
			}
			if gap := reconDirbustMinGap - time.Since(last); gap > 0 {
				select {
				case <-time.After(gap):
				case <-ctx.Done():
					return
				}
			}
			select {
			case jobs <- p:
			case <-ctx.Done():
				return
			}
			last = time.Now()
		}
	}()
	for i := 0; i < reconDirbustWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				if halt != nil && halt.check() {
					continue
				}
				reqCtx, cancel := context.WithTimeout(ctx, reconDirbustPerRequest)
				status, err := checkReconDirbustPath(reqCtx, c, site.base, p, ua)
				cancel()
				if err != nil || !isReconDirbustHit(status) {
					continue
				}
				mu.Lock()
				out = append(out, reconDirbustResult{path: p, status: status})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// reconDirbustEnabled 은 디렉토리 발견을 할지 여부다. 부하가 크므로 설정이 없으면 꺼진 것으로 본다.
func (s *Server) reconDirbustEnabled() bool {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return false
	}
	return s.m.PG().GetBool(settingReconDirbustEnabled, false)
}

// reconDirbustMaxRequests 는 최대 요청 수 설정(기본 200)이다.
func (s *Server) reconDirbustMaxRequests() int {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return reconDirbustDefaultMax
	}
	if v, ok, err := s.m.PG().GetSetting(settingReconDirbustMax); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return reconDirbustLimit(n)
		}
	}
	return reconDirbustDefaultMax
}

// reconDirbustSites 는 디렉토리 확인 대상 서비스를 자산에서 뽑는다(웹 자산만, 최대 4개).
func reconDirbustSites(as *db.AssetStore, assetIDs []int64) []reconDirbustSite {
	if as == nil || len(assetIDs) == 0 {
		return nil
	}
	assets, err := as.GetByIDs(assetIDs)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []reconDirbustSite
	for _, a := range assets {
		if a == nil || a.Type != "service" || !isWebReconAsset(a) || a.URL == "" {
			continue
		}
		base := reconBaseURL(a.URL)
		if base == "" || seen[base] {
			continue
		}
		seen[base] = true
		out = append(out, reconDirbustSite{assetID: a.ID, host: strings.ToLower(a.Domain), base: base})
		if len(out) >= reconDirbustMaxSites {
			break
		}
	}
	return out
}

// dirbustRecon 은 정찰 fact detail 에 덧붙일 디렉토리 발견 섹션을 만든다. 설정이 꺼져 있으면
// section 이 빈 문자열이라 기존 동작이 유지된다(기본값 false).
func (s *Server) dirbustRecon(ctx context.Context, taskID int64, as *db.AssetStore, assetIDs []int64) reconDirbustOutcome {
	if s == nil || as == nil || !s.reconDirbustEnabled() {
		return reconDirbustOutcome{}
	}
	sites := reconDirbustSites(as, assetIDs)
	if len(sites) == 0 {
		return reconDirbustOutcome{}
	}
	policy := s.reconPolicy(as, taskID)
	limit := s.reconDirbustMaxRequests()
	paths := reconDirbustPaths(reconDirbustWordlist, limit)
	client := buildReconDirbustClient()
	halt := newReconHaltChecker(s, reconDirbustWorkers)

	out := reconDirbustOutcome{}
	var lines []string
	for _, site := range sites {
		if halt.check() {
			lines = append(lines, "- 디렉토리 발견 중단: 전역 정지 스위치로 중단됨")
			break
		}
		if ctx.Err() != nil {
			lines = append(lines, "- 디렉토리 발견 중단: 전체 상한 초과")
			break
		}
		if !policy.allowed(site.host, site.base+"/") {
			out.blocked++
			lines = append(lines, fmt.Sprintf("- %s: 범위 규칙으로 차단되어 생략", site.base))
			continue
		}
		results := runReconDirbust(ctx, client, site, paths, limit, halt)
		out.probed += len(paths)
		interrupted := halt.check()
		if len(results) == 0 {
			if interrupted {
				lines = append(lines, "- 디렉토리 발견 중단: 전역 정지 스위치로 중단됨")
				break
			}
			lines = append(lines, fmt.Sprintf("- %s: 발견 없음 (%d개 경로 확인)", site.base, len(paths)))
			continue
		}
		found := results
		if len(found) > reconDirbustFoundPerSite {
			found = found[:reconDirbustFoundPerSite]
		}
		var bits []string
		for _, r := range found {
			bits = append(bits, fmt.Sprintf("%s → %d", r.path, r.status))
			rawURL := site.base + r.path
			id, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: rawURL, Method: http.MethodHead, TaskID: taskID})
			if err != nil || id <= 0 {
				continue
			}
			_ = as.SetTaskAssetSource(taskID, id, "task", reconDirbustAssetSummary, nil)
			out.assets = append(out.assets, id)
		}
		out.found += len(found)
		line := fmt.Sprintf("- %s: %d개 발견 (확인 %d개)", site.base, len(results), len(paths))
		if len(results) > len(found) {
			line += fmt.Sprintf(", 상위 %d개만 기록", len(found))
		}
		line += "\n  · " + strings.Join(bits, "\n  · ")
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return out
	}
	out.section = fmt.Sprintf("%s (대상 %d개, 최대 %d요청, 상한 %ds, 동시 %d, 요청 간격 %dms)",
		reconDirbustSummaryHead, len(sites), limit, int(reconDirbustTimeout.Seconds()),
		reconDirbustWorkers, reconDirbustMinGap.Milliseconds())
	if out.blocked > 0 {
		out.section += fmt.Sprintf(", 범위 차단 %d개", out.blocked)
	}
	out.section += "\n" + strings.Join(lines, "\n")
	return out
}

// reconDirbustOutcome 은 디렉토리 발견 전체 결과다.
type reconDirbustOutcome struct {
	section string
	assets  []int64
	found   int
	probed  int
	blocked int
}
