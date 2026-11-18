# 상류 v0.3.15..v0.3.30 기능 대조 및 우선순위 (2026-11-18)

- 상류: `C:\Users\UserA\AppData\Local\Temp\opencode\artex-upstream`, `bc72232..v0.3.30` no-merge 190커밋 (v0.3.15 정식 릴리스 `e6ec569` 아래 3건 제외).
- 우리: `28e89c5` + 미커밋(history_trim.go, provider.go).

## 1. 공격 성공률 직결 상위 3

### P1. 도구 UA 지문 제거 + 랜덤 브라우저 UA (17c2fc5, 171db40, 570dc1a)
- 문제(실측): `server/recon_fingerprint.go:27` `reconFingerprintUserAgent = "artex-recon/1.0 (+passive-recon)"`, `:209`, `:324`, `server/recon_dirbust.go:166`.
  `agent/tool_http.go:194` "Mozilla/5.0 (compatible; artex-probe)", `agent/tool_webattack.go:73` artex-webattack, `:617` artex-credcheck.
- 상류 해법: `internal/httpidentity/useragent.go`(env `ARTEX_HTTP_USER_AGENT`), `171db40` 20종 풀 랜덤, `traffic.go` sink `Requestheaders`로 빈 UA 억제(Go-http-client 노출 제거).
- 우리 보유: 없음(파일 없음).
- 계획:
  1. `internal/httpidentity/useragent.go` 이식(37+43 LOC).
  2. `server/recon_fingerprint.go`/`recon_dirbust.go`/`agent/tool_http.go`/`tool_webattack.go`: `Header.Set("User-Agent", httpidentity.UserAgent())` — 상류 `570dc1a`의 20종 풀에서 랜덤 선택.
  3. `traffic/traffic.go` sink에 `Requestheaders` 추가(빈 UA 억제).
- 규모: ~120 LOC, 위험 낮음. 효과: WAF/탐지 회피 → probe/공격 요청의 403/차단 감소.

### P2. DeepSeek Search API 웹검색 (7140d14)
- 상류: `agent/deepseek_search.go`(121 LOC) + chat/mainagent/planner/worker에 `deepSeekTools(ws)` 부착. 기존 `web_search`는 DeepSeek anthropic 호환에서 미지원 server tool.
- 우리: `agent/worker.go:30,39,62`에 WebSearchOpts 주석/필드만 있고 `deepseek_search.go` 없음. deepseek-flash 사용 중이라 검색 실질 불가.
- 효과: CVE/프레임워크 PoC 참조 → 성공률 직접 기여. 단 대상이 SPA/표준 웹앱이면 실효 중간.
- 규모: ~180 LOC(파일 이식 + 4개 호출부). 위험 낮음(도구 추가만).

### P3. 보고 UA를 복사하지 않는 OPSEC 프롬프트 꼬리 (2290acf, `agent/prompt.go`)
- 상류: code-owned `opsecPromptBlock`을 렌더 결과 뒤에 강제 부착. -k/verify=False 금지, curl 기본헤더 직행 금지, 트래픽 UA/Cookie 재사용.
- 우리: `agent/prompt.go`에 없음(grep OPSEC 0건). 우리 `head`는 `5b1946c`에서 이미 선점 → 이후 커밋은 clean merge.
- 효과: 증거 재현성(보고서 통과) + 차단 감소. 대상이 JA3 무관 서버면 효과 제한 → 근거 보통.
- 규모: ~40 LOC(블록 + 한국어 번역 + 설정 스위치 생략 가능).

## 2. 중위/제외
| 항목 | 커밋 | 보유 | 판단 |
|---|---|---|---|
| no_result 조기종료(무성과 시 정지) | 997d2d9 | 없음 | 성공률↑ 아님(비용↓). 30분 예산이면 오히려 손해 |
| sidequestion 요약 재시도 | b16958e | 없음 | 부가 채팅용, 본 공격 무관 |
| credential 처리 대화/자동로그인 | 851e3f9 | 없음(auto* 화이트리스트만 있음) | 상류도 autofill 없음 → 근거 부족 |
| 모델 승인 재시도 3회/사람승인 기본 | ed7eda5,b2373b2,d2e7e3a | 없음(intercept/*retry 없음) | 다중모델 교차검증용, 효과 근거 부족 |
| MCP 서버 제공 | 8cf118a,0a0158a | 없음(클라이언트만) | 공격 성공률 무관 |
| go-mitmproxy 1.9.5 socks5 nil panic | 0fed4ba | **이미 있음**(go.mod v1.9.5) | - |
| intercept tool_input 디코드 매칭 | 4d66a84 | **이미 있음** | - |
| 프롬프트 flag 문구 정리 | b855370 | **이미 있음**(planner.go "flag" 1건은 도구설명) | - |
| Repeater/토폴로지/intelligence/UI | 다수 | 없음 | 성공률 무관 |

## 3. 확인 불가
- 상류 190커밋 중 프론트엔드(web/) 변경은 미검토(공격 경로 아님으로 판단).
- `agent/prompt.go` 내용 mojibake로 opsec 블록 전문 정확 판독 불가(구조는 diff로 확인).
- env `ARTEX_HTTP_USER_AGENT`를 DeepSeek 요청에도 적용하는지 미확인(our LLM provider는 별도 경로).
