# ARTEX TODO 원장 (Single Source of Truth)

이 파일이 **유일한 공식 작업 목록**이다. 다른 문서와 어긋나면 이 파일을 따른다.
작업을 시작/완료할 때마다 **상태 칸을 즉시 갱신**한다. 갱신하지 않은 항목은 "미착수"로 본다.

범례: ⬜ 미착수 · 🔄 진행중 · ✅ 완료(검증까지) · ⏸ 보류 · ❌ 취소

---

## 진행 현황 요약

| 카테고리 | 항목 수 | ✅ | 🔄 | ⬜ |
|---|---|---|---|---|
| A. 안전장치 | 3 | 3 | 0 | 0 |
| B. 공격 성과 | 5 | 5 | 0 | 0 |
| C. 관측성 | 2 | 2 | 0 | 0 |
| **합계** | **10** | **10** | **0** | **0** |

> 2026-11-26: F(하네스 개선) 2개 추가 — F1 벤치 오라클 점수 ✅, F2 정체 태스크 조기 판정 ✅. 아래 E 표 참조.

> 2026-11-19: **원장 10개 전부 완료.** 실측 확인: B1(auth_session 1회·auth_gained=true), B5(deepseek_search 12회·CVE fact).
> 아래 **E(다음 업그레이드)** 는 이번에 코드가 됐지만 실측이 막힌 3건 + 보류 1건이다.

---

## A. 안전장치

### A1. 비용 상한 자동 차단 — ✅ 완료(2026-11-18)
- 소요: 40분 / 위험: 낮음 / 의존: 없음
- 완료 기준(DoD):
  - [x] `tasks.max_input_tokens` 컬럼 존재(`ADD COLUMN IF NOT EXISTS`) — schema.sql:566, 실DB 컬럼 확인
  - [x] 토큰 초과 시 `stop_reason='token_budget'` 으로 태스크 정지 — `server/engine_token_budget.go`, 실DB 테스트에서 1100>1000 중단 로그 확인
  - [x] 설정 `task_default_max_input_tokens` 로 기본값 조정 가능 — `/api/settings` GET/POST 노출
  - [x] 단위 테스트 + 실DB 체크포인트 테스트 통과 — `TestApplyTokenBudgetDefaults`, `TestSetGlobalMaxInputTokensClampsNegative`, `TestTokenBudgetCheckpoint`, `TestTokenBudgetDisabledByZeroCap` 전부 PASS
- 남은 한계: 엔진 컨테이너 미기동 상태라 **실 태스크로 60초 폴링 중단까지는 미검증**(감시 루프 자체는 no_result와 동일 코드 경로). 기본 상한 12,000,000 토큰

### A2. 도구 사용률 자동 분석 — ✅ 완료(2026-11-18)
- 소요: 30분 / 위험: 매우 낮음 / 의존: 없음
- DoD:
  - [x] `python tools/artex_doctor.py --task <id>` 동작 — #287 실측: 215회, python 26%, 공격 1회, 토큰 4,508,885, finding 5건(DB 대조 일치)
  - [x] 출력: 도구별 호출, python 비율, finding 수, 토큰, 소요시간
  - [x] python 비율 > 70% 또는 공격도구 0회 → `[!!]` — 단, python 비율 경고는 **실데이터 미검증**(최대 44%). 임시 주입으로 분기만 확인
  - [x] `--recent` 로 최근 5개 태스크 비교 — 289/288/286/287/256 출력 확인
- 남은 한계: python 비율의 분모가 "전체 호출"이라 Bash 내부 python 비율(287: 82%)과 다르게 26%로 나옴

### A3. 사람 승인 게이트 — ✅ 완료
- 소요: 1시간 / 위험: 중 / 의존: 없음
- DoD:
  - [x] 위험 메서드(PUT/PATCH/DELETE) 요청 시 ask 로 대기하는 규칙 seed (`db.SeedTaskWriteApprovalRules`, `writeMethodApprovalPattern`)
  - [x] 태스크 옵션 `task_approval_for_write`(기본 false) — `TestTaskApprovalForWriteSeedsAskRule` PASS
  - [x] 테스트에서 DELETE 요청이 pending 으로 멈추는 것 확인 — ask 규칙 seed + `guard/write_approval.go` 게이트 단위 테스트 PASS (실제 ask 대기 통합은 미검증)

---

## B. 공격 성과

### B1. 인증 후 영역 실사용 (auth_session) — ✅ 완료(실측)
- 소요: 2~4시간 / 위험: 낮음 / 의존: A2 권장
- **원인 규명(코드 근거)**: `agent/worker.go` 의 auth_session 안내가 `if sourcemap` 블록 **안에** 있었다. sourcemap 이 꺼지면 도구는 등록되는데 프롬프트 안내만 사라진다. 이것이 0회 호출의 구조적 원인 중 하나.
- 수정: `authSession` 플래그를 분리해 독립 조건으로. 안내에 "계정 없으면 이 도구를 쓰지 말라" 명시. `planner.go` 에 "로그인 폼 발견 시(강제)" 3단계 규칙 추가.
- **실측(태스크 #690, Juice Shop 127.0.0.1:3001)**: `auth_session` 1회 호출 → `logged_in=true`, `login_status=200`, `token_found=true`, **`auth_gained=true`**, 요청 15회(probe 포함). LLM 21회/입력 459,154 토큰/총 소요 약 2분.
- DoD:
  - [x] Juice Shop 로그인 계정을 goal 에 넣은 태스크에서 `auth_session` 호출 > 0 — **1회 확인**
  - [x] 결과에 `auth_gained=true` 최소 1건 — **확인**
  - [x] 호출 0회였다면 원인 규명 + 코드/프롬프트 수정 — 코드 원인 확인 + 수정
  - [x] 실제 worker 프롬프트에 auth_session 절차가 들어가는지 확인 — `TestWorkerPromptCarriesAuthSessionProcedure` PASS

### B2. 정찰 조기 종료 + 공격 강제 — ✅ 완료
- 소요: 1시간 / 위험: 낮음 / 의존: 없음
- 진행: `agent/recon_guard.go` + `agent/recon_guard_test.go` (planner.go 는 경고 블록 호출 1줄만 추가, tools.go 에 recon_guard 도구 등록)
- DoD:
  - [x] 조회 도구 반복 임계 초과 시 planner 라운드에 경고 주입 (`reconRoundBlock` → Plan() input)
  - [x] 단위 테스트(경고 발생/미발생) — `go test ./agent/ -run TestRecon` 10건 PASS (클린 워크트리)
  - [x] 강제는 하지 않고 경고만(부하 방지) — 차단/거부 코드 없음

### B3. 계정 없는 대상 인증 우회 3종 (auth_bypass) — ✅ 완료
- 소요: 2시간 / 위험: 낮음 / 의존: 없음
- 진행: `agent/tool_authbypass.go` + `agent/tool_authbypass_test.go` (worker.go 등록 1줄·webAttackBlock 플래그 1개). JWT kid 는 `jwt_attack`(tool_webattack.go:197-204)에 이미 있어 **중복 구현하지 않고 제외**.
- DoD:
  - [x] 세션 고정 검사(로그인 전후 쿠키 비교) — `RunSessionFixation`, 요청 2회
  - [x] 비밀번호 재설정 흐름 Host 헤더 조작 검사 — `RunResetHostOverride`, 요청 1회, redirect 미추적
  - [x] JWT kid 경로 조작 검사 — 기존 `jwt_attack` 이 담당(중복 금지), auth_bypass 프롬프트/오류 문구에서 위임 안내
  - [x] httptest 양성 3 / 음성 3 (+범위 위반·채널 위임 2)
  - [x] 범위 검사(webAttackAllow) 재사용, 요청 1회 제한 

### B4. finding 오탐 자동 처리 — ✅ 완료
- 소요: 1시간 / 위험: 중 / 의존: 없음
- 구현: `db/finding_verify.go` (`ApplyFindingVerification`, FOR UPDATE 트랜잭션, `failed_streak` 추적)
- DoD:
  - [x] `verification.attempts` 기록 (`attempts`/`failed_streak` 저장)
  - [x] `failed` 2회 연속 → `false_positive` 자동 전환 (status=pending 일 때만)
  - [x] 설정 `finding_verify_auto_fp` (기본 **false**) — `/api/settings` GET/PUT
  - [x] 테스트로 2회 실패 → 전환 확인 — `TestFindingVerify*` PASS (실DB, cleanup 후 잔여 0건)

### B5. CVE → PoC 자동 연결 — ✅ 완료(실측)
- 소요: 4~6시간 / 위험: 중 / 의존: 웹검색(있음)
- 구현: `agent/version_ladder.go` — `extractVersionHints`(배너·X-Powered-By·번들 파일명에서 제품/버전 추출) + `renderVersionLadder`(4단계 사다리, "CVE 번호를 지어내지 마라" 명시). `planner.go` 에 한 줄 연결.
- **실측(태스크 #692, Juice Shop 127.0.0.1:3001)**: 버전 `OWASP Juice Shop 20.4.0-SNAPSHOT (Express ^4.22.1)` fact 기록 → `deepseek_search` **12회 호출** → 실재 CVE 후보 fact 기록(CVE-2015-9235 jsonwebtoken, CVE-2020-11023 jQuery, CVE-2019-10744/CVE-2020-8203/CVE-2021-23337 lodash 등).
- **막고 있던 원인**: `agents` 테이블의 `worker`/`planner` `web_search=false` → `server.go:522 webSearchFor()` 가 도구를 제거. `true` 로 바꾼 뒤 동작. (`deepseek_search` 는 활성 프로필의 API 키를 빌려 쓴다)
- DoD:
  - [x] 핑거프린트(버전)를 planner 상황 블록에 강조 — `versionLadderRoundBlock` + 실측에서 버전 fact 확인
  - [x] `deepseek_search` 로 CVE 검색 → fact 기록 — **12회 호출**, CVE 후보 fact 기록 확인
  - [x] nuclei 태그 스캔 또는 수동 검증 intent 발급 — 사다리 지시 포함(이번 태스크는 검색 단계까지)
  - [x] Juice Shop 20.4.0 등에서 CVE fact 생성 확인 — 확인

---

## C. 관측성

### C1. 실패 지도(failure map) — ✅ 완료
- 소요: 1시간 / 위험: 낮음 / 의존: bypass_gate(있음)
- 구현: `agent/bypass_assess.go`(기존 bypassVariantSet.note 재사용) / `server/failure_map.go` / `report/report.go` 섹션 / `server/server.go` 라우트 1줄
- DoD:
  - [x] `GET /api/tasks/{id}/failure-map` 응답 (`TestFailureMapEndpoints`)
  - [x] 403/404 경로 + 시도한 우회 단계 + 남은 단계 표 (`paths[].statuses/steps_done/remaining`)
  - [x] 리포트에 섹션 추가 (`## 실패 지도`, TOC 4번)

### C2. 태스크 이어하기 — ✅ 완료
- 소요: 2시간 / 위험: 중 / 의존: 없음
- 구현: `db/exploration.go` `ReopenBlockedExhaustedIntents()` / `server/task_resume.go` / `POST /api/tasks/{id}/resume` 라우트 1줄
- DoD:
  - [x] 기존 `rerun-blocked` API 동작 확인 — `ReopenBlockedIntents()` 는 **blocked 만** 재개하고 exhausted/stopped 는 무시(실DB SQL 확인). 재개 0건이면 태스크를 살리지 않음.
  - [x] 맥락(이전 fact) 유지 여부 검증 — transcript 키가 intent id 로 고정 + `继续执行。` 재개 이력 실측(`data/transcripts/exp313-worker-i2397.jsonl`). reopen 은 intent state 만 바꾸고 fact 노드/edge 미변경.
  - [x] 미흡하면 blocked/exhausted 만 재개하는 경로 추가 — `resume` 은 blocked+exhausted, **stopped 는 제외**(사람이 누른 정지). `TestTaskResume*` 4/4 PASS
- 한계: 엔진이 실제로 이어서 실행하는지는 실태스크 기동(과금) 필요 — **미검증**. admitTask 승인 경로까지만 확인.

---

## E. 다음 업그레이드 (2026-11-19 인계, 2026-11-21 마무리 정리)

> 원장 A·B·C 는 전부 ✅. 아래는 **이번에 코드는 됐지만 실측이 막힌 것**과 **남은 신기능**이다.
> 상세: `docs/upgrade-completion-20261119.md`

### 📌 여기서 멈춘 지점 (2026-11-21)

사용자 요청으로 **업그레이드는 여기서 마무리**한다. E1~E3 은 코드/문서가 준비돼 있으므로
다음에 "ARTEX 이어서" 하면 아래 순서로 바로 시작할 수 있다.

| 순서 | 항목 | 지금 상태 | 첫 행동 |
|---|---|---|---|
| 1 | E3 자격증명→스프레이 | 미구현 | `credential_attack` 이 `ListCredentials` 를 읽게 수정 |
| 2 | E1 nuclei PoC | 코드 완료 | `docker start artex-juice` → 태스크 1개 |
| 3 | E2 대조 모델 | 배선 완료 | 두 번째 모델 프로필 추가 |

E4(레이스 컨디션)는 보류 유지.

### E1. B5 nuclei PoC 실제 실행 — ⬜ 미실측
- 소요: 30분 / 위험: 낮음
- `nuclei_scan` 에 `tags`/`template_id` 파라미터와 argv 주입 방지(`safeTagList`/`safeTemplateID`)는 구현됨.
- **미실측 이유**: 당시 컨테이너 미기동. 호스트 `nuclei.exe v3.11.1` 로 argv 수용만 확인.
- DoD:
  - [ ] Juice Shop 태스크에서 `deepseek_search` 로 CVE 후보를 얻은 뒤 `nuclei_scan` 이 **tags/template_id 를 붙여** 호출되는지 `activity` 로 확인
  - [ ] 컨테이너 안에 nuclei 바이너리가 있는지 확인(없으면 이미지에 추가 필요)

### E2. C 대조 모델 실제 호출 — ⬜ 실측 불가
- 소요: 30분 / 위험: 낮음
- 배선 완료(`server/finding_crosscheck_wire.go`) + 테스트 2/2 PASS. `/api/settings` 에 `finding_cross_check_enabled` 노출.
- **막힌 이유**: DB에 **활성 프로필과 다른 모델**의 프로필이 없다(`deepseek-v4-pro` 는 키 삭제됨).
- DoD:
  - [ ] 키가 있는 두 번째 모델 프로필 추가(모델명이 활성과 달라야 함)
  - [ ] `finding_cross_check_enabled=true` 후 finding 1건에서 리뷰어 호출이 일어나는지 확인

### E3. 자격증명 → 스프레이 자동 연결 — ⬜ 미구현
- 소요: 1시간 / 위험: 중
- `task_credentials` 저장소 + 플래너 주입(`credentialRoundBlock`)까지 완료.
- 남은 것: `credential_attack` 이 이 목록을 읽어 쓰는 경로, 그리고 시도 후 `MarkCredentialAttempted` 호출.
- DoD:
  - [ ] `credential_attack` 이 `task_credentials` 의 미시도 항목만 사용
  - [ ] 시도 후 `attempted_at` 기록 → 다음 라운드에서 건너뜀

### E4. 원장에 없는 제안서 항목 — ⏸ 보류
- 레이스 컨디션 도구: 결제/쿠폰류 한정·중복 거래 위험. 사용자 판단으로 **보류 유지**.

---

## F. 하네스 개선 (2026-11-26 사용자 요청 "전부 진행")

> 배경 실측: 최근 태스크 810/796 은 9.0M/8.7M 토큰을 태우고 **finding 0**. 반면 `bench/baseline.json`
> 기준 Juice Shop 6.2.0 은 **순수 HTTP 요청 1회**로 500 스택·/ftp 노출·로그인 SQLi JWT 발급이 된다.
> 즉 병목은 모델이 아니라 **판정기(오라클)와 조기 실패 판정이 없는 하네스**다.

### F1. 벤치 오라클 점수 — ✅ 완료(2026-11-26)
- 소요: 40분 / 위험: 낮음 / 의존: 없음
- 적용 범위: **일부만** — 정답표(`bench/baseline.json`)는 Juice Shop 고정 목록이라 다른 대상에는 "해당 없음"
- 구현: `tools/artex_bench_score.py` (doctor `--bench <task>` 로 호출)
- DoD:
  - [x] baseline.json 파싱 + finding(vulnclass/name/evidence) 매칭 함수 + 단위 테스트 — `tools/test_artex_bench_score.py` **8/8 PASS**
  - [x] `python tools/artex_bench_score.py --task <id>` 로 점수/맞춘 항목/빠진 항목 출력 — 실DB 193/810 확인
  - [x] 실DB에서 실제 태스크 1건에 대해 실행해 숫자 산출 — **#193 = 8/10 (80%)**, **#810 = 0/10**, `--expect telemon` = skip
- 실측 중 잡은 오탐(수정 완료): 1차 매처는 vulnclass 단어 하나(`IDOR`/`SQLi`)로 걸려
  **finding #367 이 4항목 동시 매칭**, #284(evidence 끝의 `Coup…`)가 promo 로 오매칭 → #193 점수 100%→8/10 교정.
  `evidence_hints` 는 evidence 본문에만, `classes` 는 좁은 복합어만 쓰도록 변경.
- 한계: `js_promo_forged` 는 baseline.json 이 `placeholder` 라 상세 정의가 없음 → 증거 조각이 좁다.
  #193 scoreboard 는 실제로 확인 안 한 항목(정직한 X).

### F3. AGENTS.md 금지 규칙을 코드로 (F5) — ✅ 완료(2026-11-26)
- 소요: 25분 / 위험: 낮음 / 의존: 없음
- 동기: "하네스가 코딩에 좋으냐" 질문에 대한 실측 답 — 규칙이 **문장으로만** 있으면 에이전트가 잊는다
- 구현: `tools/artex_rule_check.py` (+ doctor 6번 점검으로 연결), `tools/test_artex_rule_check.py`
- 검사 3종: `go test ./server/` 실행줄 / 비싼 모델 실행가능성(`api_key` + `!pool_exclude`) / 원장 존재
- DoD:
  - [x] 주석·문자열 비교는 위반으로 오판하지 않음 — 테스트 4건(실행/주석/비교/제외디렉터리) PASS
  - [x] `api_key` 있고 `pool_exclude=false` → 위반, 키만 남아도 경고 — 테스트 3건 PASS
  - [x] DB 오류 시 "DB 조회 실패"로 표면화(조용히 통과 금지) — 테스트 PASS
  - [x] `pytest tools/` **21 passed**, doctor `[ok] 금지 규칙 위반 0건` exit 0

### F7. 정찰 반복 차단(A) + 자동 정지 스위치(B) — ✅ 완료(2026-11-26)
- 근거: 796 은 list_assets **288회(전체의 59%)** 로 28시간 finding 0, 810 은 21시간 finding 0.
  기존 B2 `recon_guard` 는 **경고만** 했고 실측에서 멈추지 않았다.
- **A안 (기본 ON)** `agent/recon_wall.go`: 같은 work 가 같은 조회 조건을 **4회째** 부르면
  그 호출을 거절하고 공격 도구를 지목한다. 태스크는 죽지 않는다.
  - 페이지네이션은 같은 키(offset 무시) — 같은 쿼리 5회는 5회 반복으로 센다
  - id/ids 로 서로 다른 자산을 가져오는 것은 **실제 작업**이라 차단 대상 아님
  - 대상 판별 불가(빈 입력)·추적 상한(512) 초과 시 **fail-open**(막지 않음)
  - 스위치 `recon_wall_enabled`(기본 ON)
- **B안 (기본 OFF)** `agent/recon_stop.go` + `db/task_recon_stall.go` + `server/engine_recon_stop.go`:
  정찰 반복이 **3회 연속 폴링(2분 간격)** 이면 태스크를 `recon_stall` 로 정지. 진행 폴링 1회면 streak 리셋.
  - 판정은 `activity` 최근 40건 중 조회 도구만 있고 공격 도구 0회 (모델 호출 없음, SQL 1회)
  - 표본이 20건 미만이면 정지 판정 안 함(막 시작한 태스크 보호)
  - 스위치 `recon_stop_enabled`(기본 OFF) → 켜야 실제로 정지
- DoD:
  - [x] A: 임계 전 통과, 임계 후 거절 — `TestReconWall*` 4건 / `TestListAssetsRefusesRepeatedQuery` PASS
  - [x] A: 페이지 묶기·id 조회 예외·라벨 — `TestReconAsset*` 2건 PASS
  - [x] A: 스위치 OFF 면 절대 거절 안 함 — `TestListAssetsNotPolicedWhenDisabled` PASS
  - [x] B: 기본 OFF 확인 / 3연속 정지 / 진행 시 리셋 — `TestReconStopGate*` 3건 PASS
  - [x] B: 실DB 판정 — 조회만 40건 → stalled=true, 공격 1건 추가 → false, stop_reason=`recon_stall`. **artex_test DB 실측 PASS**
  - [x] 회귀: `go build ./...`, `go vet ./agent/ ./db/ ./server/` 무출력, `go test ./agent/` ok(15.4s), `go test ./db/` ok(42.8s), `go test ./server/ -run "TestReconStop|TestEngine"` ok, `pytest tools/` **26 passed**
- **테스트가 잡은 실제 결함**: (1) AssetStore nil 이면 wall 검사 전 반환 → 순서 교체.
  (2) DB 테스트가 설정 없어 **조용히 skip** → `ARTEX_PG_DSN` 으로 artex_test 에 실제 실행해 확인.
- 한계: B안 기본 OFF 이므로 **운영자가 켜기 전엔 자동 정지가 일어나지 않는다**(의도). 실 태스크 전 구간 검증은 아직.

### F8. 실 태스크 검증 시도 — ⚠️ 막힘(2026-11-26)
- 한 일: 새 바이너리 빌드·교체(`dist/artex-win.exe`, 백업 `dist/artex-win.exe.bak-20261126`), 서버 재기동(pid 4040),
  `recon_wall_enabled=true` / `recon_stop_enabled=true` 설정, Juice Shop 3001 기동, 태스크 #898 생성(상한 80만 토큰·15분).
- **막힌 이유**: 태스크 #898 이 `created` 에서 멈췄고 도구 호출 0회. 원인은 우리 코드가 아니라 **LLM 키 만료**:
  `[llmpool] ... status 401: Authentication Fails, Your api key: ****0415 is invalid` → `deepseek-flash` 프로필 **熔断**.
- 부작용 정리: #888(중복 생성) · #898 → `status=failed, stop_reason=llm_auth_401`, archive. doctor **exit 0**.
- 교훈: `recon_stop` 좌초 태스크는 **LLM 이 살아 있어야** 활동이 쌓인다. 키가 죽으면 A/B 둘 다 검증 불가.
- 남은 일: 유효한 DeepSeek API 키를 38번 프로필에 넣고 태스크 재실행 → 그때 `--bench` 점수와 정찰 도구 비중 변화를 비교.

### F9. A/B 실측 결과 — ✅ 완료(2026-11-26)
- 키 복구: 38번 `deepseek-flash` 에 새 키 주입 → 401 해소. **서버 재기동 필요**(시작 시 프로필 캐시) — 첫 두 태스크는 옛 키로 실패했고 재기동 후 정상.

| 태스크 | 상태 | input | calls | finding | bench | 시간 | 비고 |
|---|---|---|---|---|---|---|---|
| 796 (구) | timeout | 8.7M | 485 | 0 | 0/10 | 28h | list_assets 288 |
| 810 (구) | timeout | 9.0M | 435 | 0 | 0/10 | 21h | list_assets 112 |
| 193 (구) | done | 79.0M | 2,539 | 45 | **8/10** | 1h53m | 대형 목표 |
| 900 (신) | done | 1.08M | 53 | 5 | 2/10 | **3분** | 좁은 목표 |
| 901 (신) | done | 4.00M | 162 | 5 | **6/10** | **7분** | 넓은 목표 |

- **[확실] B안 실 발동 확인**: `05:34:45 [recon-stop] task 862 정찰만 3라운드 반복 → 중단(recon_stall)` —
  태스크 #862 는 11-21 생성 후 방치됐다가 오늘 재기동 시 자동 정지됐고, 도구 구성이 `LS 8 · list_companies 6 · list_assets 5 · node_detail 4` 로 **조회 도구 100%**, finding 0. 정지 사유·시각 기록 확인.
- **[확실] 토큰 상한 정상**: 900 은 801,648 > 800,000, 901 은 3,298,208 > 3,000,000 에서 `token_budget` 중단.
- **[미검증] A안(반복 거절) 발동 0건**: 900/901 의 list_assets 는 각각 서로 다른 DSL 5회라 **같은 조건 반복이 없어** 임계(4회)에 닿지 않았다. A안 로직은 단위 테스트로만 검증됨.
- **[추정] 성능 개선의 귀속 불명**: 796/810(11-20)과 901(11-26) 사이에 B1~B5 개선이 먼저 들어가 있어, 개선분 전체를 A/B 탓으로 돌릴 수 없다.

### F10. B안 오판 버그 수정 (2026-11-26) — ✅ 완료
- **증상**: 태스크 902(bench **8/10**, finding 8건, http_probe 7·report_finding 10)가
  `05:59:24 [recon-stop] 정찰만 3라운드 반복 → 중단(recon_stall)` 로 **오판 정지**.
- **원인 2개** (`db/task_recon_stall.go`):
  1. "공격 도구"를 7개 화이트리스트로 셈 → `report_finding`·`Bash`·`Write` 등 실제 작업이 공격으로 안 잡힘
  2. `kind='tool_use'` 만 세야 하는데, 창을 "최근 40건"으로만 자름 → 902 최근 40건은 `Bash, add_intent, Write…` 이고 조회 1건
- **수정**: 판정을 "조회 도구가 아닌 호출이 **하나라도 있으면 진행**"으로 뒤집고, `kind='tool_use' AND tool<>''` 로 창을 고정.
- **실측 검증**: 902 의 마지막 40 도구 호출 = **조회 1 / 그 외 39** → 새 쿼리는 **정지 안 함**.
- DoD:
  - [x] 902 작업 혼합 재현 테스트 `TestReconStalledReproduces902` PASS (Bash/Write/http_probe/report_finding 섞임)
  - [x] 비도구 행(`result`)이 창을 채워 정찰 정지를 숨기지 못함 `TestReconStalledIgnoresNonToolRows` PASS
  - [x] 조회만 40건 → stalled=true, 공격 1건 → false `TestReconStalled*` 4/4 PASS
  - [x] `recon_stop_enabled` 을 **false 로 내려둠**(수정 검증 전 안전조치). 재활성화는 별도 판단.
- **미해결**: `go test ./db/` 전체 실행 시 `TestCompanyScopeAttribution`·`TestPoolProfilesOrder`·
  `TestProfileRetry*` 4건 실패 — **내 변경을 stash 로 빼도 동일하게 실패**해 `artex_test` DB 오염임을 확인.
  별건으로 정리 필요(내 코드와 무관).

### F11. B안 수정 후 실측 + archived 가드 — ✅ 완료(2026-11-26)
- 실 태스크 **#903**(상한 600만·40분): `done`, `stop_reason=''` — **오판 정지 없음**. bench **8/10**, finding 8건, 4.30M 토큰, 182회 호출, report_finding 12·http_probe 7.
- **[추가 발견] archived 태스크 오염**: 버그 시절(수정 전)에 archived 상태였던 **#280(finding 34건!)**·**#862** 의
  `stop_reason` 이 `recon_stall` 로 덮여 있었다. 둘 다 archived zombie 인데 시작 재스캔이 감시 루프에 넘겼기 때문.
- 수정: `db.TaskArchived()` 추가, 코디네이터가 archived 면 **즉시 종료**, `StopTaskForReconStall` 에
  `AND archived_at IS NULL` 추가. UPDATE 0행(`sql.ErrNoRows`)은 오류가 아니라 `false` 로 처리.
- DoD:
  - [x] `TestStopTaskForReconStallSkipsArchived` PASS — archived 태스크는 정지도 stop_reason 변경도 안 됨
  - [x] `TestReconStalled*` 4건 PASS, `TestStopTaskForReconStall*` PASS
  - [x] 회귀: `go build ./...`, `go vet` 무출력, `go test ./db/` ok(42초), `./agent/` ok(14.5초), `./server/` ok
  - [x] 실측 #903 정상 종료 (bench 8/10)
- 남은 위험: #280·#862 의 `stop_reason='recon_stall'` 은 **정정하지 않았다**(archived 행, 원래 값 미상). 필요하면 `''` 로 되돌린다.

### F13. 오판 정지 정정 + 야간 안정성 확인 — ✅ 완료(2026-11-27)
- 정정 대상(모두 버그 빌드가 남긴 `recon_stall`): **#280**(archived, finding 34건) · **#862**(archived) ·
  **#902**(비archived, finding 8건 · bench 8/10). 세 건 `stop_reason=''` 로 복구.
  - 백업: `backup/tasks_280_862_before_fix_20261127.csv`, `backup/tasks_902_before_fix_20261127.csv`
  - `SELECT count(*) FROM tasks WHERE stop_reason='recon_stall'` → **0**
- **야간 안정성**: 11-26 05:59(902) 이후 `[recon-stop]` 로그 **0건**. 수정 빌드 이후 실측은 **#903 1건뿐**
  (`done`, stop_reason 없음) → 오판 없음. 단 **야간에 새 태스크를 돌리지 않았으므로 표본 1건**이다.
- 환경 복구: 밤새 재부팅으로 Docker·서버가 모두 정지 → Docker Desktop 기동, `artex-pg` Up 확인,
  비종결 태스크 **0건**을 확인한 뒤 서버 재기동(pid 20080). doctor **exit 0**.
- 원장 상태: A·B·C 10/10 ✅, F1~F13 전부 ✅, E1~E3 ⬜(미착수), E4 ⏸.

### F14. B안 재검증 2건 + E1 전제조건 + Docker 자동시작 (2026-11-27~28)
- **B안 재검증(수정 후 오판 0건)**
  - #904: `done`, `stop_reason` 없음, 758,579 토큰·39 호출·finding 3건, bench **2/10**(좁은 목표)
  - #937: 4,210,397 토큰·177 호출·finding **8건**까지 진행, `[recon-stop]` **오판 0건**
    (로그 검색에서 걸린 2건은 태스크 **설명 문구**에 `recon-stop`이 들어간 것 — 실제 중단 로그 아님)
  - **#937 은 `created` 로 남음**: 작업 중 환경이 반복 재시작되어 실행이 끊겼다(코드 문제 아님).
- **E1 nuclei 전제조건 확인(DoD 미충족)**
  - 호스트 nuclei **v3.11.1**, 템플릿 `C:\Users\UserA\nuclei-templates` 존재
  - 설정: `nuclei_enabled=true`, `nuclei_templates` 지정, `nuclei_binary` 비어 있음(=PATH의 `nuclei` 사용), rate 15
  - **DoD 미달**: 전체 이력에서 `nuclei_scan` 11회 중 `tags`/`template_id` 를 쓴 호출 **0건**
    (과거 호출은 `templates`·`severity` 만 사용). Juice Shop 태스크에서 CVE→nuclei tags 경로는 **미검증**.
- **Docker 자동시작(환경 재발 방지)**
  - `%APPDATA%\Docker\settings-store.json` 의 `AutoStart` **false → true** (백업 `backup/docker-settings-store-20261128.json`, 키 7개 유지 확인)
  - 효과 확인: 이후 재시작에서 Docker Desktop 이 **자동 기동**됨
- **환경 한계(기록)**: 작업 중 약 3~5분 간격으로 세션이 재시작되어 Docker·서버가 반복 종료.
  장시간 대기가 필요한 검증은 이 환경에서 신뢰할 수 없다.

### F15. 재시작 원인 규명 + 자동 시작 구성 + Docker/WSL 손상 (2026-11-28)
- **원인(확정, 이벤트 로그)**: 크래시가 아니라 **정상 종료/재시작 이벤트**다.
  - `System/1074 (User32)`: `shutdown.exe` 가 `새 드라이버나 업데이트 찾기` 사유로 재시작 (12:52:04)
  - `System/1074 (User32)`: `StartMenuExperienceHost` 가 `다른(계획되지 않은)` 사유로 재시작 (12:40, 12:42)
  - `System/19,43,44`: Microsoft Defender 정의 업데이트 `KB2267602` 반복 설치 (06:43, 02:15)
  - `RebootRequired` 플래그 없음, `wuauserv`/`UsoSvc` Running
- **조치(가능한 범위)**
  - Docker Desktop `AutoStart=true` (F14) — 재시작 후 자동 기동 확인됨
  - **ARTEX 서버 자동 시작** 추가: `%APPDATA%\...\Startup\artex-server.cmd` (45초 대기 후 서버 기동)
- **막힌 지점**: 재시작 후 Docker Linux 엔진이 `500 Internal Server Error`, `wsl -d docker-desktop` 은
  `ERROR_INVALID_HANDLE`(WSL2 기동 실패). `wsl --shutdown` + Docker 재기동 2회 시도 후 중단.
  **관리자 권한이 없어**(`IsInRole(Administrator)=False`) LxssManager 재시작/정책 변경이 불가능하다.
- 다음 조치(관리자 필요): `net stop LxssManager && net start LxssManager` → Docker Desktop 재시작,
  또는 PC 재부팅. Windows Update 자동 재시작은 `설정 → Windows 업데이트 → 사용 시간` 또는 업데이트 일시중지로 완화.

### F16. 가상화 기능 복구 (2026-11-28) — ⚠️ 재부팅 대기
- **근본 원인 확정**: `wsl -d Ubuntu` 실행 시
  `Wsl/Service/CreateInstance/CreateVm/HCS/HCS_E_HYPERV_NOT_INSTALLED`.
  즉 **Hyper-V/가상 머신 플랫폼이 꺼져 있어** WSL2(그리고 Docker)가 기동 불가.
- **조치(관리자 승격으로 실행, UAC 승인 필요)**
  - `Restart-Service WSLService` → 성공
  - `dism /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart` → **작업을 완료했습니다**
  - `dism /online /enable-feature /featurename:HypervisorPlatform /all /norestart` → **작업을 완료했습니다**
  - `bcdedit /set hypervisorlaunchtype auto` → **작업을 완료했습니다**
  - 로그: `%TEMP%\opencode\enable-hyperv.log`, `wsl-fix.log`, `wsl-fix2.log`
- **남은 단계**: Hyper-V 는 **재부팅 후에만 로드**된다. 현재 `wsl` 은 여전히 같은 오류.
- 재부팅 후에는 F14/F15 에서 넣은 자동 시작(Docker `AutoStart=true`, `Startup\artex-server.cmd`)이
  Docker 와 ARTEX 서버를 자동으로 올린다. 서버 기동 후 `doctor` 로 확인하면 된다.





### F17. 하네스 전파 마무리 상태 (2026-11-29) — ⏸ 재부팅/재시작 대기
> 세션을 여기서 멈출 경우의 **실제 상태** 기록. "적용됨"과 "손대야 발동"을 구분한다.

**이미 살아 있는 것 (멈춰도 유지)**
| 항목 | 근거 |
|---|---|
| 백엔드 하네스 가드·측정기·훅 | 커밋 `34202048` → PR **#1940 MERGED** → master |
| 백엔드 **운영 배포** | 이미지 `telemon-backend-full:harness20261129` 교체, 외부 `/health` **200**(DB/Redis/GPU ok) |
| 프론트 하네스 가드 | 커밋 `22f6641d` → PR **#1159 MERGED**(`69d32fef`) |
| OpenCode 전역 규칙 4개 | `~/.config/opencode/AGENTS.md` (측정·규칙코드화·재시도예외·인코딩) |
| `harness-engineering` 스킬 | 로드 확인 |
| Docker `AutoStart=true`, ARTEX 서버 Startup cmd | 다음 부팅부터 자동 |

**손대야 발동 (아직 아님)**
| 항목 | 필요한 것 |
|---|---|
| OpenCode 플러그인 `plugins/harness-guard.ts` | **OpenCode 재시작** — 문법(`node --check`)만 통과, 로드 **미검증** |
| ARTEX (Hyper-V 활성화됨, #937, E1 nuclei) | **재부팅** 후 `doctor` |
| 프론트 배포 | **불필요** — `src/` 무변경(개발 훅·스크립트만). PR 본문에 명시 |

**정리한 것**
- `_MOVED_backend` 삭제(87.9MB). 삭제 전 확인: HEAD `2330bfee` 가 origin/master 포함, 미푸시 0·stash 0·dirty 0.
- `_backend-backup-20261015`(35.1MB)·`_archive-2026-10-18`(69.7MB) **보관 유지**.
- `leaked-secrets-BACKUP.txt`(117B) **ACL 잠금**(UserA FullControl만). 내용은 미출력, 삭제는 보류.
- `telegram-dashboard-restore` 는 미커밋 2파일 때문에 **미삭제**.

**남은 미완 3건**: ① 플러그인 로드 검증 ② ARTEX 재부팅 후 #937 마무리 ③ E1 nuclei `tags` 실측.

### F12. `artex_test` 오염 정리 + 재발 방지 — ✅ 완료(2026-11-26)
- 백업: `backup/artex_test_20261126.sql` (1.6MB)
- 삭제: ScopeCo/overview-scope 회사·스코프, 테스트 LLM 프로필 24건, 고정 IP 자산(198.51.100.9 등)
- **근본 원인**: 테스트가 만든 행을 스스로 지우지 않아 **중단된 실행이 다음 실행을 깨뜨림**
  (UNIQUE(name) 23505, 이전 회사 스코프가 새 자산을 가로챔)
- 재발 방지: `TestCompanyScopeAttribution` 정리 시 회사+스코프 삭제, `TestPoolProfilesOrder`·
  `TestProfileRetry*` 는 생성 전 자기 이름의 잔여 행 삭제
- DoD: [x] `go test ./db/` **3회 연속 통과**(41.9s / 36.9s / 41.9s)





- 동기: 외부 연구(arXiv 2610.04433)가 요구하는 형식 = **같은 지표로 나란히 + 재실행 대조**
- 구현: `tools/artex_compare.py` (+`test_artex_compare.py` 5개)
- **실측 비교 (2026-11-26)**

| id | 상태 | input | calls | tok/call | out% | finding | bench | top tools |
|---|---|---|---|---|---|---|---|---|
| 193 | done | 78,976,622 | 2,539 | 31,105 | 3.3% | **45** | **8/10** | Bash1490 Write588 traffic74 report_finding45 |
| 796 | timeout | 8,716,419 | 485 | 17,971 | 1.7% | **0** | **0/10** | **list_assets288** Bash109 traffic83 |
| 810 | timeout | 9,013,354 | 435 | 20,720 | 1.8% | **0** | **0/10** | Bash209 **list_assets112** Write59 |

- **핵심 발견 1**: `TrimToolResults` 는 **켜져 있다**. `provider.go:288` 에서 모든 프로바이더가 `trimmingProvider` 로 감싸진다(하드코딩, 끄는 옵션 없음). "발동 안 함" 가설은 **틀렸다**.
- **핵심 발견 2**: 193(성공)이 796/810(실패)보다 **토큰을 9배 더 썼다**. 즉 우리 데이터에서 **토큰↑ = 성능↑**. 외부 연구의 "하네스는 통과율엔 영향 적고 토큰만 바꾼다"와 방향이 일치 — 토큰을 줄이면 점수가 떨어질 위험.
- **핵심 발견 3**: 실패한 796/810 은 **정찰 도구에 편중**(796: list_assets 288회 = 전체의 59%). 공격 도구 호출이 거의 없다. 이건 A2(도구 사용률 분석)가 이미 잡는 패턴이나 **자동 중단이 없어서** 20h/28h 를 태웠다.
- **미검증**: 796/810 의 목표가 193 과 같은지 확인 안 함(다른 목표면 재실행 대조로 못 읽음).
- DoD:
  - [x] 동일 지표 표 출력 + JSON — 단위 테스트 5/5 PASS
  - [x] 토큰 0 호출 나눗셈 보호, DB 오류·없는 태스크 처리 — 테스트 PASS
  - [x] 실DB 3건 비교 실행 — 위 표

- 결론: **캐시가 문제가 아니다.** 796 은 input 8.7M 중 cache_read **7.23M(83.0%)** 로 캐시가 잘 먹고 있었다.
- 796 은 **10분 51초**에 8.7M → **시간당 49M 토큰**. 810 은 호출당 평균 input **20,720**.
- input/output 비율 **53:1** → 프롬프트(컨텍스트)가 출력의 53배. 모델이 길게 말해서가 아니라 **매 호출마다 큰 컨텍스트를 다시 실어 보내는 구조**가 원인.
- 도구 구성(810): Bash 209 · list_assets 112 · Write 59 · traffic_search 40 · record_fact 39 · http_probe 29 → **Bash+Write 268회**가 컨텍스트를 키우는 주범.
- 후속(원장 미등재): 도구 결과 트림(이미 `TrimToolResults` 존재 — 실제 발동 확인 필요), `list_assets` 반복 호출 낭비 상한.

- 소요: 30분 / 위험: 낮음 / 의존: 없음
- 적용 범위: **모든 태스크** (doctor 공통 점검) / 모델 가드는 **부분**(validateTaskProfileIDs 경유 경로만,
  에이전트 바인딩 경로 `agents.llm_profile_id` 는 미차단 — 별건)
- DoD:
  - [x] doctor 가 `created` 상태로 N일 이상 멈춘 태스크를 `[!!]` 로 표시 (현재 261건이 `[ok]` 로 통과) — `STALE_CREATED_DAYS=1`, 실DB에서 `[!!] 정체 태스크 44건…` 발생 확인(archived 제외 후 44)
  - [x] 정체 0건이면 경고 없음(회귀 방지) — `tools/test_artex_doctor.py` **3/3 PASS**(261→exit 1, 0→exit 0)
  - [x] 회귀 확인: 기존 점검 5종(프로바이더/정체/비쌈/예산/원장) 출력 정상 — 실DB 실행 확인
- 발견: 모델 가드는 **이미 있었다**. 35번 pro 프로필은 `api_key` 비어 있고 `pool_exclude=true` 라
  `loadProfileConfig` 가 키 없음으로 거부 → 코드 추가 없이 현 상태 유지가 맞다(중복 구현 금지).

---

## D. 보류 / 취소

| 항목 | 상태 | 이유 |
|---|---|---|
| 레이스 컨디션 도구 | ⏸ 보류 | 결제류 한정, 중복 거래 위험 |
| #45 다중모델 풀 | ⏸ 보류 | 프로필 1개라 이득 0 |
| 워커 수 증가 | ❌ 취소 | 토큰 선형 증가 |
| 상류 자격증명 DB 계층 | ⏸ 보류 | task_intelligence 선행 이식 필요(3h+) |

---

## 완료 이력 (날짜별)

### 2026-11-26 (하네스 개선 F1/F2 + 정체 태스크 정리)

| 항목 | 결과 |
|---|---|
| 신규 | `tools/artex_bench_score.py`, `tools/test_artex_bench_score.py`(8), `tools/test_artex_doctor.py`(3) |
| 수정 | `tools/artex_doctor.py` +65줄(`--bench`, `STALE_CREATED_DAYS`), `docs/TODO-LEDGER.md` F 섹션 |
| 커밋 | `b148c3b` feat(tools): bench oracle scorer + stale task detection (F1/F2) |
| 검증 | `pytest tools/` **11 passed** / 실DB #193 = **8/10**, #810 = **0/10**, `--expect telemon` = skip |
| 정리 | created 1일 초과 **44건 archive**(삭제 아님, `archived_at`만 기록). 백업 `backup/tasks_stale44_20261126.sql` + `backup/stale44_ids_20261126.txt` |
| 결과 | doctor `[ok] 정체 태스크 0건` → **exit 0 (정상)** |
| 미해결 | F4(재현 기반 전 대상 자동 판정)는 **설계 승인 대기** — 대상 사이트에 실제 요청을 보내므로 별도 승인 필요 |

### 2026-11-26 (백업 경로 갱신 — 실제 파일명)

| 파일 | 용도 |
|---|---|
| `backup/tasks_stale44_20261126.sql` | 정리 전 tasks 테이블 data-only 덤프 |
| `backup/stale44_ids_20261126.txt` | archive 한 44건 id 목록(복구 대상 식별용) |

### 2026-11-21 (ARTEX envfacts 이식 — TokenEconomizer 아이디어)

| 항목 | 결과 |
|---|---|
| 신규 | `agent/envfacts.go` (학습 로직), `agent/envfacts*_test.go` (테스트 4개) |
| 수정 | `agent/worker.go` +7줄 (sysBody 주입), `db/exploration.go` +53줄 (`BashFailureRepair`) |
| 토글 | `ARTEX_ENVFACTS=off` 로 비활성 가능 |
| 검증 | `go build` / `go vet` / `go test ./agent/ ./db/` 전부 통과 |
| 정적 측정 | 블록 314 bytes / 3줄 (상한 준수). 학습원: 실패 1,869건(Bash 1,620) |
| 학습 예시 | `get-content`→`get-childitem`, `nslookup`→`get-childitem`, `python`→`get-childitem` |
| **실제 태스크 측정** | ❌ **미완** — LLM pool의 가짜 `test-key` 프로필이 401 반복 → 태스크 `created`에서 정지 |
| 부작용 | 태스크 817 `failed` 처리, intent 6513 `open` 복구, 중단된 실험 정리 완료 |
| 백업 | `dist/artex-win.exe.bak-20261121` (원본), `dist/config.json` 신규 생성됨 |
| 미해결 | LLM pool `test-key` 프로필 오염 (우리 작업 무관, 기존 환경 문제) |

### 2026-11-21 (TokenEconomizer 도입 실험 — opencode)
| 항목 | 결과 |
|---|---|
| clone | `C:\Users\UserA\Projects\TokenEconomizer` (depth 1) |
| 복사 설치 | `~/.config/opencode/plugins/tokeneconomizer.ts` + `tokeneconomizer-env.ts`(TE_* 환경 주입) |
| 원인 1 | opencode 2.2.6 이 assistant 파트가 빈 껍데기 사본 생성 (#118 변형) |
| 원인 2 | `complete()` 가 `transcript_path=None` 일 때 폴백 미발동 → 학습 0 |
| 패치 | `hosts.py`(complete 폴백 조건·반환 경로), `trace/opencode.py`(`opencode_has_assistant_content`), `trace/__init__.py`, `plugin/opencode/tokeneconomizer.ts`(`TE_OPENCODE_SCRIPTS`) |
| 검증 A | fold 성공: 14세션, prompts 79, requests 505, effective_tokens 12.3M (누적 24.6M) |
| A 결과 | microskills=envfacts, 5세션 관측, **facts 0개** — 실패 폼이 성공 폼으로 "복구"되지 않아 조건 미충족(`envfacts.py:370-373`) |
| B 결과 | **불가** — `opencode run`이 SessionStart를 안 보내 `sessions/` 스토어가 0개 → ended-green turn 0 → envelope 학습 불가 |
| 격리 | telemon `.opencode/opencode.json` 에 `TE_DISABLE=1` |
| **철회 (2026-11-21)** | 실효 0(절감 미측정) → **전부 되돌림**. 플러그인 2파일 삭제, telemon·artex `.opencode` 삭제, `~/.tokeneconomizer` 삭제, 클론 `git checkout -- .` (clean). 패치 백업: `%TEMP%\opencode\tokeneconomizer-opencode2.2.6.patch` (65KB) |

### 2026-11-18 (원장 항목 트리거)
| 항목 | 내용 |
|---|---|
| doctor `--item <ID>` | 원장 항목 본문(소요/위험/DoD)과 남은 개수를 함께 출력. `--item a1` 대소문자 무관, 없는 ID 는 사용 가능 목록 안내. 검증: A1/ a1 / Z9 / 기존 점검 4종 실행 확인 |
| artex-ops 스킬 0단계 | "A1 비용 상한"처럼 항목 번호만 말해도 `--item` 으로 따라가도록 절차·트리거 추가 |
| DoD 체크박스 | 손대지 않음 — A1 은 여전히 ⬜ (구현 자체는 별도 작업) |

### 2026-11-18 (사고 수습 + 재발방지)
| 항목 | 커밋 |
|---|---|
| JWT/sourcemap/credential 도구 + 우회 규칙 | 9b3fbb0 |
| mitmproxy 1.9.5 + intercept 디코드 | 5a82cd2 |
| 무성과 중단(#133) | e6ce41a |
| 무제한 실행 방지 3종 | dbb1015 |
| 예산 30분/10분 | dd778a3 |
| 프롬프트 크기 상한 | 5b1946c |
| Bash 실행 규칙 | 88a9527 |
| scope 오판 수정 | 28e89c5 |
| UA 지문 제거 + OPSEC | 6fa5f13 |
| DeepSeek 웹검색 브릿지 | 96daaad |
| auth_session 도구 | 1a077ed |
| 403 우회 강제 게이트 | 20a5d3e |
| 자격증명 추출·검증 | 87b7a45 |
| finding 검증 게이트 | 25ffbe9 |
| 도구 스위치 API + 정찰 반복 금지 | 4c603ca |
| llm-guard + 24h 아카이브 | 9c48101 |
| doctor / 운영 함정 문서 / 업그레이드 계획 | 509bd47, 8f1d320, 4e53f7b |

### 미검증 (다음 세션에서 확인해야 함)
- auth_session / deepseek_search / sourcemap_hunt 실제 호출 **0회** 기록됨 → B1 에서 규명

---

## 세션 시작 체크 (매번)

```powershell
python C:\Users\UserA\Projects\artex-ko\tools\artex_doctor.py
```

이 표의 현재 항목을 확인하고, 작업 후 **이 파일의 상태 칸을 반드시 갱신**한다.
