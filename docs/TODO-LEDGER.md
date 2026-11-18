# ARTEX TODO 원장 (Single Source of Truth)

이 파일이 **유일한 공식 작업 목록**이다. 다른 문서와 어긋나면 이 파일을 따른다.
작업을 시작/완료할 때마다 **상태 칸을 즉시 갱신**한다. 갱신하지 않은 항목은 "미착수"로 본다.

범례: ⬜ 미착수 · 🔄 진행중 · ✅ 완료(검증까지) · ⏸ 보류 · ❌ 취소

---

## 진행 현황 요약

| 카테고리 | 항목 수 | ✅ | 🔄 | ⬜ |
|---|---|---|---|---|
| A. 안전장치 | 3 | 3 | 0 | 0 |
| B. 공격 성과 | 5 | 2 | 1 | 2 |
| C. 관측성 | 2 | 1 | 0 | 1 |
| **합계** | **10** | **6** | **1** | **3** |

> 2026-11-18: A1·A2·A3·B2·B4·C1 완료(6). B1 코드 수정 완료·실측 대기(🔄). 남은 것: B1 실측, B3, B5, C2.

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

### B1. 인증 후 영역 실사용 (auth_session) — 🔄 코드 수정 완료, 실측 대기
- 소요: 2~4시간 / 위험: 낮음 / 의존: A2 권장
- **원인 규명(코드 근거)**: `agent/worker.go` 의 auth_session 안내가 `if sourcemap` 블록 **안에** 있었다. sourcemap 이 꺼지면 도구는 등록되는데 프롬프트 안내만 사라진다. 이것이 0회 호출의 구조적 원인 중 하나.
- 수정: `authSession` 플래그를 분리해 독립 조건으로. 안내에 "계정 없으면 이 도구를 쓰지 말라" 명시. `planner.go` 에 "로그인 폼 발견 시(강제)" 3단계 규칙 추가.
- DoD:
  - [ ] Juice Shop 로그인 계정을 goal 에 넣은 태스크에서 `auth_session` 호출 > 0 — **미측정(엔진 기동 + 과금 필요)**
  - [ ] 결과에 `auth_gained=true` 최소 1건 — **미측정**
  - [x] 호출 0회였다면 원인 규명 + 코드/프롬프트 수정 — 코드 원인 확인 + 수정 + `TestWebAttackBlockAuthSessionIndependent` PASS

### B2. 정찰 조기 종료 + 공격 강제 — ✅ 완료
- 소요: 1시간 / 위험: 낮음 / 의존: 없음
- 진행: `agent/recon_guard.go` + `agent/recon_guard_test.go` (planner.go 는 경고 블록 호출 1줄만 추가, tools.go 에 recon_guard 도구 등록)
- DoD:
  - [x] 조회 도구 반복 임계 초과 시 planner 라운드에 경고 주입 (`reconRoundBlock` → Plan() input)
  - [x] 단위 테스트(경고 발생/미발생) — `go test ./agent/ -run TestRecon` 10건 PASS (클린 워크트리)
  - [x] 강제는 하지 않고 경고만(부하 방지) — 차단/거부 코드 없음

### B3. 계정 없는 대상 인증 우회 3종 (auth_bypass) — ⬜ 미착수
- 소요: 2시간 / 위험: 낮음 / 의존: 없음
- DoD:
  - [ ] 세션 고정 검사(로그인 전후 쿠키 비교)
  - [ ] 비밀번호 재설정 흐름 Host 헤더 조작 검사
  - [ ] JWT kid 경로 조작 검사
  - [ ] httptest 양성/음성 각 3케이스
  - [ ] 범위 검사(webAttackAllow) 재사용, 요청 1회 제한

### B4. finding 오탐 자동 처리 — ✅ 완료
- 소요: 1시간 / 위험: 중 / 의존: 없음
- 구현: `db/finding_verify.go` (`ApplyFindingVerification`, FOR UPDATE 트랜잭션, `failed_streak` 추적)
- DoD:
  - [x] `verification.attempts` 기록 (`attempts`/`failed_streak` 저장)
  - [x] `failed` 2회 연속 → `false_positive` 자동 전환 (status=pending 일 때만)
  - [x] 설정 `finding_verify_auto_fp` (기본 **false**) — `/api/settings` GET/PUT
  - [x] 테스트로 2회 실패 → 전환 확인 — `TestFindingVerify*` PASS (실DB, cleanup 후 잔여 0건)

### B5. CVE → PoC 자동 연결 — ⬜ 미착수
- 소요: 4~6시간 / 위험: 중 / 의존: 웹검색(있음)
- DoD:
  - [ ] 핑거프린트(버전)를 planner 상황 블록에 강조
  - [ ] `deepseek_search` 로 CVE 검색 → fact 기록
  - [ ] nuclei 태그 스캔 또는 수동 검증 intent 발급
  - [ ] Juice Shop 20.4.0 등에서 CVE fact 생성 확인

---

## C. 관측성

### C1. 실패 지도(failure map) — ✅ 완료
- 소요: 1시간 / 위험: 낮음 / 의존: bypass_gate(있음)
- 구현: `agent/bypass_assess.go`(기존 bypassVariantSet.note 재사용) / `server/failure_map.go` / `report/report.go` 섹션 / `server/server.go` 라우트 1줄
- DoD:
  - [x] `GET /api/tasks/{id}/failure-map` 응답 (`TestFailureMapEndpoints`)
  - [x] 403/404 경로 + 시도한 우회 단계 + 남은 단계 표 (`paths[].statuses/steps_done/remaining`)
  - [x] 리포트에 섹션 추가 (`## 실패 지도`, TOC 4번)

### C2. 태스크 이어하기 — ⬜ 미착수
- 소요: 2시간 / 위험: 중 / 의존: 없음
- DoD:
  - [ ] 기존 `rerun-blocked` API 동작 확인
  - [ ] 맥락(이전 fact) 유지 여부 검증
  - [ ] 미흡하면 blocked/exhausted 만 재개하는 경로 추가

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
