# ARTEX 업그레이드 마스터 플랜 (2026-11-18 기준)

이 문서는 **새 채팅에서 항목 하나씩 집어서 실행**하기 위한 작업 목록이다.
각 항목은 독립적으로 시작·완료할 수 있게 쓰였고, 서로 의존관계를 명시했다.

---

## 🔴 매 세션 시작 전 (예외 없음)

```powershell
python C:\Users\UserA\Projects\artex-ko\tools\artex_doctor.py
```

- `[!!]` 가 나오면 **태스크를 걸지 말고** 그 항목부터 처리
- 실행 중 태스크가 있으면 사용자에게 보고 후 진행
- 자세한 절차는 `artex-ops` 스킬 참조(자동 로드됨)

---

## 카테고리 A — 안전장치 (선행 필수, 비용 낮음)

### A1. 비용 상한 자동 차단 ✅ 최우선
- **왜**: 지금은 시간(1800s)만 제한. 토큰은 무제한 → #280이 11M 태움
- **할 일**
  1. `tasks` 테이블에 `max_input_tokens BIGINT DEFAULT 0` 추가 (`ADD COLUMN IF NOT EXISTS`)
  2. `TaskCreateOptions`/`Task` 에 필드 추가, `scanTask` SELECT 갱신
  3. `server/engine_no_result.go` 와 같은 폴링 루프에서 토큰 합계를 조회
     (`SELECT COALESCE(sum(input_tokens),0) FROM llm_usage WHERE task_id=$1`)
  4. 초과 시 `stop_reason='token_budget'` 으로 `settleTask` (기존 무성과 중단과 동일 경로)
  5. 기본값 상수: `db.DefaultMaxInputTokens = 12_000_000` (오늘 최대 24M의 절반)
  6. 설정 키 `task_default_max_input_tokens` + `/api/settings` 노출
- **검증**: 단위 테스트(임계 초과 시 stop), 실 DB 체크포인트 테스트
- **예상**: 30~40분 / 위험 낮음
- **의존**: 없음

### A2. 도구 사용률 자동 분석 ✅ 최우선
- **왜**: 도구 미사용을 사후에 손으로 찾았다. 매번 그러면 늦다
- **할 일**
  1. `tools/artex_doctor.py` 에 `--task <id>` 모드 추가
  2. 태스크 종료 후 출력: 도구별 호출 수, python 비율, finding 수, 입력 토큰, 소요 시간
  3. python 비율 > 70% 또는 공격 도구 0회면 `[!!]` 경고
  4. `--recent` 모드: 최근 완료 태스크 5개를 표로
- **검증**: 실제 태스크(#287 등)로 실행해 수치가 DB와 일치하는지 확인
- **예상**: 30분 / 위험 매우 낮음
- **의존**: 없음

### A3. 사람 승인 게이트 (TeleMon 등 실제 서비스용)
- **왜**: 실제 서비스에 파괴적 요청이 나가면 법적 문제
- **할 일**
  1. intercept 규칙에 `ask` 액션을 활용(이미 존재) — 위험 메서드(PUT/PATCH/DELETE)와 특정 경로에 기본 규칙 seed
  2. 태스크 생성 시 `require_approval_for_write: true` 옵션
  3. 설정 키 `task_approval_for_write` (기본 false)
- **검증**: 테스트 태스크에서 DELETE 요청이 pending 으로 멈추는지
- **예상**: 1시간 / 위험 중(승인 대기로 태스크가 멈출 수 있음)
- **의존**: 없음

---

## 카테고리 B — 공격 성과 (핵심)

### B1. 인증 후 영역 실사용 (auth_session)
- **왜**: 도구를 만들었는데 **0회 호출**. 실제 서비스 취약점은 로그인 뒤에 있다
- **선행 확인**: 현재 `auth_session` 이 worker 도구 목록에 실제로 노출되는지
  (`web_attack_enabled=true` 필요, `/api/settings` 확인)
- **할 일**
  1. **측정 먼저**: Juice Shop 계정(`admin@juice-sh.op` / `admin123`)을 goal 에 명시해 태스크 실행 → `auth_session` 호출되는지 로그 확인
  2. 호출 0회면 원인 규명:
     - 도구 설명/매핑 표에 실제로 등장하는지
     - 플래너가 "로그인 폼"을 인식하는지
  3. 플래너 코드 규칙 추가: fact 에 `/rest/user/login` 같은 로그인 엔드포인트가 보이고 계정이 있으면 **auth_session intent 강제**(bypass_gate 와 같은 패턴)
- **검증**: 실행 후 activity 에서 auth_session 카운트 > 0, `auth_gained=true` 결과
- **예상**: 2~3시간 / 위험 낮음
- **의존**: A2(측정 도구) 있으면 판단이 빠름

### B2. 정찰 조기 종료 + 공격 강제
- **왜**: #289에서 40초간 조회 27회, 공격 0회
- **할 일**
  1. 코드 규칙(프롬프트 아님): 같은 자산에 대한 순수 조회 도구
     (`traffic_search`/`traffic_get`/`list_assets`) 호출이 **임계(예: 10회)** 를 넘으면
  2. planner 라운드에 "정찰 종료, 공격 intent 발급" 경고 주입 (`bypass_debt` 와 동일 패턴)
  3. 상한 초과 시 경고만 남기고 강제는 하지 않음(부하 방지)
- **검증**: 조회만 반복하는 시나리오에서 경고 블록이 뜨는지 단위 테스트
- **예상**: 1시간 / 위험 낮음
- **의존**: 없음

### B3. 계정 없는 대상용 인증 우회 3종 (auth_bypass)
- **왜**: TeleMon 은 계정이 없다 → auth_session 사용 불가
- **할 일** (하나의 도구 `auth_bypass` 로 통합)
  1. **세션 고정**: 로그인 전후 JSESSIONID/쿠키 비교 (변경되면 정상, 동일하면 취약)
  2. **비밀번호 재설정 흐름**: 재설정 요청에 `Host`/`X-Forwarded-Host` 조작 후 응답의 링크 호스트 확인
  3. **JWT kid 경로 조작**: `kid` 를 `/dev/null`, `../../etc/passwd` 등으로 바꿔 서명 검증 우회
- **안전**: 모두 **읽기/1회** 요청, 파괴적 변경 없음. 기존 `webAttackAllow` 범위 검사 재사용
- **검증**: httptest 로 3종 각각 양성/음성 케이스
- **예상**: 2시간 / 위험 낮음
- **의존**: 없음

### B4. finding 검증 → 오탐 자동 처리
- **왜**: 지금은 `verification` 표시만. 오탐이 남아 리포트 품질을 떨어뜨림
- **할 일**
  1. `finding_verify.go` 에 재검증 횟수 저장(`verification.attempts`)
  2. `failed` 2회 연속 → `findings.status='false_positive'` 자동
  3. 자동 전환은 설정 `finding_verify_auto_fp` (기본 **false**, 켤 때만)
- **검증**: httptest 로 2회 실패 → status 변경 확인
- **예상**: 1시간 / 위험 중(오탐 오판 시 진짜 취약점이 사라짐 → 기본 off)
- **의존**: 없음

### B5. CVE → PoC 자동 연결
- **왜**: 경쟁 도구(XBOW/PentAGI)의 핵심 격차. 우리는 검색만 붙였다
- **할 일**
  1. 핑거프린트 재료(서버 헤더, `/rest/admin/application-version` 등)를 planner 상황 블록에 강조
  2. `deepseek_search` 로 "제품 버전 CVE" 검색 → 결과를 fact 로 기록
  3. nuclei 가 있으면 해당 CVE 태그로 부분 스캔(`nuclei_tags` 지원 확인)
  4. 없으면 플래너가 "CVE PoC 수동 검증" intent 발급
- **검증**: 알려진 버전(Juice Shop 20.4.0 등)에서 CVE fact 가 생성되는지
- **예상**: 3~4시간 / 위험 중(검색 비용, 오탐)
- **의존**: 웹검색(이미 구현됨)

---

## 카테고리 C — 측정/관측성

### C1. 실패 지도(failure map) 자동 생성
- **왜**: 어떤 경로가 403/404였고 어떤 우회를 했고 뭐가 남았는지 한눈에
- **할 일**
  1. 태스크 종료 시 `bypass_gate` 의 debt + activity 의 403/404 를 합쳐 표 생성
  2. `GET /api/tasks/{id}/failure-map` 엔드포인트
  3. 리포트(`report/report.go`)에 섹션 추가
- **예상**: 1시간 / 위험 낮음
- **의존**: bypass_gate(이미 있음)

### C2. 태스크 이어하기
- **왜**: 멈춘 태스크를 처음부터 다시 하면 토큰 낭비
- **할 일**
  1. 현재 `rerun-blocked` API 가 있는지 확인 (`POST /api/tasks/{id}/intents/rerun-blocked`)
  2. 있으면 실제로 맥락(이전 fact)을 유지하는지 검증
  3. 없으면 blocked/exhausted intent 만 골라 재개하는 경로 추가
- **예상**: 2시간 / 위험 중
- **의존**: 없음

---

## 카테고리 D — 보류/비권장

| 항목 | 판단 |
|---|---|
| 레이스 컨디션 도구 | **보류** — 결제류 한정, 중복 거래 위험 |
| #45 다중모델 풀 | **보류** — 프로필 1개라 이득 0 |
| 워커 수 증가 | **금지** — 토큰 선형 증가 |
| 상류 자격증명 DB 계층 | **후순위** — `task_intelligence` 선행 이식 필요(3h+) |

---

## 권장 실행 순서 (의존/비용 기준)

| 순서 | 항목 | 소요 | 이유 |
|---|---|---|---|
| 1 | **A1** 비용 상한 | 40분 | 재발 방지, 즉시 |
| 2 | **A2** 도구 분석 | 30분 | 이후 모든 판단의 근거 |
| 3 | **B1** 인증 후 영역 | 2~3h | **성과 직결** |
| 4 | **B2** 정찰 조기 종료 | 1h | 토큰 절감 |
| 5 | **B3** 인증 우회 3종 | 2h | 계정 없는 대상 |
| 6 | **C1** 실패 지도 | 1h | 재시도 낭비 제거 |
| 7 | **B4** 오탐 자동 처리 | 1h | 리포트 품질 |
| 8 | **A3** 승인 게이트 | 1h | 실서비스 안전 |
| 9 | **B5** CVE→PoC | 3~4h | 장기 경쟁력 |
| 10 | **C2** 이어하기 | 2h | 비용 절감 |

**병렬 가능 조합**: A1+A2 (같은 파일 안 겹침) / B2+C1 / B3+A3
**충돌 주의**: B1 과 B2 는 둘 다 `agent/planner.go` 를 건드린다 → 동시에 하지 말 것
A1 과 A2 는 `server/` 와 `tools/` 로 분리돼 병렬 안전

---

## 새 채팅에 붙여넣을 프롬프트 (항목 하나 실행)

```
artex-ko 업그레이드 이어서. 항목: <예: A1 비용 상한>

먼저 읽어라:
- C:\Users\UserA\.config\opencode\memory\handoff-20261118-artex-redteam.md (맨 위 재발방지 체크리스트)
- C:\Users\UserA\Projects\artex-ko\docs\upgrade-plan.md (이 문서, 해당 항목)
- skill: artex-ops

그다음: python C:\Users\UserA\Projects\artex-ko\tools\artex_doctor.py
이상 없으면 위 항목의 "할 일" 순서대로 구현하고, "검증" 을 실제로 실행한 결과를 보고해라.
금지: go test ./server/, deepseek-v4-pro, 확인 없는 다중 태스크 실행.
```

---

## 현재 상태 요약 (2026-11-18 종료 시점)

- 커밋: `509bd47` (총 22개)
- 서버: 정상, deepseek-flash 단독, 활성 태스크 0
- 예산: timeout 1800s / no_result 600s / unbounded off
- 완성도(설정 대조 기준): 약 **72%**
- **미검증**: auth_session·deepseek_search·sourcemap_hunt 실제 호출 0회
- **미해결**: TeleMon 0건 (권한 확인 필요)
