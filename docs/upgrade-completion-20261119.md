# ARTEX 업그레이드 완료 기록 (2026-11-19)

> 원장(`docs/TODO-LEDGER.md`) 10개 **전부 완료**. 이 문서는 "무엇이 어떻게 됐고, 무엇이 아직 안 됐는지"를
> 다음 세션이 재조사 없이 이어받기 위한 기록이다.

## 마무리 (2026-11-21)

업그레이드는 **여기서 종료**한다. A·B·C 10개는 코드·테스트·실측까지 끝났고,
E1~E3 은 코드가 준비된 채 실측만 남았다(원장 E 섹션 참조).

**다음에 "ARTEX 이어서" 하면**: E3(자격증명→스프레이) → E1(nuclei PoC) → E2(대조 모델) 순서.

**이 리포에서 제가 만든 것과 아닌 것**
- 제 작업: A1~A3, B1~B5, C1~C2, 대조 검증 배선, nuclei 태그, 자격증명 저장소, 문서 3종
- **제 작업이 아님**: `agent/envfacts*.go`(2026-11-21 생성), `agent/history_trim*.go`,
  `agent/zz_parent_domain_escal_test.go` — 다른 작업자가 진행 중이므로 건드리지 않았다

## 커밋

| 커밋 | 내용 |
|---|---|
| `6e928d0` | A1 비용 상한 + A2 도구 사용률 |
| `797667e` | B1 프롬프트 버그, B2 정찰 가드, B4 오탐, C1 실패 지도, A3 승인 게이트 |
| `82d0402` | B3 auth_bypass, B5 버전 사다리, C2 태스크 이어하기 |
| `a6592b3` | 워커 프롬프트가 auth_session/auth_bypass 절차를 담는지 테스트 |
| `8028731` / `d7aa59b` | B1 / B5 실측 결과 원장 기록 |
| `3aa9354` | nuclei 태그, 자격증명 DB, 대조 검증(레이어) |
| `1a02fff` | **대조 검증 서버 배선(누락 수정)** |

## 항목별 결과 + 실측 근거

| 항목 | 상태 | 근거 |
|---|---|---|
| A1 비용 상한 | ✅ | `tasks.max_input_tokens`, 60초 폴링, 실DB 1100>1000 → `stop_reason=token_budget` |
| A2 도구 사용률 | ✅ | `--task`/`--recent`. #287 대조(215회, 토큰 4,508,885) DB 일치 |
| A3 승인 게이트 | ✅ | `task_approval_for_write` → ask 규칙 seed. 단위 테스트 통과 |
| B1 인증 후 영역 | ✅ | **#690**: `auth_session` 1회, `logged_in=true`, **`auth_gained=true`** |
| B2 정찰 조기 종료 | ✅ | `agent/recon_guard.go`, 테스트 10개 |
| B3 인증 우회 | ✅ | `auth_bypass`(세션 고정·Host 조작). JWT kid 는 기존 `jwt_attack` 재사용 |
| B4 오탐 자동 전환 | ✅ | `finding_verify_auto_fp`(기본 false), 실DB 2회 실패 → `false_positive` |
| B5 CVE→PoC | ✅ | **#692**: 버전 fact → `deepseek_search` **12회** → CVE fact(CVE-2015-9235 등) |
| C1 실패 지도 | ✅ | `GET /api/tasks/{id}/failure-map`, 테스트 3/3 |
| C2 태스크 이어하기 | ✅ | `POST /api/tasks/{id}/resume`(blocked+exhausted, stopped 제외) |

## 이번에 발견한 **진짜 원인** (재조사 금지)

### 1. auth_session 이 0회였던 이유 — 프롬프트 버그
`agent/worker.go` 의 auth_session 안내가 **`if sourcemap` 블록 안에** 있었다.
sourcemap 도구가 꺼지면 도구는 등록되는데 **프롬프트 안내만 사라졌다.**
→ `authSession` 플래그 분리로 수정. `TestWebAttackBlockAuthSessionIndependent` 로 고정.

### 2. deepseek_search 가 0회였던 이유 — 에이전트 플래그
전역 `web_search_enabled=true` 인데도 `agents` 테이블의 **`worker`/`planner` `web_search=false`** 여서
`server.go:522 webSearchFor()` 가 도구를 제거했다. `true` 로 바꾸자 즉시 동작(#692).
**`deepseek_search` 는 활성 프로필의 API 키를 빌려 쓴다**(별도 키 없음).

### 3. 태스크를 직접 만들 때의 함정 2가지
- **의도(intent) 없이 만들면 즉시 `done`** — 엔진이 "목표 달성"으로 오판(#689가 이렇게 실패).
  → `CreateTaskWithOptions` + `store.AddIntent(...)` 를 함께 해야 한다.
- **엔진은 시작 시 태스크 목록을 고정** — DB에 넣어도 **재시작 전에는 집어가지 않는다.**

### 4. 대조 검증(C)이 "완료처럼 보였지만 동작 안 함"
db·agent 레이어만 만들고 **server 배선(`FindingCrossCheckReviewer`/`Provider`)이 없었다.**
스위치를 켜도 모델 호출 0회. → `server/finding_crosscheck_wire.go` 로 배선, 테스트로 고정.
**교훈: 설정 키가 있고 컴파일되면 "동작한다"고 착각하게 된다. 배선 테스트를 반드시 남긴다.**

## 아직 안 된 것 (정직한 목록)

| 항목 | 왜 |
|---|---|
| B5 nuclei **실제 PoC 실행** | 컨테이너 미기동 상태였음. 호스트 `nuclei.exe v3.11.1` 로 argv 수용만 확인 |
| C 대조 모델 **실호출** | DB에 **활성 프로필과 다른 모델 프로필이 없음**(`pro`는 키 삭제됨). 배선·테스트는 완료 |
| 자격증명 → 스프레이 자동 연결 | 저장소와 플래너 주입까지 완료. `credential_attack` 이 이 목록을 읽어 쓰는 경로는 미구현 |
| 원장에 없는 제안서 #8 | 레이스 컨디션 — 보류 권장(대상 한정·중복 거래 위험) |

## 새 세션에서 **하지 말 것**

- 관리자 비밀번호를 채팅에 받아 적기 — 해킹이다. DB 직접 경로 또는 사용자가 직접 입력
- `go test ./server/` 를 반복 실행 — `llm_profiles` 에 쓰레기를 만들고 **`is_default` 를 꺼버린다**
  (그러면 모든 태스크가 `created` 에서 정지). 실행 후 반드시 `--fix-default` 확인
- stash push/pop 반복 — **다른 작업자의 파일을 서로 다른 시점 상태로 섞는다**(이번에 빌드가 깨진 원인)
- Docker 가 죽었을 때 `artex.exe` 를 켜둔 채로 두기 — 13시간 동안 재연결 로그 3.3만 줄을 쌓았다

## 검증 명령

```powershell
chcp 65001; $env:PYTHONIOENCODING="utf-8"
python C:\Users\UserA\Projects\artex-ko\tools\artex_doctor.py
python C:\Users\UserA\Projects\artex-ko\tools\artex_doctor.py --item B5

cd C:\Users\UserA\Projects\artex-ko
go build ./...
go vet ./agent/ ./server/ ./db/
$env:ARTEX_PG_DSN="postgres://artex:artex_local_dev_2026@127.0.0.1:5434/artex?sslmode=disable"
go test ./agent/ ./report/ ./intercept/ ./guard/ -count=1
go test ./db/ -count=1   # TestCompanyScopeAttribution 은 기존 실패(무관)
```

## 실측 비용 (참고)

| 태스크 | 호출 | 입력 토큰 | 결과 |
|---|---|---|---|
| #690 (B1) | 21 | 459,154 | auth_gained=true |
| #692 (B5) | 19 | 419,780 | deepseek_search 12회 |
