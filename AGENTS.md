# ARTEX 프로젝트 규칙

전역 규칙(`~/.codex/AGENTS.md`)과 `config.toml`의 `developer_instructions`가 함께 적용된다.

## 실행 전 필수
- ARTEX로 **태스크 생성·테스트·벤치·스캔**을 하라는 요청이 오면, 첫 행동은 doctor 점검이다:
  `python C:\Users\UserA\Projects\artex-ko\tools\artex_doctor.py`
- 점검에서 `[!!]` 가 나오거나 실행 중 태스크가 있으면 **새 태스크를 걸기 전에 사용자에게 보고**한다.

## 금지
- `go test ./server/` — 실 DB 오염 이력 있음
- `deepseek-v4-pro` 사용 — 2026-11-18 $10.54 사고
- 확인 없는 다중 태스크 동시 실행

## TODO 원장
- 유일한 공식 원장: `C:\Users\UserA\Projects\artex-ko\docs\TODO-LEDGER.md`
- 작업 시작 시 🔄, DoD 체크박스를 실제 실행해 확인한 뒤에만 ✅ 로 바꾼다.
- 새 작업은 원장에 항목을 추가한 뒤 진행한다.
