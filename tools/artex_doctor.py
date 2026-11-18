#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ARTEX 세션 시작 점검 — 돈/시간 사고 재발 방지.

2026-11-18 실측 사고 3건을 매번 자동 점검한다.
  1) LLM 프로바이더 정지 ("no LLM provider configured")  -> 엔진이 유휴, 태스크 영구 정지
  2) 백그라운드 태스크가 몰래 토큰 소모 (#280: 11M)       -> 확인 없이 새 테스트를 걸면 중복 과금
  3) 비싼 모델(pro) 부활 ($10.54)                       -> 402/키/기본값 오설정

사용:
    python tools/artex_doctor.py            # 점검만
    python tools/artex_doctor.py --fix-default   # 기본 프로필이 0개면 38(deepseek-flash) 로 복구

종료 코드: 0 = 정상, 1 = 사람이 봐야 하는 문제.
"""

import argparse
import os
import re
import subprocess
import sys

PG = [
    "docker",
    "exec",
    "artex-pg",
    "psql",
    "-U",
    "artex",
    "-d",
    "artex",
    "-t",
    "-A",
    "-c",
]
FLASH_ID = 38


def q(sql: str) -> str:
    p = subprocess.run(
        PG + [sql], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if p.returncode != 0:
        return "__ERR__:" + (p.stderr or "").strip()
    return (p.stdout or "").strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--fix-default",
        action="store_true",
        help="기본 프로필이 없으면 deepseek-flash 를 승격",
    )
    args = ap.parse_args()

    problems: list[str] = []
    notes: list[str] = []

    # 1) 프로바이더
    d = q(
        "SELECT count(*) FROM llm_profiles WHERE is_default AND COALESCE(api_key,'')<>''"
    )
    if d.startswith("__ERR__"):
        problems.append(f"DB 연결 실패: {d[7:]}")
    elif d == "0":
        if args.fix_default:
            q(f"UPDATE llm_profiles SET is_default=(id={FLASH_ID})")
            d2 = q(
                "SELECT count(*) FROM llm_profiles WHERE is_default AND COALESCE(api_key,'')<>''"
            )
            if d2 == "1":
                notes.append(
                    f"기본 프로필이 없어 {FLASH_ID}번으로 복구했습니다(재시작 필요)."
                )
            else:
                problems.append(
                    "기본 프로필 복구 실패 — 키가 있는 프로필이 없을 수 있습니다."
                )
        else:
            problems.append(
                "기본 LLM 프로필 0개 → 서버 재기동하면 llm-guard 가 복구합니다(--fix-default 로 즉시 수정)."
            )
    elif d != "1":
        problems.append(f"기본 LLM 프로필이 {d}개입니다. 1개만 유지해야 합니다.")

    # 2) 실행 중 태스크
    run = q(
        "SELECT count(*) FROM tasks WHERE archived_at IS NULL AND status NOT IN ('done','failed','timeout')"
    )
    if run.isdigit() and int(run) > 0:
        detail = q(
            "SELECT string_agg(id||':'||status, ' ' ORDER BY id) FROM tasks "
            "WHERE archived_at IS NULL AND status NOT IN ('done','failed','timeout')"
        )
        notes.append(
            f"실행/대기 중 태스크 {run}개 → {detail}. 새 테스트 전에 정리 여부를 판단하세요."
        )

    # 3) 비싼 모델
    pro = q(
        "SELECT string_agg(id||':'||model||':key'||length(COALESCE(api_key,''))||':excl'||pool_exclude::text, ' ') "
        "FROM llm_profiles WHERE model ILIKE '%pro%'"
    )
    if pro and not pro.startswith("__ERR__"):
        if "key0" not in pro:
            problems.append(f"비싼 모델에 키가 남아 있습니다 → {pro}")
        else:
            notes.append(f"비싼 모델 비활성 확인 → {pro}")

    # 4) 예산 기본값
    t = q(
        "SELECT COALESCE((SELECT value FROM settings WHERE key='task_default_timeout_seconds'),'')"
    )
    n = q(
        "SELECT COALESCE((SELECT value FROM settings WHERE key='task_default_no_result_seconds'),'')"
    )
    ub = q(
        "SELECT COALESCE((SELECT value FROM settings WHERE key='task_allow_unbounded'),'')"
    )
    if ub == "true":
        problems.append(
            "task_allow_unbounded=true → 무제한 실행이 허용됩니다. 정말 필요한가요?"
        )
    else:
        notes.append(
            f"예산: timeout={t or '1800(기본)'}s, no_result={n or '600(기본)'}s, unbounded=off"
        )

    print("=== ARTEX doctor ===")
    for x in notes:
        print("  [ok] " + x)
    for x in problems:
        print("  [!!] " + x)

    # 5) TODO 원장 현황 (놓침 방지) — docs/TODO-LEDGER.md 를 실제로 파싱한다
    ledger = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "docs",
        "TODO-LEDGER.md",
    )
    if os.path.isfile(ledger):
        with open(ledger, encoding="utf-8") as f:
            text = f.read()
        todo = len(re.findall(r"^### .+— ⬜", text, re.M))
        doing = len(re.findall(r"^### .+— 🔄", text, re.M))
        done = len(re.findall(r"^### .+— ✅", text, re.M))
        print(f"  [todo] 원장: ✅{done} 🔄{doing} ⬜{todo} — 남은 {doing + todo}개")
        if todo + doing == 0 and done == 0:
            problems.append(
                "TODO 원장(docs/TODO-LEDGER.md)을 읽었지만 항목이 0개입니다 — 형식이 바뀌었는지 확인하세요"
            )
    else:
        problems.append("docs/TODO-LEDGER.md 없음 — 작업 목록이 사라졌습니다")

    if not problems:
        print("=> 정상")
        return 0
    print(f"=> 문제 {len(problems)}건 — 위 항목을 먼저 처리하세요")
    return 1


if __name__ == "__main__":
    sys.exit(main())
