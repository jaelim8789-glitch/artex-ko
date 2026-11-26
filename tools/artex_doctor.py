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
    python tools/artex_doctor.py --task 287      # 태스크 도구 사용률 분석
    python tools/artex_doctor.py --recent        # 최근 완료 태스크 5개 비교

종료 코드: 0 = 정상, 1 = 사람이 봐야 하는 문제.
"""

import argparse
import json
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
PYTHON_RATIO_WARN = 0.7
RECENT_LIMIT = 5
# created 상태로 이 일수 이상 갱신이 없으면 좀비 태스크로 본다(F3).
STALE_CREATED_DAYS = 1

# agent/ 의 등록 도구 이름에서 가져온 목록. 이 도구들이 한 번도 안 불리면 정찰만 한 것이다.
ATTACK_TOOLS = [
    "http_probe",
    "port_scan",
    "nuclei_scan",
    "jwt_attack",
    "auth_session",
    "sourcemap_hunt",
    "credential_extract",
    "deepseek_search",
]


def q(sql: str) -> str:
    p = subprocess.run(
        PG + [sql], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if p.returncode != 0:
        return "__ERR__:" + (p.stderr or "").strip()
    return (p.stdout or "").strip()


def ledger_item(item_id: str) -> int:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ledger = os.path.join(root, "docs", "TODO-LEDGER.md")
    if not os.path.isfile(ledger):
        print(f"  [!!] docs/TODO-LEDGER.md 없음 — {ledger}")
        return 1
    with open(ledger, encoding="utf-8") as f:
        lines = f.read().splitlines()

    want = item_id.strip().lower()
    start = -1
    for i, ln in enumerate(lines):
        m = re.match(r"^### ([A-Za-z]\d+)\.", ln)
        if m and m.group(1).lower() == want:
            start = i
            break
    if start < 0:
        ids = [
            re.match(r"^### ([A-Za-z]\d+)\.", ln).group(1)
            for ln in lines
            if re.match(r"^### ([A-Za-z]\d+)\.", ln)
        ]
        print(f"  [!!] 원장에 '{item_id}' 항목이 없습니다. 사용 가능: {', '.join(ids)}")
        return 1

    end = len(lines)
    for j in range(start + 1, len(lines)):
        if lines[j].startswith("### ") or lines[j].startswith("## "):
            end = j
            break

    todo = len(re.findall(r"^### .+— ⬜", "\n".join(lines), re.M))
    doing = len(re.findall(r"^### .+— 🔄", "\n".join(lines), re.M))
    done = len(re.findall(r"^### .+— ✅", "\n".join(lines), re.M))
    print("=== ARTEX doctor ===")
    print(f"  [todo] 원장: ✅{done} 🔄{doing} ⬜{todo} — 남은 {doing + todo}개")
    print()
    print("\n".join(lines[start:end]).rstrip())

    m = re.search(r"— (⬜|🔄|✅|⏸|❌)", lines[start])
    if m and m.group(1) in ("⬜", "🔄"):
        print(
            "\n  [다음] 상태를 🔄 로 올리고 DoD 를 위에서부터 실제로 실행한다. "
            "체크박스를 검증 없이 [x] 로 바꾸지 말 것."
        )
    return 0


def task_usage(task_id: str, quiet: bool = False) -> tuple[int, dict] | None:
    head = q(
        "SELECT t.status||'|'||COALESCE(t.completed_at::text,'')||'|'||"
        "COALESCE(EXTRACT(EPOCH FROM (COALESCE(t.completed_at, now()) - t.created_at))::bigint::text,'0')||'|'||"
        f"COALESCE((SELECT sum(input_tokens) FROM llm_usage WHERE task_id='{task_id}'),0)::text||'|'||"
        f"(SELECT count(*) FROM findings WHERE task_id={task_id})::text||'|'||t.exploration_id::text "
        f"FROM tasks t WHERE t.id={task_id}"
    )
    if head.startswith("__ERR__"):
        if not quiet:
            print(f"  [!!] DB 조회 실패: {head[7:]}")
        return None
    if not head:
        if not quiet:
            print(f"  [!!] 태스크 #{task_id} 가 없습니다")
        return None
    status, completed, secs, tokens, n_find, expl = head.split("|")

    rows = q(
        "SELECT tool, count(*) FROM activity "
        f"WHERE kind='tool_use' AND exploration_id={expl} GROUP BY tool ORDER BY 2 DESC, 1"
    )
    if rows.startswith("__ERR__"):
        if not quiet:
            print(f"  [!!] activity 조회 실패: {rows[7:]}")
        return None
    calls: list[tuple[str, int]] = []
    for ln in rows.splitlines():
        if not ln.strip():
            continue
        name, cnt = ln.rsplit("|", 1)
        if cnt.isdigit():
            calls.append((name, int(cnt)))

    py = q(
        "SELECT count(*) FROM activity "
        f"WHERE kind='tool_use' AND exploration_id={expl} AND summary ILIKE '%python%'"
    )
    atk = q(
        "SELECT count(*) FROM activity "
        f"WHERE kind='tool_use' AND exploration_id={expl} AND tool IN "
        "('" + "','".join(ATTACK_TOOLS) + "')"
    )
    info = {
        "id": task_id,
        "status": status,
        "completed": completed,
        "secs": int(secs or 0),
        "tokens": int(tokens or 0),
        "findings": int(n_find),
        "calls": calls,
        "total": sum(c for _, c in calls),
        "python": int(py) if py.isdigit() else 0,
        "attack": int(atk) if atk.isdigit() else 0,
        "exploration": expl,
    }
    info["ratio"] = info["python"] / info["total"] if info["total"] else 0.0
    return 0, info


def task_report(task_id: str) -> int:
    got = task_usage(task_id)
    if got is None:
        return 1
    info = got[1]
    hh, mm = divmod(info["secs"] // 60, 60)
    print("=== ARTEX doctor ===")
    print(
        f"  [task] #{info['id']} {info['status']} — 소요 {hh}h{mm:02d}m, "
        f"입력 토큰 {info['tokens']:,}, finding {info['findings']}건"
    )
    print(f"  [tool] 총 호출 {info['total']}회")
    for name, cnt in info["calls"]:
        mark = " (공격)" if name in ATTACK_TOOLS else ""
        print(f"         {name:<26} {cnt:>5}{mark}")
    print(
        f"  [rate] python {info['python']}/{info['total']} = {info['ratio'] * 100:.0f}%"
    )
    print(f"  [rate] 공격 도구 호출 {info['attack']}회")

    problems: list[str] = []
    if info["ratio"] > PYTHON_RATIO_WARN:
        problems.append(
            f"python 비율 {info['ratio'] * 100:.0f}% > {PYTHON_RATIO_WARN * 100:.0f}% "
            "— 내장 도구 대신 손으로 스크립트를 쓰고 있습니다"
        )
    if info["attack"] == 0:
        problems.append(
            "공격 도구 호출 0회 — 정찰만 하고 실제 payload 를 보내지 않았습니다"
        )
    for x in problems:
        print("  [!!] " + x)
    return 1 if problems else 0


def recent_report() -> int:
    ids = q(
        "SELECT id FROM tasks WHERE status IN ('done','failed','timeout') "
        f"ORDER BY COALESCE(completed_at, updated_at) DESC, id DESC LIMIT {RECENT_LIMIT}"
    )
    if ids.startswith("__ERR__"):
        print(f"  [!!] DB 조회 실패: {ids[7:]}")
        return 1
    if not ids.strip():
        print("  [!!] 완료된 태스크가 없습니다")
        return 1

    print("=== ARTEX doctor ===")
    print(
        f"  {'id':>5} {'status':<8} {'호출':>4} {'python':>7} {'공격':>4} {'finding':>7} {'토큰':>10} {'소요':>7}  경고"
    )
    problems = 0
    for tid in ids.split():
        got = task_usage(tid, quiet=True)
        if got is None:
            print(f"  {tid:>5}  (조회 실패)")
            continue
        info = got[1]
        hh, mm = divmod(info["secs"] // 60, 60)
        warn = []
        if info["ratio"] > PYTHON_RATIO_WARN:
            warn.append("python과다")
        if info["attack"] == 0:
            warn.append("공격0")
        problems += len(warn)
        print(
            f"  {info['id']:>5} {info['status']:<8} {info['total']:>4} "
            f"{info['python']:>3}({info['ratio'] * 100:.0f}%) {info['attack']:>4} "
            f"{info['findings']:>7} {info['tokens']:>10,} {hh}h{mm:02d}m  {', '.join(warn)}"
        )
    return 1 if problems else 0


def bench_report(task_id: str) -> int:
    """F1: 벤치 오라클 점수를 doctor 안에서 바로 낸다.

    판정 로직은 tools/artex_bench_score.py 한 곳에만 둔다(중복 구현 금지).
    정답표는 Juice Shop 전용이라 다른 대상 태스크에는 '해당 없음'을 안내한다.
    """
    got = task_usage(task_id, quiet=True)
    if got is None:
        print(f"  [!!] 태스크 #{task_id} 가 없습니다")
        return 1
    tool = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "artex_bench_score.py"
    )
    p = subprocess.run(
        [sys.executable, tool, "--task", task_id],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    out = (p.stdout or "").strip()
    err = (p.stderr or "").strip()
    if p.returncode != 0 or not out:
        print(f"  [!!] 채점 실패: {out or err}")
        return 1
    print("=== ARTEX doctor ===")
    print(out)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--fix-default",
        action="store_true",
        help="기본 프로필이 없으면 deepseek-flash 를 승격",
    )
    ap.add_argument(
        "--item",
        metavar="ID",
        help="원장 항목 본문(소요/위험/DoD)을 출력한다. 예: --item A1",
    )
    ap.add_argument(
        "--task",
        metavar="ID",
        help="태스크의 도구 사용률(python 비율/공격 도구/finding/토큰/소요)을 분석한다. 예: --task 287",
    )
    ap.add_argument(
        "--recent",
        action="store_true",
        help=f"최근 완료 태스크 {RECENT_LIMIT}개를 표로 비교한다",
    )
    ap.add_argument(
        "--bench",
        metavar="ID",
        help="태스크를 bench/baseline.json(Juice Shop 정답표)과 대조해 점수를 낸다. 예: --bench 193",
    )
    args = ap.parse_args()

    if args.item:
        return ledger_item(args.item)
    if args.task:
        return task_report(args.task)
    if args.recent:
        return recent_report()
    if args.bench:
        return bench_report(args.bench)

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

    # 2b) 정체 태스크 (F3). created 상태로 오래 멈춘 행은 '대기 중'이 아니라
    # '엔진이 집어가지 못한 좀비'다. 2026-11-26 실측: 261건이 updated_at 5일 전인데
    # 위 2)는 이것을 [ok] 로 통과시켰다. 1일 이상이면 사람이 봐야 한다.
    stale = q(
        "SELECT count(*) FROM tasks WHERE status='created' AND archived_at IS NULL "
        f"AND updated_at < now() - interval '{STALE_CREATED_DAYS} days'"
    )
    if stale.isdigit() and int(stale) > 0:
        oldest = q(
            "SELECT min(updated_at)::date::text FROM tasks WHERE status='created' "
            f"AND archived_at IS NULL AND updated_at < now() - interval '{STALE_CREATED_DAYS} days'"
        )
        sample = q(
            "SELECT string_agg(id::text, ' ' ORDER BY id DESC) FROM (SELECT id FROM tasks "
            "WHERE status='created' AND archived_at IS NULL "
            f"AND updated_at < now() - interval '{STALE_CREATED_DAYS} days' "
            "ORDER BY id DESC LIMIT 8) s"
        )
        problems.append(
            f"정체 태스크 {stale}건 — created 상태로 {STALE_CREATED_DAYS}일 이상 멈춤"
            f"(가장 오래된 갱신 {oldest}). 최근: {sample}. "
            "새 태스크를 걸기 전에 정리(archive/control)하세요."
        )
    elif stale.isdigit():
        notes.append(f"정체 태스크 0건 ({STALE_CREATED_DAYS}일 기준)")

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

    # 6) AGENTS.md 금지 규칙을 코드로 검사한다(F5).
    rule = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "artex_rule_check.py"
    )
    if os.path.isfile(rule):
        rp = subprocess.run(
            [sys.executable, rule, "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            found = json.loads(rp.stdout or "{}").get("problems", [])
        except json.JSONDecodeError:
            found = [f"규칙 검사 출력 해석 실패: {(rp.stderr or '').strip()[:120]}"]
        for x in found:
            problems.append("규칙 위반: " + x)
        if not found:
            notes.append("금지 규칙 위반 0건(go test ./server/ · 비싼 모델 · 원장)")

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
