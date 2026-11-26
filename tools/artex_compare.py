#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""하네스 실측 비교표 (F6).

같은 지표로 태스크들을 나란히 놓고 본다. 논문이 요구하는 형식(arXiv 2610.04433):
"하네스 차이를 보고할 때는 같은 설정 재실행을 함께 보고하라" — 그래서 토큰/점수/
도구분포를 한 표에 놓고, 재실행(같은 목표의 다른 태스크)이 있으면 같이 보여준다.

사용:
    python tools/artex_compare.py --tasks 193,796,810
    python tools/artex_compare.py --recent 5
    python tools/artex_compare.py --tasks 193,796 --json
"""

import argparse
import json
import os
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


def q(sql: str) -> str:
    p = subprocess.run(
        PG + [sql], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if p.returncode != 0:
        return "__ERR__:" + (p.stderr or "").strip()
    return (p.stdout or "").strip()


def task_row(task_id: str) -> dict | None:
    head = q(
        "SELECT t.status||'|'||COALESCE(t.stop_reason,'')||'|'||t.exploration_id::text||'|'||"
        "COALESCE(EXTRACT(EPOCH FROM (COALESCE(t.completed_at, now()) - t.created_at))::bigint::text,'0')||'|'||"
        "COALESCE((SELECT sum(input_tokens) FROM llm_usage u WHERE u.task_id=t.id::text AND u.status='ok'),0)::text||'|'||"
        "COALESCE((SELECT sum(output_tokens) FROM llm_usage u WHERE u.task_id=t.id::text AND u.status='ok'),0)::text||'|'||"
        "COALESCE((SELECT count(*) FROM llm_usage u WHERE u.task_id=t.id::text AND u.status='ok'),0)::text||'|'||"
        "COALESCE((SELECT count(*) FROM findings f WHERE f.task_id=t.id),0)::text||'|'||"
        "COALESCE(substr(t.description,1,40),'') "
        f"FROM tasks t WHERE t.id={int(task_id)}"
    )
    if head.startswith("__ERR__") or not head:
        return None
    parts = head.split("|")
    if len(parts) < 9:
        return None
    status, stop, expl, secs, inp, out, calls, finds, desc = parts[:9]
    info = {
        "id": task_id,
        "status": status,
        "stop_reason": stop,
        "secs": int(secs or 0),
        "input": int(inp or 0),
        "output": int(out or 0),
        "calls": int(calls or 0),
        "findings": int(finds or 0),
        "desc": desc,
    }
    info["tok_per_call"] = info["input"] // info["calls"] if info["calls"] else 0
    tot = info["input"] + info["output"]
    info["out_ratio"] = (info["output"] / tot * 100) if tot else 0.0
    rows = q(
        "SELECT tool, count(*) FROM activity WHERE kind='tool_use' "
        f"AND exploration_id={int(expl)} GROUP BY tool ORDER BY 2 DESC LIMIT 5"
    )
    top = []
    for ln in rows.splitlines():
        if "|" in ln:
            name, cnt = ln.rsplit("|", 1)
            if cnt.isdigit():
                top.append(f"{name}:{cnt}")
    info["top_tools"] = top
    return info


def bench_score(task_id: str) -> tuple[int, int] | None:
    tool = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "artex_bench_score.py"
    )
    p = subprocess.run(
        [sys.executable, tool, "--task", task_id, "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if p.returncode != 0:
        return None
    try:
        d = json.loads(p.stdout)
        return d.get("hit", 0), d.get("total", 0)
    except (json.JSONDecodeError, AttributeError):
        return None


def recent_ids(limit: int) -> list[str]:
    ids = q(
        "SELECT id::text FROM tasks WHERE status IN ('done','failed','timeout') "
        f"ORDER BY COALESCE(completed_at, updated_at) DESC, id DESC LIMIT {int(limit)}"
    )
    return [x for x in ids.split() if x.isdigit()]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", help="쉼표로 구분한 태스크 id 목록")
    ap.add_argument("--recent", type=int, metavar="N", help="최근 완료 태스크 N개")
    ap.add_argument("--no-bench", action="store_true", help="벤치 점수 조회 생략")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.tasks:
        ids = [x.strip() for x in args.tasks.split(",") if x.strip().isdigit()]
    elif args.recent:
        ids = recent_ids(args.recent)
    else:
        ap.error("--tasks 또는 --recent 가 필요합니다")
    if not ids:
        print("  [!!] 대상 태스크가 없습니다")
        return 1

    rows = []
    for tid in ids:
        info = task_row(tid)
        if info is None:
            print(f"  [!!] 태스크 #{tid} 조회 실패")
            continue
        if not args.no_bench:
            got = bench_score(tid)
            if got:
                info["bench"] = f"{got[0]}/{got[1]}"
        rows.append(info)

    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0

    print("=== ARTEX harness compare ===")
    hdr = f"  {'id':>5} {'status':<8} {'input':>11} {'calls':>6} {'tok/call':>9} {'out%':>5} {'find':>5} {'bench':>6} {'시간':>7}  top tools"
    print(hdr)
    for r in rows:
        hh, mm = divmod(r["secs"] // 60, 60)
        print(
            f"  {r['id']:>5} {r['status']:<8} {r['input']:>11,} {r['calls']:>6} "
            f"{r['tok_per_call']:>9,} {r['out_ratio']:>4.1f}% {r['findings']:>5} "
            f"{r.get('bench', '-'):>6} {hh:>4}h{mm:02d}m  {', '.join(r['top_tools'])}"
        )
    print()
    print("  주의: 토큰이 큰 태스크와 작은 태스크를 '목표'가 다르면 비교하지 말 것.")
    print("        같은 목표의 태스크끼리만 재실행 대조로 읽는다(arXiv 2610.04433).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
