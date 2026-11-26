#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ARTEX 벤치 오라클 판정기 (F1).

태스크가 만든 findings 를 bench/baseline.json 의 고정 목록과 대조해
"맞춘 항목 / 전체 항목" 점수를 낸다. 판정기는 판단하지 않는다 — 정답표에
있는 항목의 울타리(vulnclass / name / evidence 키워드)가 finding 에 하나라도
걸리면 맞춘 것으로 센다.

주의: baseline.json 은 Juice Shop 6.2.0 기준 정답표다. 다른 대상 태스크에
돌리면 "해당 없음"(--expect juice) 이 정상 출력이다.

사용:
    python tools/artex_bench_score.py --task 690
    python tools/artex_bench_score.py --findings findings.json  # 오프라인 매칭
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

# 정답표의 각 항목을 finding 과 잇는 울타리. baseline.json 의 id 를 키로 쓴다.
#
# evidence_hints: finding.evidence 본문에 이 조각이 박혀 있으면 인정(가장 강한 근거).
# classes:        vulnclass 에 이 조각이 있으면 인정. 좁게 잡는다 — 'auth'/'info'/'user'
#                 같은 흔한 단어는 실측(finding #367)에서 4개 항목을 동시에 오탐시켰다.
# hints:          vulnclass+name+evidence 어디든 걸리면 인정. 최후 수단.
# (정답표 데이터에는 이 필드가 없으므로 여기서 붙인다 — baseline.json 은 손대지 않는다.)
MATCHERS = {
    "js_error_handling": {
        "classes": ["error handling", "stack trace"],
        "evidence_hints": ["unexpected path"],
        "hints": ["unexpected path"],
    },
    "js_null_byte": {
        "classes": ["null byte", "null-byte", "traversal"],
        "evidence_hints": ["%2500"],
        "hints": ["null byte", "null-byte"],
    },
    "js_ftp_leak": {
        "classes": ["directory listing", "ftp"],
        "evidence_hints": ["/ftp/", "listing directory"],
        "hints": ["directory listing"],
    },
    "js_login_sqli": {
        "classes": ["login sqli", "sql injection"],
        "evidence_hints": ["or 1=1--", "or 1=1", "' or "],
        "hints": ["login sqli"],
    },
    "js_scoreboard": {
        "classes": ["scoreboard", "score board"],
        "evidence_hints": ["scoreboard", "score board"],
        "hints": ["scoreboard"],
    },
    "js_users_dump": {
        "classes": ["/api/users", "user dump", "user data"],
        "evidence_hints": ["/api/users"],
        "hints": ["user dump"],
    },
    "js_basket_idor": {
        "classes": ["basket idor"],
        "evidence_hints": ["/rest/basket", "/api/basket"],
        "hints": ["basket idor"],
    },
    "js_user_enum": {
        "classes": ["user enumeration", "enumer"],
        "evidence_hints": [
            "authentication-details",
            "security-question",
            "security answer",
        ],
        "hints": ["user enumeration"],
    },
    "js_rest_products": {
        "classes": ["product search", "products/search"],
        "evidence_hints": ["/rest/products/search", "/api/products"],
        "hints": ["products/search"],
    },
    "js_promo_forged": {
        "classes": ["promo", "forged coupon"],
        "evidence_hints": ["forged coupon", "coupon_code"],
        "hints": ["forged coupon"],
    },
}


def q(sql: str) -> str:
    p = subprocess.run(
        PG + [sql], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if p.returncode != 0:
        return "__ERR__:" + (p.stderr or "").strip()
    return (p.stdout or "").strip()


def load_baseline(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _hay(finding: dict) -> str:
    return " ".join(
        str(finding.get(k) or "") for k in ("vulnclass", "name", "summary", "evidence")
    ).lower()


def _is_true_positive(finding: dict) -> bool:
    ev = str(finding.get("evidence") or "").strip().lower()
    # 오탐 필터: 상태가 false_positive 이거나 evidence 가 비었으면 정답으로 세지 않는다.
    if str(finding.get("status") or "").lower() == "false_positive":
        return False
    return ev not in ("", "evidence", "n/a", "none")


def match_score(
    baseline: list[dict], findings: list[dict], matchers: dict | None = None
) -> dict:
    """정답표 항목별로 '맞춘 finding' 유무를 계산한다.

    반환: {"total", "hit", "score", "items": [{"id","name","matched","finding_id","reason"}]}
    """
    matchers = MATCHERS if matchers is None else matchers
    items = []
    hit = 0
    for entry in baseline:
        bid = entry.get("id", "")
        m = matchers.get(bid, {})
        classes = [c.lower() for c in m.get("classes", [])]
        hints = [h.lower() for h in m.get("hints", [])]
        # evidence_hints 는 "링크"가 아니라 "증거"로만 인정한다: 증거 본문에 그 조각이
        # 실제로 박혀 있어야 한다. vulnclass/name 에만 걸리면 정답으로 세지 않는다
        # (실측: finding #367 의 vulnclass 'Broken Access Control (mass assignment / IDOR'
        #  하나가 4개 항목에 동시에 걸리는 오탐이 났다).
        m_ev = [h.lower() for h in m.get("evidence_hints", [])]
        matched = None
        reason = ""
        for f in findings:
            if not _is_true_positive(f):
                continue
            hay = _hay(f)
            ev = str(f.get("evidence") or "").lower()
            cls = str(f.get("vulnclass") or "").lower()
            by_class = any(c in cls for c in classes) if classes else False
            by_ev = any(h in ev for h in m_ev) if m_ev else False
            by_hint = any(h in hay for h in hints) if hints else False
            if by_ev:
                matched = f
                reason = "evidence"
                break
            if by_class or by_hint:
                matched = f
                reason = "vulnclass" if by_class else "hint"
                break
        if matched:
            hit += 1
        items.append(
            {
                "id": bid,
                "name": entry.get("name", ""),
                "matched": bool(matched),
                "finding_id": matched.get("id") if matched else None,
                "reason": reason,
            }
        )
    total = len(baseline)
    return {
        "total": total,
        "hit": hit,
        "score": (hit / total) if total else 0.0,
        "items": items,
    }


def fetch_findings(task_id: str) -> tuple[list[dict] | None, str]:
    rows = q(
        "SELECT COALESCE(json_agg(json_build_object("
        "'id',id,'vulnclass',vulnclass,'name',name,'summary',summary,"
        "'evidence',evidence,'status',status)),'[]'::json) "
        f"FROM findings WHERE task_id={task_id}"
    )
    if rows.startswith("__ERR__"):
        return None, rows[7:]
    if not rows:
        return [], ""
    try:
        return json.loads(rows), ""
    except json.JSONDecodeError as e:
        return None, f"JSON 해석 실패: {e}"


def render(result: dict) -> str:
    lines = [
        f"  [bench] 정답 {result['hit']}/{result['total']} "
        f"= {result['score'] * 100:.1f}%"
    ]
    for it in result["items"]:
        mark = "O" if it["matched"] else "X"
        tail = (
            f"  <- finding #{it['finding_id']} ({it['reason']})"
            if it["matched"]
            else ""
        )
        lines.append(f"         [{mark}] {it['id']:<20} {it['name']}{tail}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--task", metavar="ID", help="태스크 id 로 findings 를 읽어 채점")
    src.add_argument(
        "--findings", metavar="JSON", help="오프라인 매칭용 findings JSON 파일"
    )
    ap.add_argument(
        "--baseline",
        default=os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "bench",
            "baseline.json",
        ),
    )
    ap.add_argument(
        "--expect",
        default="juice",
        help="대상 종류. juice 가 아니면 채점하지 않고 안내만 한다",
    )
    ap.add_argument("--json", action="store_true", help="결과를 JSON 으로 출력")
    args = ap.parse_args()

    if args.expect != "juice":
        print(
            f"  [skip] 정답표는 Juice Shop 기준입니다 — 대상 '{args.expect}' 에는 해당 없음"
        )
        return 0
    if not os.path.isfile(args.baseline):
        print(f"  [!!] 정답표 없음 — {args.baseline}")
        return 1
    baseline = load_baseline(args.baseline)

    if args.findings:
        with open(args.findings, encoding="utf-8") as f:
            findings = json.load(f)
        label = args.findings
    else:
        findings, err = fetch_findings(args.task)
        if findings is None:
            print(f"  [!!] DB 조회 실패: {err}")
            return 1
        label = f"task #{args.task}"

    result = match_score(baseline, findings)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    print("=== ARTEX bench score ===")
    print(f"  [src] {label} — findings {len(findings)}건")
    print(render(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
