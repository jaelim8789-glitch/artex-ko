#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AGENTS.md 의 '금지' 규칙을 코드로 강제한다 (F5).

규칙이 문장으로만 있으면 에이전트가 잊는다. 여기서는 그 문장들을 실제로 검사한다.
  - go test ./server/  : 실 DB 오염 이력 → 이 패턴이 프로젝트 코드/설정에 들어오면 실패
  - deepseek-v4-pro    : $10.54 사고 → DB 활성 프로필/에이전트 바인딩에 살아 있으면 실패
  - 원장 경로          : docs/TODO-LEDGER.md 가 없으면 실패

사용:
    python tools/artex_rule_check.py
    python tools/artex_rule_check.py --json

종료 코드: 0 = 규칙 위반 없음, 1 = 위반 있음.
"""

import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "docs", "TODO-LEDGER.md")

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

# 스캔 대상에서 뺄 디렉터리(빌드 산출물/데이터/의존성).
SKIP_DIRS = {
    ".git",
    "node_modules",
    "data",
    "backup",
    "dist",
    "web",
    ".pytest_cache",
    "__pycache__",
}
BANNED_TEST = "go test ./server/"
BANNED_MODEL = "deepseek-v4-pro"


def q(sql: str) -> str:
    p = subprocess.run(
        PG + [sql], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if p.returncode != 0:
        return "__ERR__:" + (p.stderr or "").strip()
    return (p.stdout or "").strip()


def scan_banned_test(root: str) -> list[str]:
    """`go test ./server/` 를 실행하는 파일을 찾는다.

    주석/문서에서 '금지'로 언급하는 것은 위반이 아니다. 실제로 명령을 실행하는
    줄만 골라낸다 — 줄이 go test 로 시작하고 ./server 를 대상으로 할 때만.
    """
    hits: list[str] = []
    pat = re.compile(r"^\s*(?:run|exec\.Command\([^)]*)?go\s+test\s+\./server", re.I)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if not name.endswith(
                (".go", ".py", ".sh", ".ps1", ".yml", ".yaml", ".toml")
            ):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    for i, line in enumerate(f, 1):
                        stripped = line.strip()
                        if stripped.startswith("//") or stripped.startswith("#"):
                            continue
                        if (
                            pat.search(line)
                            and "-run TestX()" not in line
                            and "!=" not in line
                            and "==" not in line
                            and "strings.Contains" not in line
                        ):
                            hits.append(f"{os.path.relpath(path, root)}:{i}")
            except OSError:
                continue
    return hits


def check_model_binding() -> list[str]:
    """비싼 모델이 DB 에서 실행 가능한 상태로 살아 있는지 본다.

    키가 없거나 pool_exclude=true 면 실행 경로가 없다(loadProfileConfig 가 거부).
    그것도 아니면 위반으로 보고한다.
    """
    rows = q(
        f"SELECT id||'|'||name||'|'||model||'|'||"
        f"COALESCE(api_key,'')||'|'||pool_exclude::text FROM llm_profiles WHERE model ILIKE '%{BANNED_MODEL}%'"
    )
    if rows.startswith("__ERR__"):
        return [f"DB 조회 실패: {rows[7:]}"]

    problems: list[str] = []
    for line in rows.splitlines():
        if not line.strip():
            continue
        parts = line.split("|")
        if len(parts) < 5:
            continue
        pid, name, model, key, excl = parts[0], parts[1], parts[2], parts[3], parts[4]
        has_key = bool(key.strip())
        excluded = excl.strip().lower() == "true"
        if has_key and not excluded:
            problems.append(
                f"비싼 모델이 실행 가능: id={pid} name={name} model={model} "
                "(api_key 있음 + pool_exclude=false)"
            )
        elif has_key and excluded:
            problems.append(
                f"비싼 모델에 키가 남아 있음(explicit 바인딩 시 실행 가능): id={pid} name={name}"
            )
    return problems


def check_ledger() -> list[str]:
    if not os.path.isfile(LEDGER):
        return [f"원장 없음: {LEDGER}"]
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="결과를 JSON 으로 출력")
    args = ap.parse_args()

    problems: list[str] = []
    problems.extend(scan_banned_test(ROOT))
    problems.extend(check_model_binding())
    problems.extend(check_ledger())

    if args.json:
        print(json.dumps({"problems": problems}, ensure_ascii=False, indent=2))
        return 1 if problems else 0

    print("=== ARTEX rule check ===")
    if not problems:
        print("  [ok] 금지 규칙 위반 없음")
        return 0
    for p in problems:
        print("  [!!] " + p)
    print(f"=> 위반 {len(problems)}건")
    return 1


if __name__ == "__main__":
    sys.exit(main())
