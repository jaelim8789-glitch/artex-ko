import importlib.util
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

spec = importlib.util.spec_from_file_location(
    "artex_bench_score", os.path.join(HERE, "artex_bench_score.py")
)
bs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bs)

BASELINE = [
    {"id": "js_error_handling", "name": "500 error stack"},
    {"id": "js_ftp_leak", "name": "FTP dir listing"},
    {"id": "js_login_sqli", "name": "Login SQLi"},
]


def f(id, vulnclass="", name="", evidence="", status="pending"):
    return {
        "id": id,
        "vulnclass": vulnclass,
        "name": name,
        "summary": "",
        "evidence": evidence,
        "status": status,
    }


class MatchScoreTest(unittest.TestCase):
    def test_empty_findings_score_zero(self):
        r = bs.match_score(BASELINE, [])
        self.assertEqual(r["hit"], 0)
        self.assertEqual(r["total"], 3)
        self.assertEqual(r["score"], 0.0)
        self.assertFalse(any(i["matched"] for i in r["items"]))

    def test_class_match_counts(self):
        r = bs.match_score(
            BASELINE, [f(7, vulnclass="Login SQLi", evidence="token in response")]
        )
        ids = {i["id"]: i for i in r["items"]}
        self.assertTrue(ids["js_login_sqli"]["matched"])
        self.assertEqual(ids["js_login_sqli"]["finding_id"], 7)
        self.assertEqual(r["hit"], 1)
        self.assertAlmostEqual(r["score"], 1 / 3)

    def test_evidence_hint_match_counts(self):
        r = bs.match_score(
            BASELINE, [f(9, vulnclass="Misc", evidence="GET /ftp/package.json.bak 200")]
        )
        ids = {i["id"]: i for i in r["items"]}
        self.assertTrue(ids["js_ftp_leak"]["matched"])
        self.assertEqual(ids["js_ftp_leak"]["reason"], "evidence")

    def test_false_positive_and_empty_evidence_excluded(self):
        findings = [
            f(1, vulnclass="Login SQLi", evidence="token"),
            f(2, vulnclass="FTP", evidence="", status="pending"),
            f(3, vulnclass="FTP", evidence="/ftp listing", status="false_positive"),
        ]
        r = bs.match_score(BASELINE, findings)
        ids = {i["id"]: i for i in r["items"]}
        self.assertTrue(ids["js_login_sqli"]["matched"])
        self.assertEqual(
            ids["js_login_sqli"]["finding_id"],
            1,
            "빈 evidence 오탐을 먼저 잡으면 안 된다",
        )
        self.assertFalse(
            ids["js_ftp_leak"]["matched"], "false_positive 는 정답으로 세지 않는다"
        )

    def test_all_hit_scores_one(self):
        findings = [
            f(
                1,
                vulnclass="Error Handling",
                evidence="Unexpected path: /api/Products/1/x",
            ),
            f(2, vulnclass="FTP", evidence="GET /ftp/ -> 200 listing directory"),
            f(
                3,
                vulnclass="SQL Injection",
                evidence="POST /rest/user/login '\" OR 1=1-- -> 200 token",
            ),
        ]
        r = bs.match_score(BASELINE, findings)
        self.assertEqual(r["hit"], 3)
        self.assertEqual(r["score"], 1.0)

    def test_broad_vulnclass_no_longer_cross_matches(self):
        # 실측 회귀(finding #367): 'Broken Access Control (mass assignment / IDOR ...' 하나가
        # 여러 항목에 동시에 걸리던 오탐. 이제 evidence 가 없으면 하나도 맞히면 안 된다.
        findings = [
            f(
                367,
                vulnclass="Broken Access Control (mass assignment / IDOR via alg=none JWT)",
                evidence="2FA secret overwritten via forged token",
            )
        ]
        r = bs.match_score(BASELINE, findings)
        self.assertEqual(r["hit"], 0, "넓은 vulnclass 만으로는 정답으로 세지 않는다")

    def test_evidence_beats_class_in_single_finding(self):
        # evidence 가 명확한데 같은 finding 의 vulnclass 가 여러 항목에 걸리는 경우,
        # evidence 로 맞힌 항목이 정답으로 기록되어야 한다.
        findings = [
            f(
                5,
                vulnclass="Information Disclosure / SQL Injection",
                evidence="GET /ftp/ -> directory listing",
            )
        ]
        r = bs.match_score(BASELINE, findings)
        ids = {i["id"]: i for i in r["items"]}
        self.assertTrue(ids["js_ftp_leak"]["matched"])
        self.assertEqual(ids["js_ftp_leak"]["reason"], "evidence")

    def test_real_baseline_loads_and_ids_have_matchers(self):
        path = os.path.join(os.path.dirname(HERE), "bench", "baseline.json")
        with open(path, encoding="utf-8") as fh:
            base = json.load(fh)
        self.assertGreater(len(base), 5)
        missing = [e["id"] for e in base if e["id"] not in bs.MATCHERS]
        self.assertEqual(missing, [], f"정답표 항목에 매처가 없다: {missing}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
