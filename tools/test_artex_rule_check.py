import importlib.util
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

spec = importlib.util.spec_from_file_location(
    "artex_rule_check", os.path.join(HERE, "artex_rule_check.py")
)
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)


class BannedTestScanTest(unittest.TestCase):
    def test_detects_executed_go_test(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "run.ps1")
            with open(path, "w", encoding="utf-8") as f:
                f.write("go test ./server/ -count=1\n")
            hits = rc.scan_banned_test(d)
            self.assertEqual(len(hits), 1)
            self.assertIn("run.ps1:1", hits[0])

    def test_comment_is_not_a_violation(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "doc.go")
            with open(path, "w", encoding="utf-8") as f:
                f.write("// never run `go test ./server/` — poisons the dev DB\n")
            self.assertEqual(rc.scan_banned_test(d), [])

    def test_code_comparing_against_string_is_not_a_violation(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "rule.py")
            with open(path, "w", encoding="utf-8") as f:
                f.write('BANNED = "go test ./server/"\nif cmd != BANNED:\n    pass\n')
            self.assertEqual(rc.scan_banned_test(d), [])

    def test_skips_data_and_git_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            for sub in ("data", ".git"):
                os.makedirs(os.path.join(d, sub))
                with open(os.path.join(d, sub, "x.sh"), "w", encoding="utf-8") as f:
                    f.write("go test ./server/\n")
            self.assertEqual(rc.scan_banned_test(d), [])


class ModelBindingTest(unittest.TestCase):
    def run_q(self, out):
        with mock.patch.object(rc, "q", lambda _sql: out):
            return rc.check_model_binding()

    def test_keyless_excluded_profile_is_clean(self):
        self.assertEqual(self.run_q("35|deepseek-v4-pro|deepseek-v4-pro||true"), [])

    def test_key_and_not_excluded_is_violation(self):
        probs = self.run_q("35|deepseek-v4-pro|deepseek-v4-pro|sk-xxx|false")
        self.assertEqual(len(probs), 1)
        self.assertIn("실형 가능", probs[0].replace("행", "형"))

    def test_key_with_exclude_still_flagged(self):
        probs = self.run_q("35|deepseek-v4-pro|deepseek-v4-pro|sk-xxx|true")
        self.assertEqual(len(probs), 1)
        self.assertIn("키가 남아", probs[0])

    def test_db_error_surfaces(self):
        probs = self.run_q("__ERR__:connection refused")
        self.assertEqual(len(probs), 1)
        self.assertIn("DB 조회 실패", probs[0])


class LedgerTest(unittest.TestCase):
    def test_missing_ledger(self):
        with mock.patch.object(
            rc, "LEDGER", os.path.join(tempfile.gettempdir(), "nope.md")
        ):
            self.assertEqual(len(rc.check_ledger()), 1)

    def test_real_ledger_exists(self):
        self.assertEqual(rc.check_ledger(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
