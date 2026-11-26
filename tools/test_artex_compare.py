import importlib.util
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

spec = importlib.util.spec_from_file_location(
    "artex_compare", os.path.join(HERE, "artex_compare.py")
)
cmp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cmp)


class TaskRowTest(unittest.TestCase):
    def test_parses_row_and_computes_ratios(self):
        rows = {
            "FROM tasks t WHERE t.id=": "done||12|3600|1000000|20000|500|3|login sqli",
            "FROM activity WHERE kind='tool_use'": "Bash|40\nhttp_probe|10",
        }

        def fake_q(sql):
            for needle, val in rows.items():
                if needle in sql:
                    return val
            return ""

        with mock.patch.object(cmp, "q", fake_q):
            info = cmp.task_row("7")
        self.assertEqual(info["input"], 1_000_000)
        self.assertEqual(info["calls"], 500)
        self.assertEqual(info["tok_per_call"], 2000)
        self.assertAlmostEqual(info["out_ratio"], 20000 / 1020000 * 100)
        self.assertEqual(info["top_tools"], ["Bash:40", "http_probe:10"])

    def test_zero_calls_does_not_divide(self):
        def fake_q(sql):
            if "FROM tasks t WHERE t.id=" in sql:
                return "created||3|60|0|0|0|0|x"
            return ""

        with mock.patch.object(cmp, "q", fake_q):
            info = cmp.task_row("9")
        self.assertEqual(info["tok_per_call"], 0)
        self.assertEqual(info["out_ratio"], 0.0)

    def test_missing_task_returns_none(self):
        with mock.patch.object(cmp, "q", lambda _s: ""):
            self.assertIsNone(cmp.task_row("999999"))

    def test_db_error_returns_none(self):
        with mock.patch.object(cmp, "q", lambda _s: "__ERR__:boom"):
            self.assertIsNone(cmp.task_row("1"))


class RecentIdsTest(unittest.TestCase):
    def test_filters_non_numeric(self):
        with mock.patch.object(cmp, "q", lambda _s: "12\n13\nok\n"):
            self.assertEqual(cmp.recent_ids(5), ["12", "13"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
