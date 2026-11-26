import importlib.util
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

spec = importlib.util.spec_from_file_location(
    "artex_doctor", os.path.join(HERE, "artex_doctor.py")
)
doctor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(doctor)


def fake_q(responses):
    def _q(sql):
        for needle, value in responses.items():
            if needle in sql:
                return value
        return ""

    return _q


class StaleTaskCheckTest(unittest.TestCase):
    def run_main(self, responses, argv=None):
        argv = argv or ["artex_doctor.py"]
        with (
            mock.patch.object(doctor, "q", fake_q(responses)),
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(doctor, "ledger_item", return_value=0),
        ):
            return doctor.main()

    def base(self, stale, detail=""):
        return {
            "SELECT count(*) FROM llm_profiles WHERE is_default": "1",
            "SELECT count(*) FROM tasks WHERE archived_at IS NULL AND status NOT IN": "0",
            "SELECT string_agg(id::text, ' ' ORDER BY id DESC)": "897 896",
            "SELECT min(updated_at)::date::text": "2026-11-21",
            "SELECT count(*) FROM tasks WHERE status='created'": stale,
            "FROM llm_profiles WHERE model ILIKE '%pro%'": "35:deepseek-v4-pro:key0:excltrue",
            "task_allow_unbounded": "false",
            "task_default_timeout_seconds": "1800",
            "task_default_no_result_seconds": "600",
        }

    def test_stale_created_flags_problem(self):
        code = self.run_main(self.base("261"))
        self.assertEqual(code, 1, "정체 태스크가 있으면 종료 코드 1 이어야 한다")

    def test_no_stale_is_clean(self):
        code = self.run_main(self.base("0"))
        self.assertEqual(code, 0, "정체 0건이면 기존 점검처럼 0 이어야 한다")

    def test_threshold_is_constant(self):
        self.assertEqual(doctor.STALE_CREATED_DAYS, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
