import json
import tempfile
import unittest
from pathlib import Path

from agent_eval_lab.evaluator import EvaluationInputError, compare_runs, load_jsonl


class CompareRunsTests(unittest.TestCase):
    def test_detects_regression_and_improvement(self):
        baseline = [
            {"case_id": "stable", "expected_output": "ok", "output": "ok", "latency_ms": 100},
            {"case_id": "broken", "expected_output": "yes", "output": "yes"},
            {"case_id": "fixed", "expected_output": "yes", "output": "no"},
        ]
        candidate = [
            {"case_id": "stable", "expected_output": "ok", "output": "ok", "latency_ms": 125},
            {"case_id": "broken", "expected_output": "yes", "output": "no"},
            {"case_id": "fixed", "expected_output": "yes", "output": "yes"},
            {"case_id": "new", "output": "new"},
        ]

        report = compare_runs(baseline, candidate)
        self.assertEqual(report["regressions"], ["broken"])
        self.assertEqual(report["improvements"], ["fixed"])
        self.assertEqual(report["summary"]["added"], 1)
        self.assertEqual(report["summary"]["regressions"], 1)
        self.assertEqual(report["cases"][2]["latency_delta_ms"], 25.0)

    def test_tool_call_assertions_are_checked(self):
        baseline = [{"case_id": "tools", "expected_tool_calls": ["search"], "tool_calls": ["search"]}]
        candidate = [{"case_id": "tools", "expected_tool_calls": ["search"], "tool_calls": ["browse"]}]
        report = compare_runs(baseline, candidate)
        self.assertEqual(report["cases"][0]["status"], "regression")

    def test_removed_case_is_a_regression(self):
        report = compare_runs([{"case_id": "gone"}], [])
        self.assertEqual(report["regressions"], ["gone"])
        self.assertEqual(report["cases"][0]["status"], "removed")

    def test_unasserted_case_is_unverified(self):
        report = compare_runs([{"case_id": "one"}], [{"case_id": "one"}])
        self.assertEqual(report["summary"]["unverified"], 1)
        self.assertIsNone(report["summary"]["pass_rate"])

    def test_load_jsonl_rejects_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runs.jsonl"
            path.write_text(
                json.dumps({"case_id": "same"}) + "\n" +
                json.dumps({"case_id": "same"}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(EvaluationInputError):
                load_jsonl(str(path))

    def test_load_jsonl_reports_bad_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runs.jsonl"
            path.write_text("{not json}\n", encoding="utf-8")
            with self.assertRaises(EvaluationInputError):
                load_jsonl(str(path))


if __name__ == "__main__":
    unittest.main()
