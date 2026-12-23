import json
import tempfile
import unittest
from pathlib import Path

from agent_eval_lab.cli import main\nfrom agent_eval_lab.evaluator import EvaluationInputError, compare_runs, load_jsonl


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
        stable = next(case for case in report["cases"] if case["case_id"] == "stable")
        self.assertEqual(stable["latency_delta_ms"], 25.0)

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

    def test_added_case_is_not_counted_as_pass(self):
        report = compare_runs([], [{"case_id": "new", "expected_output": "ok", "output": "ok"}])
        self.assertEqual(report["summary"]["added"], 1)
        self.assertEqual(report["summary"]["passing"], 0)
        self.assertIsNone(report["summary"]["pass_rate"])

    def test_token_delta_supports_usage_object(self):
        report = compare_runs(
            [{"case_id": "tokens", "usage": {"total_tokens": 12}}],
            [{"case_id": "tokens", "usage": {"total_tokens": 19}}],
        )
        self.assertEqual(report["cases"][0]["token_delta"], 7.0)

    def test_compare_runs_rejects_duplicate_ids(self):
        duplicate = [{"case_id": "same"}, {"case_id": "same"}]
        with self.assertRaises(EvaluationInputError):
            compare_runs(duplicate, [])

    def test_compare_runs_rejects_invalid_records(self):
        with self.assertRaises(EvaluationInputError):
            compare_runs([{"case_id": ""}], [])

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

    def test_load_jsonl_rejects_non_object_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runs.jsonl"
            path.write_text('["not", "an", "object"]\n', encoding="utf-8")
            with self.assertRaises(EvaluationInputError):
                load_jsonl(str(path))

    def test_load_jsonl_rejects_blank_case_id(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runs.jsonl"
            path.write_text(json.dumps({"case_id": "  "}) + "\n", encoding="utf-8")
            with self.assertRaises(EvaluationInputError):
                load_jsonl(str(path))


    def test_load_jsonl_rejects_non_standard_json_numbers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runs.jsonl"
            path.write_text('{"case_id":"bad","latency_ms":NaN}\\n', encoding="utf-8")
            with self.assertRaises(EvaluationInputError):
                load_jsonl(str(path))

    def test_load_jsonl_rejects_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runs.jsonl"
            path.write_bytes(b'{"case_id":"ok"}\\n\\xff')
            with self.assertRaises(EvaluationInputError):
                load_jsonl(str(path))

    def test_load_jsonl_rejects_padded_case_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runs.jsonl"
            path.write_text(json.dumps({"case_id": " padded "}), encoding="utf-8")
            with self.assertRaises(EvaluationInputError):
                load_jsonl(str(path))

    def test_compare_runs_rejects_malformed_tool_call_assertions(self):
        malformed = [{"case_id": "bad", "expected_tool_calls": "search"}]
        with self.assertRaises(EvaluationInputError):
            compare_runs(malformed, [])

    def test_compare_runs_rejects_non_string_tool_names(self):
        malformed = [{"case_id": "bad", "tool_calls": ["search", 7]}]
        with self.assertRaises(EvaluationInputError):
            compare_runs([], malformed)

    def test_non_finite_and_boolean_metrics_are_ignored(self):
        baseline = [{"case_id": "metrics", "latency_ms": float("nan"), "total_tokens": True}]
        candidate = [{"case_id": "metrics", "latency_ms": float("inf"), "total_tokens": 20}]
        report = compare_runs(baseline, candidate)
        self.assertNotIn("latency_delta_ms", report["cases"][0])
        self.assertNotIn("token_delta", report["cases"][0])
        json.dumps(report, allow_nan=False)

    def test_extremely_large_integer_metrics_do_not_crash(self):
        huge = 10 ** 10000
        report = compare_runs(
            [{"case_id": "huge", "total_tokens": huge}],
            [{"case_id": "huge", "total_tokens": 10}],
        )
        self.assertNotIn("token_delta", report["cases"][0])

    def test_generator_inputs_are_supported(self):
        baseline = (item for item in [{"case_id": "one", "expected_output": "ok", "output": "ok"}])
        candidate = (item for item in [{"case_id": "one", "expected_output": "ok", "output": "ok"}])
        self.assertEqual(compare_runs(baseline, candidate)["summary"]["passing"], 1)

    def test_report_order_is_deterministic(self):
        first = compare_runs(
            [{"case_id": "z"}, {"case_id": "a"}], [{"case_id": "b"}, {"case_id": "z"}]
        )
        second = compare_runs(
            [{"case_id": "a"}, {"case_id": "z"}], [{"case_id": "z"}, {"case_id": "b"}]
        )
        self.assertEqual(first, second)

    def test_empty_trace_files_are_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.jsonl"
            path.write_text("\\n  \\n", encoding="utf-8")
            self.assertEqual(load_jsonl(str(path)), [])


    def test_large_trace_comparison(self):
        baseline = [
            {"case_id": "case-{}".format(i), "expected_output": i, "output": i}
            for i in range(1500)
        ]
        candidate = [
            {"case_id": "case-{}".format(i), "expected_output": i, "output": i}
            for i in range(1500)
        ]
        report = compare_runs(baseline, candidate)
        self.assertEqual(report["summary"]["passing"], 1500)
        self.assertEqual(len(report["cases"]), 1500)

    def test_cli_returns_one_for_regression_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory) / "baseline.jsonl"
            candidate = Path(directory) / "candidate.jsonl"
            baseline.write_text(json.dumps({
                "case_id": "one", "expected_output": "ok", "output": "ok"
            }) + "\\n", encoding="utf-8")
            candidate.write_text(json.dumps({
                "case_id": "one", "expected_output": "ok", "output": "broken"
            }) + "\\n", encoding="utf-8")
            self.assertEqual(main([
                "compare", str(baseline), str(candidate), "--fail-on-regression"
            ]), 1)

    def test_cli_returns_two_for_missing_input(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory) / "missing.jsonl")
            existing = Path(directory) / "candidate.jsonl"
            existing.write_text("", encoding="utf-8")
            self.assertEqual(main(["compare", missing, str(existing)]), 2)

    def test_cli_returns_two_when_output_cannot_be_written(self):
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory) / "baseline.jsonl"
            candidate = Path(directory) / "candidate.jsonl"
            baseline.write_text("", encoding="utf-8")
            candidate.write_text("", encoding="utf-8")
            self.assertEqual(main([
                "compare", str(baseline), str(candidate),
                "--output", str(Path(directory) / "missing" / "report.json")
            ]), 2)

    def test_deterministic_randomized_trace_inputs(self):
        import random

        rng = random.Random(20261223)
        for _ in range(100):
            baseline = []
            candidate = []
            for index in range(rng.randint(0, 40)):
                case_id = "case-{}".format(index)
                expected = rng.choice(["ok", "no", None, 0, {"x": 1}])
                baseline.append({
                    "case_id": case_id,
                    "expected_output": expected,
                    "output": rng.choice(["ok", "no", None, 0, {"x": 1}]),
                    "latency_ms": rng.randint(0, 100000),
                    "total_tokens": rng.randint(0, 10000),
                })
                if rng.random() > 0.15:
                    candidate.append({
                        "case_id": case_id,
                        "expected_output": expected,
                        "output": rng.choice(["ok", "no", None, 0, {"x": 1}]),
                        "latency_ms": rng.randint(0, 100000),
                        "total_tokens": rng.randint(0, 10000),
                    })
            report = compare_runs(baseline, candidate)
            json.dumps(report, allow_nan=False)
            self.assertEqual(
                report["summary"]["regressions"], len(report["regressions"])
            )


if __name__ == "__main__":
    unittest.main()
