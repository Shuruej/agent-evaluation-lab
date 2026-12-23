"""Compare JSONL agent traces without requiring an API key or third-party package."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


class EvaluationInputError(ValueError):
    """Raised when an input trace is malformed or ambiguous."""


def _reject_json_constant(value: str) -> None:
    """Reject NaN and Infinity, which are not valid JSON values."""
    raise ValueError("non-standard JSON constant {!r}".format(value))


def load_jsonl(path: str) -> List[Dict[str, Any]]:
    """Load records from JSONL. Every record must have a unique, non-empty case_id."""
    records: List[Dict[str, Any]] = []
    seen = set()
    source = Path(path)

    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise EvaluationInputError("cannot read {}: {}".format(source, exc)) from exc

    for line_number, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw, parse_constant=_reject_json_constant)
        except (ValueError, json.JSONDecodeError) as exc:
            detail = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
            raise EvaluationInputError(
                "{}:{}: invalid JSON: {}".format(source, line_number, detail)
            ) from exc
        if not isinstance(record, dict):
            raise EvaluationInputError(
                "{}:{}: each JSONL line must be an object".format(source, line_number)
            )
        case_id = record.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise EvaluationInputError(
                "{}:{}: case_id must be a non-empty string".format(source, line_number)
            )
        if case_id != case_id.strip():
            raise EvaluationInputError(
                "{}:{}: case_id must not have leading or trailing whitespace".format(
                    source, line_number
                )
            )
        if case_id in seen:
            raise EvaluationInputError(
                "{}:{}: duplicate case_id {!r}".format(source, line_number, case_id)
            )
        seen.add(case_id)
        records.append(record)
    return records


def _index_records(records: Iterable[Dict[str, Any]], label: str) -> Dict[str, Dict[str, Any]]:
    """Index records and validate IDs even when compare_runs is called directly."""
    indexed: Dict[str, Dict[str, Any]] = {}
    for position, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise EvaluationInputError(
                "{} record {} must be an object".format(label, position)
            )
        case_id = record.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip() or case_id != case_id.strip():
            raise EvaluationInputError(
                "{} record {} has an invalid case_id".format(label, position)
            )
        if case_id in indexed:
            raise EvaluationInputError(
                "{} contains duplicate case_id {!r}".format(label, case_id)
            )
        if "expected_tool_calls" in record:
            expected = record["expected_tool_calls"]
            if not isinstance(expected, list) or not all(
                isinstance(item, str) for item in expected
            ):
                raise EvaluationInputError(
                    "{} record {!r}: expected_tool_calls must be a list of strings".format(
                        label, case_id
                    )
                )
        if "tool_calls" in record:
            actual = record["tool_calls"]
            if not isinstance(actual, list) or not all(
                isinstance(item, str) for item in actual
            ):
                raise EvaluationInputError(
                    "{} record {!r}: tool_calls must be a list of strings".format(
                        label, case_id
                    )
                )
        indexed[case_id] = record
    return indexed


def _check(record: Dict[str, Any]) -> Optional[bool]:
    """Return True/False when assertions exist, otherwise None (unverified)."""
    assertions = 0
    passed = True

    if "expected_output" in record:
        assertions += 1
        passed = passed and record.get("output") == record["expected_output"]

    if "expected_tool_calls" in record:
        assertions += 1
        passed = passed and record.get("tool_calls", []) == record["expected_tool_calls"]

    return passed if assertions else None


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _latency(record: Dict[str, Any]) -> Optional[float]:
    return _number(record.get("latency_ms"))


def _tokens(record: Dict[str, Any]) -> Optional[float]:
    direct = _number(record.get("total_tokens"))
    if direct is not None:
        return direct
    usage = record.get("usage")
    if isinstance(usage, dict):
        return _number(usage.get("total_tokens"))
    return None


def compare_runs(
    baseline: Iterable[Dict[str, Any]], candidate: Iterable[Dict[str, Any]]
) -> Dict[str, Any]:
    """Compare two sets of records keyed by case_id and return a JSON-serializable report."""
    old = _index_records(baseline, "baseline")
    new = _index_records(candidate, "candidate")

    cases = []
    regressions = []
    improvements = []
    for case_id in sorted(set(old) | set(new)):
        before = old.get(case_id)
        after = new.get(case_id)
        if before is None:
            cases.append({"case_id": case_id, "status": "added"})
            continue
        if after is None:
            cases.append({"case_id": case_id, "status": "removed"})
            regressions.append(case_id)
            continue

        before_check = _check(before)
        after_check = _check(after)
        if before_check is True and after_check is False:
            status = "regression"
            regressions.append(case_id)
        elif before_check is False and after_check is True:
            status = "improved"
            improvements.append(case_id)
        elif after_check is False:
            status = "failing"
        elif after_check is True:
            status = "passing"
        else:
            status = "unverified"

        old_latency = _latency(before)
        new_latency = _latency(after)
        old_tokens = _tokens(before)
        new_tokens = _tokens(after)
        item = {"case_id": case_id, "status": status}
        if old_latency is not None and new_latency is not None:
            item["latency_delta_ms"] = round(new_latency - old_latency, 3)
        if old_tokens is not None and new_tokens is not None:
            item["token_delta"] = round(new_tokens - old_tokens, 3)
        cases.append(item)

    checked = [
        case for case in cases
        if case["status"] in ("passing", "failing", "regression", "improved")
    ]
    passing = sum(1 for case in checked if case["status"] in ("passing", "improved"))
    failing = sum(1 for case in checked if case["status"] in ("failing", "regression"))
    return {
        "schema_version": 1,
        "summary": {
            "baseline_cases": len(old),
            "candidate_cases": len(new),
            "added": sum(1 for case in cases if case["status"] == "added"),
            "removed": sum(1 for case in cases if case["status"] == "removed"),
            "passing": passing,
            "failing": failing,
            "regressions": len(regressions),
            "improvements": len(improvements),
            "unverified": sum(1 for case in cases if case["status"] == "unverified"),
            "pass_rate": round(passing / len(checked), 4) if checked else None,
        },
        "regressions": regressions,
        "improvements": improvements,
        "cases": cases,
    }
