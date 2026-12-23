"""Command-line interface for AgentEval Lab."""

import argparse
import json
import sys
from pathlib import Path

from .evaluator import EvaluationInputError, compare_runs, load_jsonl


def _parser():
    parser = argparse.ArgumentParser(
        prog="agent-eval",
        description="Compare two JSONL agent runs and identify behavioral regressions.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    compare = subparsers.add_parser("compare", help="compare baseline and candidate JSONL files")
    compare.add_argument("baseline", help="baseline JSONL file")
    compare.add_argument("candidate", help="candidate JSONL file")
    compare.add_argument("--output", "-o", help="write the JSON report to this path")
    compare.add_argument("--fail-on-regression", action="store_true",
                         help="exit with status 1 when regressions or removed cases are found")
    return parser


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        report = compare_runs(load_jsonl(args.baseline), load_jsonl(args.candidate))
    except EvaluationInputError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2

    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print("error: cannot write report: {}".format(exc), file=sys.stderr)
            return 2
        print("Wrote report to {}".format(args.output))
    else:
        print(rendered)

    summary = report["summary"]
    print(
        "Compared {baseline_cases} baseline and {candidate_cases} candidate cases: "
        "{regressions} regressions, {improvements} improvements, {unverified} unverified.".format(
            **summary
        ),
        file=sys.stderr,
    )
    if args.fail_on_regression and summary["regressions"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
