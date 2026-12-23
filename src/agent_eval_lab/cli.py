"""Command-line interface for AgentEval Lab."""
import argparse
import json
import sys
from pathlib import Path

from .evaluator import EvaluationInputError, compare_runs, load_jsonl
from .security import scan_repository
from .sandbox import SandboxError, run_sandbox


def _parser():
    parser = argparse.ArgumentParser(
        prog="agent-eval",
        description="Evaluate AI-agent traces and assess open-source repository risk.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    compare = subparsers.add_parser("compare", help="compare baseline and candidate JSONL files")
    compare.add_argument("baseline")
    compare.add_argument("candidate")
    compare.add_argument("--output", "-o")
    compare.add_argument("--fail-on-regression", action="store_true")
    scan = subparsers.add_parser("scan", help="read-only heuristic security scan of a local repository")
    scan.add_argument("path", help="local source directory; project code is never executed")
    scan.add_argument("--output", "-o", help="write JSON report to this path")
    scan.add_argument("--with-osv", action="store_true",
                      help="invoke installed osv-scanner for known dependency advisories")
    scan.add_argument("--with-trivy", action="store_true", help="invoke installed Trivy for vulnerabilities, secrets, misconfigurations and licenses")
    scan.add_argument("--with-gitleaks", action="store_true", help="invoke installed Gitleaks for current files or Git history")
    scan.add_argument("--with-scorecard", action="store_true", help="invoke installed OpenSSF Scorecard for GitHub repository security posture")
    scan.add_argument("--fail-on", choices=("any", "critical", "high", "medium", "low"), default=None,
                      help="exit 1 when findings at this severity or above are present")
    sandbox = subparsers.add_parser("sandbox", help="explicitly execute a command in a restrictive rootless Docker container")
    sandbox.add_argument("path", help="repository directory to mount read-only")
    sandbox.add_argument("--image", required=True, help="pre-pulled container image pinned by sha256 digest")
    sandbox.add_argument("--timeout", type=int, default=30, help="execution timeout in seconds (1-300)")
    sandbox.add_argument("--output", "-o", help="write JSON behavior report to this path")
    sandbox.add_argument("sandbox_argv", nargs=argparse.REMAINDER,
                         help="command and arguments after --; never interpreted by a shell")
    return parser


def _write_report(report, output):
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if output:
        Path(output).write_text(rendered + "\n", encoding="utf-8")
        print("Wrote report to {}".format(output))
    else:
        print(rendered)


def main(argv=None):
    args = _parser().parse_args(argv)
    if args.command == "sandbox":
        try:
            try:
                command = json.loads(args.sandbox_command_json)
            except json.JSONDecodeError as exc:
                raise SandboxError("--command-json must contain valid JSON: {}".format(exc))
            if not isinstance(command, list) or not all(isinstance(item, str) for item in command):
                raise SandboxError("--command-json must be a JSON array of strings")
            report = run_sandbox(args.path, args.image, command, timeout=args.timeout)
            _write_report(report, args.output)
        except (SandboxError, OSError) as exc:
            print("error: {}".format(exc), file=sys.stderr)
            return 2
        return 0 if report["status"] == "completed" else 1
    if args.command == "scan":
        try:
            report = scan_repository(args.path, with_osv=args.with_osv, with_trivy=args.with_trivy, with_gitleaks=args.with_gitleaks, with_scorecard=args.with_scorecard)
            _write_report(report, args.output)
        except (ValueError, OSError) as exc:
            print("error: {}".format(exc), file=sys.stderr)
            return 2
        if args.fail_on:
            if args.fail_on == "any":
                incomplete_coverage = (
                    (args.with_osv and report["osv_scanner"]["status"] != "completed")
                    or (args.with_trivy and report["trivy"]["status"] != "completed")
                    or (args.with_gitleaks and report["gitleaks"]["status"] != "completed")
                    or (args.with_scorecard and report["scorecard"]["status"] != "completed")
                )
                if report["findings"] or report["summary"]["known_dependency_advisories"] or incomplete_coverage:
                    return 1
            else:
                rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
                threshold = rank[args.fail_on]
                if any(rank[item["severity"]] >= threshold for item in report["findings"]):
                    return 1
        return 0
    try:
        report = compare_runs(load_jsonl(args.baseline), load_jsonl(args.candidate))
        _write_report(report, args.output)
    except (EvaluationInputError, OSError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    if args.fail_on_regression and report["summary"]["regressions"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
