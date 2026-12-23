"""Read-only open-source repository risk assessment.

This module never imports or executes code from the target repository.
It reports evidence-backed heuristics, not a proof that a project is safe.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_FILE_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "dist", "build"}
SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "high"),
    ("generic-secret-assignment", re.compile(r"""(?i)^\s*(?:export\s+)?["']?(?:[A-Z0-9_]*api[_-]?key[A-Z0-9_]*|[A-Z0-9_]*secret[A-Z0-9_]*|[A-Z0-9_]*access[_-]?token[A-Z0-9_]*|[A-Z0-9_]*password[A-Z0-9_]*)["']?\s*[:=]\s*['"][^'"]{12,}['"]"""), "medium"),
]
SUSPICIOUS_PATTERNS = [
    ("download-and-execute", re.compile(r"(?i)(?:curl|wget)[^\n|]{0,240}\|\s*(?:ba)?sh\b"), "critical",
     "Downloads remote content and pipes it directly to a shell."),
    ("dynamic-code-execution", re.compile(r"\b(?:eval|exec)\s*\("), "medium",
     "Dynamic code execution needs manual review; context may be legitimate."),
    ("shell-true", re.compile(r"subprocess\.(?:run|Popen|call)\s*\(" + r"[^\n]{0,300}shell\s*=\s*True"), "high",
     "Shell execution with interpolated input can enable command injection."),
    ("base64-then-exec", re.compile(r"(?is)(?:b64decode|base64\.decode)" + r"[^\n]{0,500}(?:exec|eval)\s*\("), "high",
     "Decoded content appears to be executed dynamically."),
    ("credential-access", re.compile(r"(?i)(?:\.ssh/" + r"id_rsa|\.aws/" + r"credentials|/etc/" + r"shadow|security find-" + r"generic-password)"), "high",
     "Code references sensitive credential stores."),
]
MANIFESTS = {
    "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock",
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "Cargo.toml", "Cargo.lock", "go.mod", "go.sum", "Gemfile.lock",
    "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts",
}
RISKY_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".ps1", ".bat", ".cmd"}


def _finding(rule: str, severity: str, path: str, line: int, evidence: str,
             explanation: str, confidence: str = "medium") -> Dict[str, Any]:
    return {
        "id": rule, "severity": severity, "confidence": confidence,
        "path": path, "line": line, "evidence": evidence[:240],
        "message": explanation,
    }


def _extract_osv_advisories(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Normalize the stable package/vulnerability portion of OSV-Scanner JSON."""
    advisories: List[Dict[str, Any]] = []
    for result in report.get("results", []):
        if not isinstance(result, dict):
            continue
        source = result.get("source", {})
        source_path = source.get("path") if isinstance(source, dict) else None
        for package_result in result.get("packages", []):
            if not isinstance(package_result, dict):
                continue
            package = package_result.get("package", {})
            if not isinstance(package, dict):
                continue
            for vulnerability in package_result.get("vulnerabilities", []):
                if not isinstance(vulnerability, dict):
                    continue
                advisories.append({
                    "id": vulnerability.get("id"),
                    "aliases": vulnerability.get("aliases", []),
                    "package": package.get("name"),
                    "version": package.get("version"),
                    "ecosystem": package.get("ecosystem"),
                    "source": source_path,
                })
    return advisories



def _severity(value: Any, default: str = "medium") -> str:
    normalized = str(value or "").strip().lower()
    return normalized if normalized in {"critical", "high", "medium", "low"} else default


def _scan_gitleaks(base: Path) -> Dict[str, Any]:
    state: Dict[str, Any] = {"requested": True, "available": False, "status": "skipped",
                             "finding_count": 0, "message": None}
    findings: List[Dict[str, Any]] = []
    binary = shutil.which("gitleaks")
    if not binary:
        state["message"] = "gitleaks executable not found; install it and rerun."
        return {"state": state, "findings": findings}
    state["available"] = True
    command_name = "git" if (base / ".git").exists() else "dir"
    try:
        with tempfile.TemporaryDirectory(prefix="agent-eval-gitleaks-") as tmp:
            report_path = str(Path(tmp) / "gitleaks-report.json")
            completed = subprocess.run(
                [binary, command_name, "--report-format", "json", "--report-path",
                 report_path, "--redact"] + (["--log-opts=--all"] if command_name == "git" else []) + [str(base)],
                capture_output=True, text=True, timeout=300, check=False,
            )
            if completed.returncode not in (0, 1):
                state.update(status="error", message=(completed.stderr or "Gitleaks failed")[:1000])
                return {"state": state, "findings": findings}
            report_file = Path(report_path)
            if report_file.exists():
                raw_report = json.loads(report_file.read_text(encoding="utf-8"))
            elif completed.stdout.strip():
                raw_report = json.loads(completed.stdout)
            else:
                raw_report = []
            if not isinstance(raw_report, list):
                state.update(status="error", message="Gitleaks returned an unexpected JSON shape.")
                return {"state": state, "findings": findings}
            for item in raw_report:
                if not isinstance(item, dict):
                    continue
                rule = str(item.get("RuleID") or "secret-detected")
                path = str(item.get("File") or "")
                line = item.get("StartLine", 0)
                if not isinstance(line, int):
                    line = 0
                description = str(item.get("Description") or "Potential secret detected by Gitleaks.")
                nonproduction = _is_nonproduction_path(path)
                findings.append(_finding(
                    "gitleaks:" + rule, "medium" if nonproduction else "high", path, line,
                    "Secret pattern detected; credential value withheld.",
                    description + (" Match is in test, documentation, or fixture data; review context." if nonproduction else ""),
                    "low" if nonproduction else "high",
                ))
            state.update(status="completed", finding_count=len(findings))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        state.update(status="error", message=str(exc)[:1000])
    return {"state": state, "findings": findings}


def _scan_trivy(base: Path) -> Dict[str, Any]:
    state: Dict[str, Any] = {"requested": True, "available": False, "status": "skipped",
                             "finding_count": 0, "message": None}
    findings: List[Dict[str, Any]] = []
    binary = shutil.which("trivy")
    if not binary:
        state["message"] = "trivy executable not found; install it and rerun."
        return {"state": state, "findings": findings}
    state["available"] = True
    try:
        completed = subprocess.run(
            [binary, "fs", "--format", "json", "--scanners", "vuln,misconfig,secret,license",
             "--no-progress", str(base)],
            capture_output=True, text=True, timeout=600, check=False,
        )
        if completed.returncode != 0:
            state.update(status="error", message=(completed.stderr or "Trivy failed")[:1000])
            return {"state": state, "findings": findings}
        report = json.loads(completed.stdout or "{}")
        results = report.get("Results", []) if isinstance(report, dict) else []
        if not isinstance(results, list):
            state.update(status="error", message="Trivy returned an unexpected JSON shape.")
            return {"state": state, "findings": findings}
        for result in results:
            if not isinstance(result, dict):
                continue
            target = str(result.get("Target") or "")
            for item in result.get("Vulnerabilities") or []:
                if not isinstance(item, dict):
                    continue
                vuln_id = str(item.get("VulnerabilityID") or "unknown-vulnerability")
                package = str(item.get("PkgName") or "unknown-package")
                version = str(item.get("InstalledVersion") or "")
                findings.append(_finding(
                    "trivy:vulnerability:" + vuln_id,
                    _severity(item.get("Severity")), target, 0,
                    "{} {}".format(package, version).strip(),
                    str(item.get("Title") or "Known dependency vulnerability reported by Trivy."),
                    "high",
                ))
            for item in result.get("Misconfigurations") or []:
                if not isinstance(item, dict):
                    continue
                cause = item.get("CauseMetadata") or {}
                line = cause.get("StartLine", 0) if isinstance(cause, dict) else 0
                if not isinstance(line, int):
                    line = 0
                findings.append(_finding(
                    "trivy:misconfiguration:" + str(item.get("ID") or "unknown"),
                    _severity(item.get("Severity")), target, line,
                    str(item.get("Type") or "configuration"),
                    str(item.get("Title") or item.get("Message") or "Configuration risk reported by Trivy."),
                    "high",
                ))
            for item in result.get("Secrets") or []:
                if not isinstance(item, dict):
                    continue
                line = item.get("StartLine", 0)
                if not isinstance(line, int):
                    line = 0
                findings.append(_finding(
                    "trivy:secret:" + str(item.get("RuleID") or "secret-detected"),
                    _severity(item.get("Severity"), "high"), target, line,
                    "Secret pattern detected; credential value withheld.",
                    str(item.get("Title") or "Potential secret detected by Trivy."),
                    "high",
                ))
            for item in result.get("Licenses") or []:
                if not isinstance(item, dict):
                    continue
                findings.append(_finding(
                    "trivy:license:" + str(item.get("Name") or "unknown"),
                    _severity(item.get("Severity"), "low"), target, 0,
                    str(item.get("PkgName") or "package"),
                    "License classification reported by Trivy; verify compatibility with your use case.",
                    "medium",
                ))
        state.update(status="completed", finding_count=len(findings))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        state.update(status="error", message=str(exc)[:1000])
    return {"state": state, "findings": findings}


def _is_test_or_fixture_path(path: str) -> bool:
    parts = [part.lower() for part in Path(path).parts]
    if any(part in {"test", "tests", "testdata", "fixture", "fixtures", "example", "examples", "mock", "mocks", "__tests__", "spec", "specs"} for part in parts):
        return True
    name = parts[-1] if parts else ""
    return bool(re.search(r"(?:^|[._-])test(?:[._-]|$)|(?:^|[._-])fixture(?:[._-]|$)", name))


def _is_nonproduction_path(path: str) -> bool:
    parts = [part.lower() for part in Path(path).parts]
    return _is_test_or_fixture_path(path) or "docs" in parts or Path(path).suffix.lower() in {".md", ".rst"}


def _github_remote(base: Path) -> Optional[str]:
    config = base / ".git" / "config"
    try:
        content = config.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    remote = None
    in_origin = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.lower() == '[remote "origin"]':
            in_origin = True
            continue
        if stripped.startswith("["):
            in_origin = False
            continue
        if in_origin and stripped.lower().startswith("url"):
            if "=" in stripped:
                remote = stripped.split("=", 1)[1].strip()
                break
    if not remote:
        return None
    patterns = (
        r"^(?:https?://)?github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$",
        r"^git@github\.com:([^/]+)/([^/]+?)(?:\.git)?$",
        r"^ssh://git@github\.com/([^/]+)/([^/]+?)(?:\.git)?$",
    )
    for pattern in patterns:
        found = re.match(pattern, remote, re.IGNORECASE)
        if found:
            return "github.com/{}/{}".format(found.group(1), found.group(2))
    return None


def _scan_scorecard(base: Path) -> Dict[str, Any]:
    state: Dict[str, Any] = {
        "requested": True, "available": False, "status": "skipped",
        "repository": None, "overall_score": None, "check_count": 0, "message": None,
    }
    findings: List[Dict[str, Any]] = []
    binary = shutil.which("scorecard")
    if not binary:
        state["message"] = "scorecard executable not found; install OpenSSF Scorecard and rerun."
        return {"state": state, "findings": findings}
    state["available"] = True
    repository = _github_remote(base)
    if not repository:
        state["message"] = "No supported GitHub origin found in .git/config; Scorecard remote scan was skipped."
        return {"state": state, "findings": findings}
    state["repository"] = repository
    try:
        completed = subprocess.run(
            [binary, "--repo=" + repository, "--format=json", "--show-details"],
            capture_output=True, text=True, timeout=600, check=False,
        )
        if completed.returncode != 0:
            state.update(status="error", message=(completed.stderr or "OpenSSF Scorecard failed")[:1000])
            return {"state": state, "findings": findings}
        report = json.loads(completed.stdout or "{}")
        if not isinstance(report, dict):
            state.update(status="error", message="OpenSSF Scorecard returned an unexpected JSON shape.")
            return {"state": state, "findings": findings}
        score = report.get("overallScore", report.get("score"))
        if score is None and isinstance(report.get("scorecard"), dict):
            score = report["scorecard"].get("score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            state["overall_score"] = float(score)
        checks = report.get("checks", [])
        if not isinstance(checks, list):
            checks = []
        for item in checks:
            if not isinstance(item, dict):
                continue
            value = item.get("score")
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                continue
            name = str(item.get("name") or "unnamed-check")
            reason = str(item.get("reason") or "OpenSSF Scorecard check returned a low score.")
            check_risk = {
                "branch-protection": "high", "binary-artifacts": "high",
                "signed-releases": "high", "token-permissions": "high",
                "vulnerabilities": "high", "dangerous-workflow": "high",
                "pinned-dependencies": "high", "code-review": "medium",
                "security-policy": "medium", "sast": "medium",
                "dependency-update-tool": "medium", "packaging": "medium",
                "ci-tests": "low", "cii-best-practices": "low",
                "contributors": "low", "fuzzing": "low",
                "maintained": "low", "license": "low",
            }.get(name.lower(), "medium")
            if value <= 3:
                severity = check_risk
            elif value <= 6:
                severity = "medium" if check_risk in {"high", "medium"} else "low"
            else:
                severity = "low"
            details = item.get("details")
            if isinstance(details, list):
                reason += " " + "; ".join(str(part) for part in details[:2])
            findings.append(_finding(
                "scorecard:" + name.lower(), severity, "", 0,
                "Score: {}/10".format(value), reason[:1000], "high",
            ))
        state.update(status="completed", check_count=len(checks))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        state.update(status="error", message=str(exc)[:1000])
    return {"state": state, "findings": findings}

def scan_repository(root: str, with_osv: bool = False, with_trivy: bool = False, with_gitleaks: bool = False, with_scorecard: bool = False) -> Dict[str, Any]:
    """Scan a local source tree without executing project code."""
    base = Path(root).resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError("scan target must be an existing directory")
    findings: List[Dict[str, Any]] = []
    manifest_paths: List[str] = []
    files_scanned = 0
    skipped_large = 0
    suspicious_workflows = 0

    for current, dirs, filenames in os.walk(str(base), followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(current) / d).is_symlink())
        for filename in sorted(filenames):
            path = Path(current) / filename
            rel = path.relative_to(base).as_posix()
            if path.is_symlink():
                findings.append(_finding("symlink-in-tree", "low", rel, 0, "symbolic link",
                                         "Symlinks are not followed; review their targets before trusting the tree.", "high"))
                continue
            if filename in MANIFESTS:
                manifest_paths.append(rel)
            if path.suffix.lower() in RISKY_EXTENSIONS:
                findings.append(_finding("executable-artifact", "medium", rel, 0, filename,
                                         "Prebuilt executable or script artifact is present in source. Verify provenance and necessity.", "high"))
            try:
                size = path.stat().st_size
                if size > MAX_FILE_BYTES:
                    skipped_large += 1
                    continue
                if size == 0:
                    continue
                raw = path.read_bytes()
                text = raw.decode("utf-8")
            except (OSError, UnicodeError):
                continue
            files_scanned += 1
            for line_no, line in enumerate(text.splitlines(), 1):
                safe_line = line
                for _, secret_pattern, _ in SECRET_PATTERNS:
                    safe_line = secret_pattern.sub("[REDACTED]", safe_line)
                for rule, pattern, severity in SECRET_PATTERNS:
                    match = pattern.search(line)
                    if match:
                        # Never include the matched credential value in reports.
                        evidence = safe_line
                        findings.append(_finding(rule, severity, rel, line_no, evidence,
                                                 "Possible hard-coded credential. Confirm safely and rotate if genuine.", "high" if rule != "generic-secret-assignment" else "low"))
                line_is_comment = line.lstrip().startswith(("#", "//", "/*", "*"))
                if not line_is_comment:
                    for rule, pattern, severity, message in SUSPICIOUS_PATTERNS:
                        match = pattern.search(line)
                        if match:
                            nonproduction = _is_nonproduction_path(rel)
                            downgrade = nonproduction and severity in {"critical", "high"}
                            reported_severity = "medium" if downgrade else severity
                            confidence = "low" if nonproduction else "medium"
                            reported_message = message
                            if nonproduction:
                                reported_message = message + " This match is in documentation, tests, or fixture data; review context before treating it as executable behavior."
                            findings.append(_finding(rule, reported_severity, rel, line_no, safe_line,
                                                     reported_message, confidence))
                if rel.startswith(".github/workflows/") and not line_is_comment:
                    if re.search(r"(?i)pull_request_target", line):
                        suspicious_workflows += 1
                        workflow_code = "\n".join(part for part in text.splitlines() if not part.lstrip().startswith("#"))
                        elevated = bool(
                            re.search(r"(?im)^\s*permissions:\s*write-all\s*$", workflow_code)
                            or re.search(r"(?im)^\s*(?:contents|pull-requests|actions):\s*write\s*$", workflow_code)
                            or re.search(r"(?i)secrets\.", workflow_code)
                            or re.search(r"(?i)ref:\s*\$\{\{\s*github\.event\.pull_request\.(?:head\.sha|head\.ref)", workflow_code)
                        )
                        severity = "high" if elevated else "medium"
                        confidence = "high" if elevated else "medium"
                        message = (
                            "Privileged pull_request_target workflow also appears to grant write permissions, expose secrets, or check out untrusted PR code."
                            if elevated else
                            "Privileged pull_request_target trigger detected. Review permissions and ensure the workflow only checks out trusted base-branch code."
                        )
                        findings.append(_finding("workflow-pull-request-target", severity, rel, line_no, safe_line,
                                                 message, confidence))
                    if re.search(r"(?i)permissions:\s*write-all", line):
                        findings.append(_finding("workflow-write-all", "high", rel, line_no, safe_line,
                                                 "Workflow requests broad write permissions. Prefer least-privilege permissions.", "high"))
                    if re.search(r"(?i)uses:\s*[^\s@]+@v\d", line):
                        findings.append(_finding("unpinned-workflow-action", "medium", rel, line_no, safe_line,
                                                 "Action is pinned to a mutable version tag, not an immutable commit SHA.", "high"))

    osv = {"requested": with_osv, "available": False, "status": "not_requested", "message": None}
    if with_osv:
        binary = shutil.which("osv-scanner")
        if not binary:
            osv.update(status="skipped", message="osv-scanner executable not found; install it and rerun.")
        else:
            try:
                completed = subprocess.run(
                    [binary, "scan", "source", "-r", str(base), "--format", "json"],
                    capture_output=True, text=True, timeout=180, check=False,
                )
                osv["available"] = True
                if completed.returncode in (0, 1) and completed.stdout.strip():
                    try:
                        osv.update(status="completed", report=json.loads(completed.stdout))
                    except json.JSONDecodeError:
                        osv.update(status="error", message="OSV-Scanner returned invalid JSON.")
                elif completed.returncode == 128:
                    osv.update(status="no_packages_detected",
                               message="OSV-Scanner did not identify supported packages; dependency coverage is incomplete.")
                else:
                    osv.update(status="error", message=(completed.stderr or "OSV-Scanner failed")[:1000])
            except (OSError, subprocess.TimeoutExpired) as exc:
                osv.update(status="error", message=str(exc))

    advisories = _extract_osv_advisories(osv.get("report", {})) if isinstance(osv.get("report"), dict) else []
    gitleaks_result = _scan_gitleaks(base) if with_gitleaks else {
        "state": {"requested": False, "available": False, "status": "not_requested", "finding_count": 0, "message": None},
        "findings": [],
    }
    scorecard_result = _scan_scorecard(base) if with_scorecard else {
        "state": {"requested": False, "available": False, "status": "not_requested", "repository": None, "overall_score": None, "check_count": 0, "message": None},
        "findings": [],
    }
    trivy_result = _scan_trivy(base) if with_trivy else {
        "state": {"requested": False, "available": False, "status": "not_requested", "finding_count": 0, "message": None},
        "findings": [],
    }
    findings.extend(scorecard_result["findings"])
    findings.extend(gitleaks_result["findings"])
    findings.extend(trivy_result["findings"])
    osv["vulnerability_count"] = len(advisories)
    osv["advisories"] = advisories

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    findings.sort(key=lambda item: (-rank[item["severity"]], item["path"], item["line"], item["id"]))
    counts = {level: sum(1 for item in findings if item["severity"] == level)
              for level in ("critical", "high", "medium", "low")}
    if counts["critical"] or counts["high"]:
        verdict = "high_risk"
    elif advisories:
        verdict = "dependency_review_required"
    elif counts["medium"]:
        verdict = "caution"
    else:
        verdict = "no_high_confidence_findings"
    return {
        "schema_version": 1,
        "target": str(base),
        "verdict": verdict,
        "disclaimer": "A static scan cannot prove a repository is safe. Findings are heuristics; absence of findings is not a clean bill of health.",
        "summary": {
            "files_scanned": files_scanned, "skipped_large_files": skipped_large,
            "dependency_manifests": sorted(set(manifest_paths)), "findings": counts,
            "total_findings": len(findings), "known_dependency_advisories": len(advisories),
        },
        "checks": {
            "source_review": "heuristic_static_patterns",
            "dependency_advisories": osv["status"],
            "secret_history": gitleaks_result["state"]["status"],
            "trivy": trivy_result["state"]["status"],
            "scorecard": scorecard_result["state"]["status"],
            "workflow_review": "heuristic_static_patterns",
            "runtime_execution": "not_performed",
            "network_behavior": "not_observed",
            "historical_git_review": "not_performed",
            "release_provenance": "not_verified",
        },
        "osv_scanner": osv,
        "gitleaks": gitleaks_result["state"],
        "trivy": trivy_result["state"],
        "scorecard": scorecard_result["state"],
        "findings": findings,
    }
