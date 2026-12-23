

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
                 report_path, "--redact", str(base)],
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
                # Never include Match, Secret, or Line from the upstream report.
                findings.append(_finding(
                    "gitleaks:" + rule, "high", path, line,
                    "Secret pattern detected; credential value withheld.",
                    description, "high",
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
