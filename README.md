# AgentEval Lab

AgentEval Lab is an open-source evaluation and repository-risk toolkit. It has three commands:

- `agent-eval compare`: compare AI-agent traces and detect behavioral regressions.
- `agent-eval scan`: perform a read-only, heuristic security review of a local open-source repository.
- `agent-eval sandbox`: explicitly execute a supplied command in a restrictive, rootless Docker container and capture bounded output.

## Quick start

Requires Python 3.9 or newer.

```bash
python -m pip install -e .
agent-eval compare examples/baseline.jsonl examples/candidate.jsonl
agent-eval scan ./path-to-repository --output security-report.json
```

Optional known-vulnerability scan using Google's OSV-Scanner (must be installed separately):

```bash
agent-eval scan ./path-to-repository --with-osv --output security-report.json
agent-eval scan ./path-to-repository --with-trivy --with-gitleaks --with-scorecard --output deep-report.json
```

Optional integrations (install separately):
- **OSV-Scanner** checks supported dependency manifests and lockfiles against known vulnerability advisories.
- **Trivy** checks dependencies, secrets, infrastructure misconfigurations and licenses.
- **Gitleaks** scans the working tree or Git history for exposed credentials. The scanner never includes secret values in its report.
- **OpenSSF Scorecard** evaluates the GitHub repository's security posture, including supply-chain and maintainer practices. It needs a GitHub origin in the local clone; setting `GITHUB_AUTH_TOKEN` helps avoid API rate limits.

The `scan` command is read-only: it does not install dependencies, import project modules, run setup scripts, or execute build steps. Optional scanners are invoked as separate local binaries. OSV-Scanner and Trivy may query vulnerability databases online; Gitleaks inspects local files and Git history.

## Explicit dynamic behavior observation

Dynamic execution is deliberately separate from `scan`. It is never automatic. The sandbox command requires:
- A rootless Docker daemon.
- An image already present locally and pinned by SHA-256 digest.
- An explicit command and argument list after `--`.

Example (replace the digest with the verified digest of an image already pulled on your machine):

```bash
agent-eval sandbox ./target-repository \
  --image python@sha256:<64-hex-digest> \
  --timeout 30 --output behavior-report.json -- \
  python -I -c "print('sandbox smoke test')"
```

The runner disables networking, mounts the target read-only, uses a read-only container root filesystem, drops Linux capabilities, enables no-new-privileges, and applies memory, CPU, PID, temporary-filesystem, timeout and output limits. It refuses to run if Docker rootless mode cannot be confirmed. The image must be pre-pulled; the runner will not fetch images.

**Important:** Container isolation is not equivalent to a disposable virtual machine. A container runtime or kernel vulnerability could still expose the host. This feature does not observe network behavior because networking is disabled, and a clean run is not proof that a repository is safe. Use a dedicated disposable host with no sensitive data. Do not run unknown installers or arbitrary project scripts on your everyday machine.

## What the repository scanner checks

- Potentially exposed credentials and private keys. Credential values are redacted from reports.
- Suspicious code patterns such as download-and-execute shell pipelines, dynamic execution, shell-enabled subprocesses, and access to common credential stores.
- GitHub Actions workflow risks, including privileged `pull_request_target` triggers, broad write permissions, and mutable action tags.
- Prebuilt executable artifacts and symbolic links.
- Presence of common dependency manifests, with optional OSV-Scanner integration for known advisories.
- Optional Trivy integration for vulnerabilities, secrets, infrastructure misconfigurations and license findings.
- Optional Gitleaks integration for secrets in the working tree and Git history. Secret values are withheld from AgentEval Lab reports.
- Optional OpenSSF Scorecard integration for repository-level security posture checks.

Findings include a rule ID, severity, confidence, file path, line number, short evidence and explanation. Use `--fail-on high` in automation to fail on high or critical findings. Use `--fail-on any` for a strict gate: it fails on any finding, known dependency advisory, or requested scanner that is unavailable, errors, or cannot identify supported packages.

## Important limitations

This is an early-stage assessment toolkit, not a malware sandbox, formal audit, or guarantee of safety. Static patterns can produce false positives and miss obfuscated, encrypted, staged, runtime-only or context-dependent behavior. The opt-in container runner is only one additional observation layer; it is not a VM-grade sandbox, does not permit network access, and cannot prove absence of malicious behavior. The tool does not yet verify release signatures/provenance or provide complete transitive dependency coverage for every ecosystem.

A result of `no_high_confidence_findings` means only that this scanner did not identify high-confidence issues in the inspected files. It does **not** mean the repository is safe. For high-risk adoption, combine this report with independent review, pinned source revisions, SBOM generation, dependency scanning, provenance verification and isolated dynamic analysis.

## AI-agent trace comparison

The `compare` command reads JSONL traces and checks expected outputs and ordered tool calls, then reports regressions, improvements, latency and token deltas. It does not execute agents or infer semantic correctness.

```bash
agent-eval compare baseline.jsonl candidate.jsonl --output report.json --fail-on-regression
```

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
