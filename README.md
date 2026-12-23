# AgentEval Lab

AgentEval Lab is an open-source evaluation and repository-risk toolkit. It has two commands:

- `agent-eval compare`: compare AI-agent traces and detect behavioral regressions.
- `agent-eval scan`: perform a read-only, heuristic security review of a local open-source repository.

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

The scanner does not install dependencies, import project modules, run setup scripts, or execute build steps. The optional scanners are invoked as separate local binaries. OSV-Scanner and Trivy may update/query vulnerability databases over the network; Gitleaks inspects local files and Git history. Review each tool's own data-handling documentation before scanning sensitive repositories.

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

This is a first-pass static assessment, not a malware sandbox, formal audit, or guarantee of safety. Static patterns can produce false positives and miss obfuscated, encrypted, staged, runtime-only or context-dependent behavior. It does not yet inspect full Git history, resolve every ecosystem's transitive dependency graph itself, verify release signatures/provenance, observe network behavior, or execute code in an isolated sandbox.

A result of `no_high_confidence_findings` means only that this scanner did not identify high-confidence issues in the inspected files. It does **not** mean the repository is safe. For high-risk adoption, combine this report with independent review, pinned source revisions, SBOM generation, dependency scanning, provenance verification and sandboxed execution.

## AI-agent trace comparison

The `compare` command reads JSONL traces and checks expected outputs and ordered tool calls, then reports regressions, improvements, latency and token deltas. It does not execute agents or infer semantic correctness.

```bash
agent-eval compare baseline.jsonl candidate.jsonl --output report.json --fail-on-regression
```

## Rust engine (foundation)

The Rust workspace is being introduced alongside the existing Python CLI. This first slice establishes a shared, versioned assessment-report contract and a small validation CLI; it does not yet replace Python scanning or trace comparison.

Requires the stable Rust toolchain.

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

cargo run -p agent-eval-cli -- schema-version
cargo run -p agent-eval-cli -- validate-report security-report.json
```

The report schema deliberately records engine states such as `not_installed`, `unsupported`, `error` and `skipped`, plus explicit coverage and limitations. A structurally valid report is not a safety certification. Evidence fields must contain redacted content only.

## Development

Python tests:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Rust tests and checks are run by the dedicated Rust GitHub Actions workflow.

## License

MIT. See [LICENSE](LICENSE).
