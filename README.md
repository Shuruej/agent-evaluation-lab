# AgentEval Lab

AgentEval Lab is an open-source evaluation and repository-risk toolkit. It combines AI-agent behavior evaluation with evidence-backed repository security checks.

## Existing Python interface

- `agent-eval compare`: compare AI-agent traces and detect behavioral regressions.
- `agent-eval scan`: perform a read-only, heuristic security review of a local repository.

Requires Python 3.9 or newer.

```bash
python -m pip install -e .
agent-eval compare examples/baseline.jsonl examples/candidate.jsonl
agent-eval scan ./path-to-repository --output security-report.json
```

The optional Python integrations for OSV-Scanner, Trivy, Gitleaks and OpenSSF Scorecard remain available as documented in the Python CLI.

## Rust engine

The Rust workspace is being introduced alongside the existing Python CLI. It currently provides a versioned assessment-report contract, native repository secret heuristics, and a dependency inventory/advisory engine.

Requires the stable Rust toolchain.

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Native secret heuristics
cargo run -p agent-eval-cli -- scan ./path-to-repository --output secrets.json

# Cargo.lock + npm package-lock.json v2/v3; queries OSV.dev
cargo run -p agent-eval-cli -- scan-dependencies ./path-to-repository --output dependencies.json

cargo run -p agent-eval-cli -- schema-version
cargo run -p agent-eval-cli -- validate-report dependencies.json
```

### Dependency engine coverage

- Parses resolved registry dependencies from `Cargo.lock` for crates.io.
- Parses resolved packages from npm `package-lock.json` lockfile versions 2 and 3, including scoped packages.
- Queries OSV.dev in bounded batches and retrieves matching advisory details.
- Reports advisory IDs, severity, affected package versions, lockfile locations, references and fixed-version hints.
- Records unsupported formats, parse failures and API errors as explicit coverage limitations.

It does not currently assess Git dependencies, alternate Cargo registries, npm lockfile v1, Yarn, pnpm, Python, Go, Java or other ecosystems. It does not detect vulnerabilities without a published advisory, prove exploitability, inspect package maintainer intent, verify provenance/signatures, or guarantee safety. A successful lookup with no findings means only that no matching known OSV advisories were returned for the supported resolved package coordinates.

The engine does not install dependencies, execute project code, or run package lifecycle scripts. It sends package names, ecosystems and exact resolved versions to OSV.dev; review OSV.dev's data-handling terms before scanning sensitive or proprietary dependency inventories.

## Assessment principles

Reports distinguish findings from coverage. Unsupported inputs, skipped files, and unavailable advisory services are not silently treated as clean results. A structurally valid report is not a safety certification, and evidence fields must contain redacted content only.

## License

MIT. See [LICENSE](LICENSE).
