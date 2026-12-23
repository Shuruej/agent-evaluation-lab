# AgentEval Lab

A dependency-free command-line tool for comparing AI agent runs and catching behavioral regressions.

It reads exported JSONL traces. It does not call a model, require an API key, or send trace data anywhere.

## Why?

An agent can become faster or cheaper while quietly getting worse at following instructions or calling tools. AgentEval Lab compares a baseline run with a candidate run and reports:

- expected-output mismatches;
- expected tool-call mismatches;
- regressions and improvements between versions;
- added and removed test cases;
- latency and token deltas when measurements are present.

## Quick start

Requires Python 3.9 or newer.

```bash
python -m pip install -e .
agent-eval compare examples/baseline.jsonl examples/candidate.jsonl
```

Write a machine-readable report:

```bash
agent-eval compare examples/baseline.jsonl examples/candidate.jsonl --output report.json
```

Use in CI and fail when a previously passing case regresses:

```bash
agent-eval compare baseline.jsonl candidate.jsonl --fail-on-regression
```

Exit codes: `0` comparison completed, `1` regression found when the flag is enabled, and `2` invalid input or file error.

## JSONL format

Each non-empty line is one JSON object. Every record needs a unique, non-empty `case_id`.

Smallest useful record:

```json
{"case_id":"greeting","output":"Hello!"}
```

Add assertions and optional measurements:

```json
{
  "case_id": "order-status",
  "input": "Where is order 123?",
  "expected_output": "I can look up order 123 for you.",
  "output": "I can look up order 123 for you.",
  "expected_tool_calls": ["lookup_order"],
  "tool_calls": ["lookup_order"],
  "latency_ms": 610,
  "usage": {"total_tokens": 156}
}
```

| Field | Required | Meaning |
|---|---:|---|
| `case_id` | Yes | Stable identifier used to match cases |
| `input` | No | Original test input |
| `output` | No | Actual agent output |
| `expected_output` | No | Exact expected-output assertion |
| `tool_calls` | No | Actual ordered list of tool names |
| `expected_tool_calls` | No | Exact expected ordered list |
| `latency_ms` | No | End-to-end latency in milliseconds |
| `total_tokens` | No | Total tokens; alternatively use `usage.total_tokens` |

A case without output or tool-call assertions is marked **unverified**, not passed. Output matching is exact in v0.1.0. Normalize text before export if your evaluation requires semantic similarity.

## Report semantics

- **regression**: baseline passed and candidate failed.
- **improved**: baseline failed and candidate passed.
- **failing**: candidate failed, but baseline was not passing.
- **passing**: candidate passed its assertions.
- **unverified**: neither run provides assertions.
- **added**: case exists only in candidate.
- **removed**: case existed in baseline but is absent from candidate; treated as a regression for CI.

Latency and token deltas are candidate minus baseline. Negative values indicate lower usage or latency. Pass rate excludes unverified, added, and removed cases.

## Development

Run tests with the Python standard library:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Scope and limitations

This is a deterministic trace-comparison utility, not an LLM-as-a-judge system. It does not execute agents, infer semantic correctness, or guarantee that a passing trace is safe. Keep secrets and personal data out of exported traces.

## Contributing

Issues and pull requests are welcome. Include tests for behavior changes and keep the core package dependency-free.

## License

MIT. See [LICENSE](LICENSE).
