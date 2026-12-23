"""Small, dependency-free evaluation tools for AI agent runs."""

__version__ = "0.1.0"

from .evaluator import compare_runs, load_jsonl

__all__ = ["compare_runs", "load_jsonl", "__version__"]
