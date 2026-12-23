import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile

from agent_eval_lab.sandbox import SandboxError, run_sandbox, _redact


class SandboxPolicyTests(unittest.TestCase):
    def test_requires_digest_pinned_image(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(SandboxError, "sha256"):
                run_sandbox(directory, "python:3.12", ["python", "--version"])

    def test_requires_explicit_argument_list(self):
        with tempfile.TemporaryDirectory() as directory:
            image = "python@sha256:" + "a" * 64
            with self.assertRaises(SandboxError):
                run_sandbox(directory, image, [])

    def test_rejects_timeout_outside_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            image = "python@sha256:" + "a" * 64
            with self.assertRaisesRegex(SandboxError, "between 1 and 300"):
                run_sandbox(directory, image, ["python", "--version"], timeout=301)

    def test_rejects_non_directory_target(self):
        with tempfile.NamedTemporaryFile() as target:
            image = "python@sha256:" + "a" * 64
            with self.assertRaisesRegex(SandboxError, "directory"):
                run_sandbox(target.name, image, ["python", "--version"])

    def test_redacts_common_secret_shapes(self):
        value = "token=supersecretvalue123 and ghp_" + "A" * 35
        redacted = _redact(value)
        self.assertNotIn("supersecretvalue123", redacted)
        self.assertNotIn("ghp_" + "A" * 35, redacted)

    @patch("agent_eval_lab.sandbox.shutil.which", return_value=None)
    def test_refuses_when_docker_missing(self, _which):
        with tempfile.TemporaryDirectory() as directory:
            image = "python@sha256:" + "a" * 64
            with self.assertRaisesRegex(SandboxError, "Docker CLI"):
                run_sandbox(directory, image, ["python", "--version"])


if __name__ == "__main__":
    unittest.main()
