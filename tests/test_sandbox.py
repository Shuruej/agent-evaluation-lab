import tempfile
import unittest
from unittest.mock import patch

from agent_eval_lab.sandbox import SandboxError, run_sandbox, _redact
from agent_eval_lab.cli import _parser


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

    def test_cli_keeps_sandbox_arguments_separate_from_subcommand(self):
        args = _parser().parse_args([
            "sandbox", ".", "--image", "python@sha256:" + "a" * 64,
            "--command-json", '["python", "-V"]',
        ])
        self.assertEqual(args.command, "sandbox")
        self.assertEqual(args.sandbox_command_json, '["python", "-V"]')

    @patch("agent_eval_lab.sandbox._bounded_process")
    @patch("agent_eval_lab.sandbox.subprocess.run")
    @patch("agent_eval_lab.sandbox.shutil.which", return_value="/usr/bin/docker")
    def test_uses_restrictive_rootless_docker_flags(self, _which, mock_info, mock_run):
        class Info:
            returncode = 0
            stdout = '["name=rootless"]'
        mock_info.return_value = Info()
        mock_run.return_value = {
            "exit_code": 0, "timed_out": False,
            "output_limited": False, "stdout": "", "stderr": "",
        }
        with tempfile.TemporaryDirectory() as directory:
            with patch("agent_eval_lab.sandbox.time.monotonic", side_effect=[1.0, 1.1]):
                report = run_sandbox(
                    directory, "python@sha256:" + "a" * 64,
                    ["python", "-V"], timeout=10,
                )
        command = mock_run.call_args[0][0]
        self.assertIn("--network=none", command)
        self.assertIn("--read-only", command)
        self.assertIn("--cap-drop=ALL", command)
        self.assertIn("--security-opt=no-new-privileges:true", command)
        self.assertIn("--pull=never", command)
        self.assertEqual(report["status"], "completed")

    @patch("agent_eval_lab.sandbox.shutil.which", return_value=None)
    def test_refuses_when_docker_missing(self, _which):
        with tempfile.TemporaryDirectory() as directory:
            image = "python@sha256:" + "a" * 64
            with self.assertRaisesRegex(SandboxError, "Docker CLI"):
                run_sandbox(directory, image, ["python", "--version"])


if __name__ == "__main__":
    unittest.main()
