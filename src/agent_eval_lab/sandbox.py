"""Opt-in dynamic behavior observation using a rootless Docker daemon.

This is defense-in-depth, not a VM boundary or a guarantee against container escapes.
Target code is executed only when the user explicitly invokes the sandbox command.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Dict, List, Sequence

MAX_OUTPUT_BYTES = 256 * 1024
IMAGE_DIGEST = re.compile(r"^.+@sha256:[0-9a-f]{64}$")
SECRET_REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED TOKEN]"),
    (re.compile(r"(?i)(api[_-]?key|secret|access[_-]?token|password)\s*[:=]\s*['\"]?[^\s,'\";]{8,}"), r"\1=[REDACTED]"),
]


class SandboxError(ValueError):
    """Raised when the requested sandbox cannot be started safely."""


def _redact(value: str) -> str:
    for pattern, replacement in SECRET_REDACTIONS:
        value = pattern.sub(replacement, value)
    return value


def _bounded_process(command: Sequence[str], timeout: int) -> Dict[str, object]:
    """Run a process while bounding captured output and wall-clock time."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    overflow = threading.Event()

    def drain(name: str, stream) -> None:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            target = buffers[name]
            if len(target) + len(chunk) > MAX_OUTPUT_BYTES:
                remaining = max(0, MAX_OUTPUT_BYTES - len(target))
                target.extend(chunk[:remaining])
                overflow.set()
                try:
                    process.kill()
                except OSError:
                    pass
            elif not overflow.is_set():
                target.extend(chunk)

    readers = [
        threading.Thread(target=drain, args=("stdout", process.stdout), daemon=True),
        threading.Thread(target=drain, args=("stderr", process.stderr), daemon=True),
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        process.wait()
    for reader in readers:
        reader.join(timeout=5)
    return {
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "output_limited": overflow.is_set(),
        "stdout": _redact(bytes(buffers["stdout"]).decode("utf-8", "replace")),
        "stderr": _redact(bytes(buffers["stderr"]).decode("utf-8", "replace")),
    }


def run_sandbox(
    target: str,
    image: str,
    command: Sequence[str],
    timeout: int = 30,
) -> Dict[str, object]:
    """Execute an explicitly supplied command in a restrictive rootless container."""
    if not IMAGE_DIGEST.fullmatch(image):
        raise SandboxError("Sandbox image must be pinned by sha256 digest (image@sha256:<64 hex characters>).")
    if not command or any(not isinstance(part, str) or not part for part in command):
        raise SandboxError("Provide a non-empty command as separate arguments; shell strings are not accepted.")
    if timeout < 1 or timeout > 300:
        raise SandboxError("Sandbox timeout must be between 1 and 300 seconds.")
    source = Path(target).resolve(strict=True)
    if not source.is_dir():
        raise SandboxError("Sandbox target must be an existing directory.")
    docker = shutil.which("docker")
    if not docker:
        raise SandboxError("Docker CLI was not found. Install Docker Engine with rootless mode enabled.")
    try:
        info = subprocess.run(
            [docker, "info", "--format", "{{json .SecurityOptions}}"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError("Could not inspect Docker daemon: {}".format(exc))
    if info.returncode != 0 or "rootless" not in (info.stdout or "").lower():
        raise SandboxError("Refusing to execute target code: Docker daemon is not confirmed rootless.")

    args = [
        docker, "run", "--rm", "--pull=never",
        "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
        "--pids-limit=128", "--memory=512m", "--cpus=1",
        "--user=65534:65534",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--mount", "type=bind,source={},target=/workspace,readonly".format(str(source)),
        "--workdir=/workspace",
        image,
    ] + list(command)
    started = time.monotonic()
    result = _bounded_process(args, timeout)
    duration_ms = int((time.monotonic() - started) * 1000)
    if result["timed_out"]:
        status = "timed_out"
    elif result["output_limited"]:
        status = "output_limit_exceeded"
    elif result["exit_code"] == 0:
        status = "completed"
    else:
        status = "nonzero_exit"
    return {
        "schema_version": 1,
        "status": status,
        "runtime": "docker-rootless",
        "image": image,
        "command_executable": command[0],
        "exit_code": result["exit_code"],
        "duration_ms": duration_ms,
        "timeout_seconds": timeout,
        "network": "disabled",
        "source_mount": "read_only",
        "root_filesystem": "read_only",
        "capabilities": "all_dropped",
        "no_new_privileges": True,
        "resource_limits": {"memory": "512m", "cpus": 1, "pids": 128, "tmpfs": "64m"},
        "output_limit_bytes_per_stream": MAX_OUTPUT_BYTES,
        "output_limited": result["output_limited"],
        "timed_out": result["timed_out"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
        "limitations": [
            "Container isolation is not equivalent to a disposable virtual machine.",
            "No network access means network-dependent behavior is not observed.",
            "A clean run is not proof that the project is safe.",
            "Use a dedicated, disposable host; never run untrusted code on a machine holding sensitive data.",
        ],
    }
