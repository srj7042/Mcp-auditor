"""Sandboxed subprocess execution for external security scanners."""

import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from mcp_auditor.security.redaction import redact_text


@dataclass
class SubprocessResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


_SAFE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SSL_CERT_FILE")


def find_binary(name: str) -> str | None:
    """Locate an external scanner binary safely."""
    return shutil.which(name)


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_safe_subprocess(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: int = 120,
    max_output_bytes: int = 5 * 1024 * 1024,
    extra_env: dict[str, str] | None = None,
) -> SubprocessResult:
    """Execute a command with shell=False, stripped env, process-group timeout kill, and capped/redacted output."""
    if not argv:
        raise ValueError("argv must not be empty")

    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    if extra_env:
        env.update(extra_env)

    start = time.monotonic()
    proc = subprocess.Popen(  # noqa: S603
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        raw_out, raw_err = proc.communicate(timeout=timeout_seconds)
        duration_ms = int((time.monotonic() - start) * 1000)
        stdout = redact_text(raw_out[:max_output_bytes].decode("utf-8", errors="replace"))
        stderr = redact_text(raw_err[:max_output_bytes].decode("utf-8", errors="replace"))
        return SubprocessResult(
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=False,
        )
    except subprocess.TimeoutExpired:
        _kill_process_group(proc.pid)
        try:
            raw_out, raw_err = proc.communicate(timeout=5)
        except Exception:
            raw_out, raw_err = b"", b""
        duration_ms = int((time.monotonic() - start) * 1000)
        return SubprocessResult(
            returncode=-1,
            stdout=redact_text(raw_out[:max_output_bytes].decode("utf-8", errors="replace")),
            stderr=redact_text(raw_err[:max_output_bytes].decode("utf-8", errors="replace")),
            duration_ms=duration_ms,
            timed_out=True,
        )
