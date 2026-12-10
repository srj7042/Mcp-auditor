"""Sandboxed subprocess execution for external security scanners."""

import os
import shutil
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


def run_safe_subprocess(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: int = 120,
    max_output_bytes: int = 10 * 1024 * 1024,
    extra_env: dict[str, str] | None = None,
) -> SubprocessResult:
    """Execute a command with shell=False, stripped env, timeout, and redacted output."""
    if not argv:
        raise ValueError("argv must not be empty")

    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    if extra_env:
        env.update(extra_env)

    start = time.monotonic()
    try:
        proc = subprocess.run(  # noqa: S603
            argv,
            cwd=str(cwd) if cwd else None,
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            errors="replace",
        )
        duration_ms = int((time.monotonic() - start) * 1000)
        stdout = redact_text(proc.stdout[:max_output_bytes])
        stderr = redact_text(proc.stderr[:max_output_bytes])
        return SubprocessResult(
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.monotonic() - start) * 1000)
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return SubprocessResult(
            returncode=-1,
            stdout=redact_text(out[:max_output_bytes]),
            stderr=redact_text(err[:max_output_bytes]),
            duration_ms=duration_ms,
            timed_out=True,
        )
