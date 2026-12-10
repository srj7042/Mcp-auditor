"""Hardening tests for P1: git/scanner config injection, prompt injection output wrapping, and URL guard."""

import subprocess
from pathlib import Path
from typing import Any

from mcp_auditor.audit.code_security.git_history_scanner import GitHistorySecretScanner


def test_git_history_scanner_hardened_flags_and_env(tmp_path: Path, monkeypatch: Any) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)

    calls: list[dict[str, Any]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append({"argv": argv, "env": kwargs.get("env", {}), "shell": kwargs.get("shell")})
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr("subprocess.run", fake_run)
    monkeypatch.setattr(
        "mcp_auditor.audit.code_security.git_history_scanner.find_binary",
        lambda name: "/usr/bin/git",
    )

    GitHistorySecretScanner().scan(repo)
    log_call = next(c for c in calls if "log" in c["argv"])
    argv = log_call["argv"]
    env = log_call["env"]
    assert log_call["shell"] is False
    assert "core.hooksPath=/dev/null" in argv
    assert "core.fsmonitor=false" in argv
    assert "--no-ext-diff" in argv
    assert "--no-textconv" in argv
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
