"""Git history secret scanner (read-only, shell=False, redacted evidence)."""

import time
from pathlib import Path

from mcp_auditor.audit.code_security.builtin_scanner import SECRET_RULES
from mcp_auditor.core.enums import (
    AuditCategory,
    Confidence,
    EngineStatus,
    FindingStatus,
    Severity,
)
from mcp_auditor.core.models import (
    EngineExecutionRecord,
    EvidenceItem,
    FindingCreate,
    ReferenceItem,
)
from mcp_auditor.scanners.base import ScannerAdapter, ScannerOutput
from mcp_auditor.security.redaction import redact_text
from mcp_auditor.security.subprocess_runner import find_binary, run_safe_subprocess


class GitHistorySecretScanner(ScannerAdapter):
    """Scans recent Git commit diffs for leaked secrets without modifying the repo."""

    name = "mcp-auditor-git-history"

    def is_available(self) -> bool:
        return find_binary("git") is not None

    def get_version(self) -> str | None:
        if not self.is_available():
            return None
        res = run_safe_subprocess(["git", "--version"], timeout_seconds=5)
        return res.stdout.strip() if res.returncode == 0 else None

    def scan(
        self,
        target: Path,
        timeout_seconds: int = 60,
        max_commits: int = 100,
    ) -> ScannerOutput:
        if not self.is_available():
            return self.unavailable_output("git binary not found in PATH.")

        if not (target / ".git").exists():
            return ScannerOutput(
                engine=EngineExecutionRecord(
                    engine_name=self.name,
                    engine_version=self.get_version(),
                    status=EngineStatus.SKIPPED,
                    duration_ms=0,
                    error_message="Target directory is not a Git repository.",
                ),
                checks_skipped=1,
            )

        start = time.monotonic()
        return self._scan_raw_git_log(target, timeout_seconds, max_commits, start)

    def _scan_raw_git_log(
        self,
        target: Path,
        timeout_seconds: int,
        max_commits: int,
        start: float,
        max_output_bytes: int = 5 * 1024 * 1024,
    ) -> ScannerOutput:
        import os
        import subprocess

        git_bin = find_binary("git")
        if not git_bin:
            return self.unavailable_output("git binary not found in PATH.")

        safe_env = {
            k: os.environ[k]
            for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
            if k in os.environ
        }
        safe_env.update(
            {
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_TERMINAL_PROMPT": "0",
            }
        )

        try:
            proc = subprocess.run(  # noqa: S603
                [
                    git_bin,
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "log",
                    f"-n{max_commits}",
                    "-p",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--unified=0",
                ],
                cwd=str(target),
                env=safe_env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                errors="replace",
            )
        except subprocess.TimeoutExpired:
            return ScannerOutput(
                engine=EngineExecutionRecord(
                    engine_name=self.name,
                    engine_version=self.get_version(),
                    status=EngineStatus.TIMED_OUT,
                    duration_ms=int((time.monotonic() - start) * 1000),
                    error_message="Git history scan timed out.",
                ),
                checks_skipped=1,
            )

        findings: list[FindingCreate] = []
        current_commit = "unknown"
        current_file = "unknown"
        seen_keys: set[tuple[str, str, str]] = set()

        for line in proc.stdout[:max_output_bytes].splitlines():
            if line.startswith("commit "):
                current_commit = line.split()[1][:12]
            elif line.startswith("+++ b/"):
                current_file = line[6:]
            elif line.startswith("+") and not line.startswith("+++"):
                added_line = line[1:]
                for rule_id, title, pattern, sev in SECRET_RULES:
                    if pattern.search(added_line):
                        dedup_key = (rule_id, current_file, current_commit)
                        if dedup_key in seen_keys:
                            continue
                        seen_keys.add(dedup_key)
                        findings.append(
                            FindingCreate(
                                rule_id=f"GIT-{rule_id}",
                                title=f"{title} in Git history (commit {current_commit})",
                                description=(
                                    f"A secret matching {rule_id} was introduced in commit {current_commit} "
                                    f"in '{current_file}'. Even if later deleted, it remains in Git history."
                                ),
                                category=AuditCategory.SECRETS,
                                severity=sev,
                                confidence=Confidence.HIGH,
                                status=FindingStatus.CONFIRMED if sev == Severity.CRITICAL else FindingStatus.SUSPECTED,
                                file_path=current_file,
                                engine_name=self.name,
                                evidence=[
                                    EvidenceItem(
                                        evidence_type="git_commit_diff",
                                        content_redacted=redact_text(added_line.strip())[:200],
                                        location=f"{current_file}@{current_commit}",
                                    )
                                ],
                                suggested_fix="Rotate the exposed credential immediately and purge it from Git history (e.g. git filter-repo).",
                                references=[ReferenceItem(ref_type="CWE", ref_value="CWE-798")],
                            )
                        )

        duration_ms = int((time.monotonic() - start) * 1000)
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=self.get_version(),
                status=EngineStatus.COMPLETED,
                duration_ms=duration_ms,
            ),
            findings=findings,
            checks_failed=len(findings),
            checks_passed=1 if not findings else 0,
        )
