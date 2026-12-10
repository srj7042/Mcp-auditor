"""Modular adapters for external security scanners (Semgrep, Gitleaks, Trivy, Cisco MCP, Snyk)."""

import json
from pathlib import Path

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
from mcp_auditor.security.path_guard import safe_relative_path
from mcp_auditor.security.redaction import redact_text
from mcp_auditor.security.subprocess_runner import find_binary, run_safe_subprocess

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "LOW": Severity.LOW,
}


class SemgrepAdapter(ScannerAdapter):
    name = "semgrep"

    def is_available(self) -> bool:
        return find_binary("semgrep") is not None

    def get_version(self) -> str | None:
        if not self.is_available():
            return None
        res = run_safe_subprocess(["semgrep", "--version"], timeout_seconds=10)
        return res.stdout.strip() if res.returncode == 0 else None

    def parse_output(self, raw_json: str, target: Path) -> list[FindingCreate]:
        payload = json.loads(raw_json or "{}")
        findings: list[FindingCreate] = []
        for item in payload.get("results", []):
            extra = item.get("extra", {})
            sev = _SEVERITY_MAP.get(str(extra.get("severity", "MEDIUM")).upper(), Severity.MEDIUM)
            raw_path = Path(item.get("path", ""))
            rel_path = safe_relative_path(raw_path, target) if raw_path.is_absolute() else str(raw_path)
            line_start = item.get("start", {}).get("line")
            line_end = item.get("end", {}).get("line")
            snippet = redact_text(str(extra.get("lines", "")))[:300]
            findings.append(
                FindingCreate(
                    rule_id=str(item.get("check_id", "semgrep-rule")),
                    title=str(extra.get("message", "Semgrep finding"))[:250],
                    description=str(extra.get("message", "")),
                    category=AuditCategory.CODE_SECURITY,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.SUSPECTED,
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_end,
                    engine_name=self.name,
                    evidence=[
                        EvidenceItem(
                            evidence_type="code_snippet",
                            content_redacted=snippet,
                            location=f"{rel_path}:{line_start}",
                        )
                    ],
                )
            )
        return findings

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        if not self.is_available():
            return self.unavailable_output()
        res = run_safe_subprocess(
            [
                "semgrep",
                "scan",
                "--json",
                "--quiet",
                "--disable-version-check",
                "--no-git-ignore",
                "--config",
                "p/default",
                str(target),
            ],
            cwd=target,
            timeout_seconds=timeout_seconds,
        )
        if res.timed_out:
            return ScannerOutput(
                engine=EngineExecutionRecord(
                    engine_name=self.name,
                    status=EngineStatus.TIMED_OUT,
                    duration_ms=res.duration_ms,
                    error_message="Semgrep scan timed out.",
                ),
                checks_skipped=1,
            )
        try:
            findings = self.parse_output(res.stdout, target)
        except json.JSONDecodeError:
            return ScannerOutput(
                engine=EngineExecutionRecord(
                    engine_name=self.name,
                    status=EngineStatus.FAILED,
                    duration_ms=res.duration_ms,
                    error_message=res.stderr or "Failed to parse Semgrep JSON output.",
                ),
                checks_skipped=1,
            )

        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=self.get_version(),
                status=EngineStatus.COMPLETED,
                duration_ms=res.duration_ms,
            ),
            findings=findings,
            checks_failed=len(findings),
            checks_passed=1 if not findings else 0,
        )


class GitleaksAdapter(ScannerAdapter):
    name = "gitleaks"

    def is_available(self) -> bool:
        return find_binary("gitleaks") is not None

    def get_version(self) -> str | None:
        if not self.is_available():
            return None
        res = run_safe_subprocess(["gitleaks", "version"], timeout_seconds=10)
        return res.stdout.strip() if res.returncode == 0 else None

    def parse_output(self, raw_json: str) -> list[FindingCreate]:
        items = json.loads(raw_json or "[]")
        findings: list[FindingCreate] = []
        for item in items if isinstance(items, list) else []:
            rel_path = str(item.get("File", ""))
            line = item.get("StartLine")
            findings.append(
                FindingCreate(
                    rule_id=f"GITLEAKS-{item.get('RuleID', 'SECRET')}",
                    title=f"Secret detected: {item.get('Description', item.get('RuleID', 'Secret'))}",
                    description="Gitleaks detected a potential secret in the repository.",
                    category=AuditCategory.SECRETS,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    file_path=rel_path,
                    line_start=line,
                    line_end=item.get("EndLine"),
                    engine_name=self.name,
                    evidence=[
                        EvidenceItem(
                            evidence_type="secret_match",
                            content_redacted="[REDACTED_BY_AUDITOR]",
                            location=f"{rel_path}:{line}",
                        )
                    ],
                    references=[ReferenceItem(ref_type="CWE", ref_value="CWE-798")],
                )
            )
        return findings

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        if not self.is_available():
            return self.unavailable_output()
        args = [
            "gitleaks",
            "detect",
            "--source",
            str(target),
            "--redact",
            "--no-banner",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--exit-code",
            "0",
        ]
        if not (target / ".git").exists():
            args.append("--no-git")
        res = run_safe_subprocess(args, cwd=target, timeout_seconds=timeout_seconds)
        if res.timed_out:
            return ScannerOutput(
                engine=EngineExecutionRecord(
                    engine_name=self.name,
                    status=EngineStatus.TIMED_OUT,
                    duration_ms=res.duration_ms,
                    error_message="Gitleaks scan timed out.",
                ),
                checks_skipped=1,
            )
        try:
            findings = self.parse_output(res.stdout)
        except json.JSONDecodeError:
            return ScannerOutput(
                engine=EngineExecutionRecord(
                    engine_name=self.name,
                    status=EngineStatus.FAILED,
                    duration_ms=res.duration_ms,
                    error_message=res.stderr or "Failed to parse Gitleaks JSON output.",
                ),
                checks_skipped=1,
            )

        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=self.get_version(),
                status=EngineStatus.COMPLETED,
                duration_ms=res.duration_ms,
            ),
            findings=findings,
            checks_failed=len(findings),
            checks_passed=1 if not findings else 0,
        )


class TrivyAdapter(ScannerAdapter):
    name = "trivy"

    def is_available(self) -> bool:
        return find_binary("trivy") is not None

    def get_version(self) -> str | None:
        if not self.is_available():
            return None
        res = run_safe_subprocess(["trivy", "--version"], timeout_seconds=10)
        return res.stdout.splitlines()[0].strip() if res.returncode == 0 and res.stdout else None

    def parse_output(self, raw_json: str) -> list[FindingCreate]:
        payload = json.loads(raw_json or "{}")
        findings: list[FindingCreate] = []
        for result in payload.get("Results", []):
            target_file = str(result.get("Target", ""))
            for vuln in result.get("Vulnerabilities", []) or []:
                sev = _SEVERITY_MAP.get(str(vuln.get("Severity", "MEDIUM")).upper(), Severity.MEDIUM)
                vuln_id = str(vuln.get("VulnerabilityID", "CVE"))
                pkg = str(vuln.get("PkgName", ""))
                findings.append(
                    FindingCreate(
                        rule_id=vuln_id,
                        title=f"{vuln_id} in {pkg} ({vuln.get('InstalledVersion', '')})",
                        description=str(vuln.get("Title") or vuln.get("Description") or ""),
                        category=AuditCategory.DEPENDENCIES,
                        severity=sev,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=target_file,
                        engine_name=self.name,
                        suggested_fix=f"Upgrade {pkg} to {vuln['FixedVersion']}" if vuln.get("FixedVersion") else None,
                        references=[ReferenceItem(ref_type="CVE", ref_value=vuln_id, url=vuln.get("PrimaryURL"))],
                    )
                )
            for misconf in result.get("Misconfigurations", []) or []:
                sev = _SEVERITY_MAP.get(str(misconf.get("Severity", "MEDIUM")).upper(), Severity.MEDIUM)
                misconf_id = str(misconf.get("ID", "TRIVY-MISCONF"))
                findings.append(
                    FindingCreate(
                        rule_id=misconf_id,
                        title=str(misconf.get("Title", misconf_id)),
                        description=str(misconf.get("Description", "")),
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=sev,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.CONFIRMED,
                        file_path=target_file,
                        engine_name=self.name,
                        suggested_fix=str(misconf.get("Resolution", "")) or None,
                        references=[ReferenceItem(ref_type="URL", ref_value=misconf_id, url=misconf.get("PrimaryURL"))]
                        if misconf.get("PrimaryURL")
                        else [],
                    )
                )
        return findings

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        if not self.is_available():
            return self.unavailable_output()
        res = run_safe_subprocess(
            [
                "trivy",
                "fs",
                "--scanners",
                "vuln,misconfig",
                "--ignorefile",
                "/dev/null",
                "--no-progress",
                "--format",
                "json",
                "--quiet",
                str(target),
            ],
            cwd=target,
            timeout_seconds=timeout_seconds,
        )
        if res.timed_out:
            return ScannerOutput(
                engine=EngineExecutionRecord(
                    engine_name=self.name,
                    status=EngineStatus.TIMED_OUT,
                    duration_ms=res.duration_ms,
                    error_message="Trivy scan timed out.",
                ),
                checks_skipped=1,
            )
        try:
            findings = self.parse_output(res.stdout)
        except json.JSONDecodeError:
            return ScannerOutput(
                engine=EngineExecutionRecord(
                    engine_name=self.name,
                    status=EngineStatus.FAILED,
                    duration_ms=res.duration_ms,
                    error_message=res.stderr or "Failed to parse Trivy JSON output.",
                ),
                checks_skipped=1,
            )

        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=self.get_version(),
                status=EngineStatus.COMPLETED,
                duration_ms=res.duration_ms,
            ),
            findings=findings,
            checks_failed=len(findings),
            checks_passed=1 if not findings else 0,
        )


class CiscoMcpScannerAdapter(ScannerAdapter):
    name = "cisco-mcp-scanner"

    def is_available(self) -> bool:
        return find_binary("mcp-scanner") is not None

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        if not self.is_available():
            return self.unavailable_output(
                "Cisco MCP Scanner ('mcp-scanner') is not installed. "
                "Install it separately to enable external Cisco MCP scanning."
            )
        return self.unavailable_output("Cisco MCP Scanner CLI invocation requires server target configuration.")


class SnykAgentScanAdapter(ScannerAdapter):
    name = "snyk-agent-scan"

    def is_available(self) -> bool:
        return find_binary("snyk-agent-scan") is not None or find_binary("mcp-scan") is not None

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        if not self.is_available():
            return self.unavailable_output(
                "Snyk Agent Scan ('snyk-agent-scan' / 'mcp-scan') is not installed."
            )
        return self.unavailable_output("Snyk Agent Scan invocation requires explicit configuration.")
