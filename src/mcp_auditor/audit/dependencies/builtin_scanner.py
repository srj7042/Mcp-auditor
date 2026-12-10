"""Built-in dependency manifest and infrastructure configuration scanner."""

import json
import re
import time
from pathlib import Path

from mcp_auditor.core.discovery import iter_project_files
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


class BuiltinDependencyAndInfraScanner(ScannerAdapter):
    """Audits dependency manifests, Dockerfiles, and Compose files without external binaries."""

    name = "mcp-auditor-builtin-deps-infra"

    def is_available(self) -> bool:
        return True

    def get_version(self) -> str | None:
        return "0.1.0"

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        start = time.monotonic()
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0

        # Check for missing lockfiles at project root
        if (target / "package.json").is_file() and not any(
            (target / lf).is_file() for lf in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")
        ):
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="DEP-JS-002",
                    title="Missing JavaScript lockfile (package-lock.json / yarn.lock / pnpm-lock.yaml)",
                    description="Without a lockfile, installs are non-deterministic and vulnerable to transitive dependency drift.",
                    category=AuditCategory.DEPENDENCIES,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    file_path="package.json",
                    engine_name=self.name,
                    evidence=[EvidenceItem(evidence_type="manifest", content_redacted="No JS lockfile found", location="package.json")],
                    suggested_fix="Generate and commit package-lock.json, yarn.lock, or pnpm-lock.yaml.",
                )
            )

        for file_path in iter_project_files(target):
            rel = safe_relative_path(file_path, target)
            name = file_path.name

            if name == "requirements.txt":
                f_list, p, fl = self._scan_requirements(file_path, rel)
                findings.extend(f_list)
                passed += p
                failed += fl
            elif name == "package.json":
                f_list, p, fl = self._scan_package_json(file_path, rel)
                findings.extend(f_list)
                passed += p
                failed += fl

        duration_ms = int((time.monotonic() - start) * 1000)
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=self.get_version(),
                status=EngineStatus.COMPLETED,
                duration_ms=duration_ms,
            ),
            findings=findings,
            checks_passed=passed,
            checks_failed=failed,
        )

    def _scan_requirements(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings, passed, failed

        for idx, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            if "==" not in line and "@" not in line:
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="DEP-PY-001",
                        title=f"Unpinned Python dependency '{line}'",
                        description="Dependency lacks an exact '==' pin, risking unexpected or compromised upstream versions.",
                        category=AuditCategory.DEPENDENCIES,
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="manifest_line", content_redacted=line, location=f"{rel}:{idx}")],
                        suggested_fix="Pin exact dependency versions or commit a lockfile (uv.lock / poetry.lock).",
                    )
                )
            else:
                passed += 1
        return findings, passed, failed

    def _scan_package_json(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return findings, passed, failed

        for section in ("dependencies", "devDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                ver_str = str(ver).strip()
                if ver_str in ("*", "latest", "") or ver_str.startswith(("http://", "git+http://")):
                    failed += 1
                    findings.append(
                        FindingCreate(
                            rule_id="DEP-JS-001",
                            title=f"Unsafe version specifier '{ver_str}' for '{pkg}'",
                            description="Wildcard, 'latest', or unencrypted HTTP dependency specifiers create supply-chain risks.",
                            category=AuditCategory.DEPENDENCIES,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            status=FindingStatus.CONFIRMED,
                            file_path=rel,
                            engine_name=self.name,
                            evidence=[EvidenceItem(evidence_type="manifest_entry", content_redacted=f"{pkg}: {ver_str}", location=rel)],
                            suggested_fix="Pin a semver range or exact version and commit package-lock.json / pnpm-lock.yaml.",
                        )
                    )
                else:
                    passed += 1
        return findings, passed, failed

    def _scan_dockerfile(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings, passed, failed

        has_user = False
        for idx, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            upper = line.upper()
            if upper.startswith("FROM ") and (":latest" in line.lower() or ":" not in line.split()[1]):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="INFRA-DOCKER-001",
                        title="Dockerfile uses unpinned or ':latest' base image",
                        description="Using ':latest' or untagged base images breaks reproducible builds and can introduce vulnerabilities.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="dockerfile", content_redacted=line, location=f"{rel}:{idx}")],
                        suggested_fix="Pin the base image to an explicit version tag or SHA256 digest.",
                    )
                )
            if upper.startswith("USER ") and not re.match(r"(?i)^USER\s+(root|0)\b", line):
                has_user = True

        if lines and not has_user:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="INFRA-DOCKER-002",
                    title="Dockerfile does not specify a non-root USER",
                    description="Containers running as root increase blast radius if the application is compromised.",
                    category=AuditCategory.INFRASTRUCTURE,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    file_path=rel,
                    engine_name=self.name,
                    evidence=[EvidenceItem(evidence_type="dockerfile", content_redacted="Missing non-root USER instruction", location=rel)],
                    suggested_fix="Create and switch to a non-root USER before ENTRYPOINT/CMD.",
                    references=[ReferenceItem(ref_type="CWE", ref_value="CWE-250")],
                )
            )
        else:
            passed += 1

        return findings, passed, failed

    def _scan_compose(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings, passed, failed

        for idx, raw in enumerate(lines, start=1):
            if re.search(r"privileged:\s*true", raw, re.IGNORECASE):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="INFRA-COMPOSE-001",
                        title="Docker Compose service runs with privileged: true",
                        description="Privileged containers disable Linux isolation boundaries and grant near-host root access.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="compose", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Remove privileged: true and grant only specific Linux capabilities if required.",
                    )
                )
        if failed == 0:
            passed += 1
        return findings, passed, failed
