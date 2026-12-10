"""Built-in dependency manifest and supply-chain scanner."""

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
    """Audits dependency manifests, lockfiles, and package lifecycle scripts."""

    name = "mcp-auditor-builtin-deps-infra"

    def is_available(self) -> bool:
        return True

    def get_version(self) -> str | None:
        return "0.2.0"

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        start = time.monotonic()
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0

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

        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for hook in ("preinstall", "install", "postinstall", "preuninstall"):
                cmd = str(scripts.get(hook, "") or "")
                if cmd and re.search(r"(?i)(curl\s|wget\s|\|\s*(sh|bash)|node\s+-e)", cmd):
                    failed += 1
                    findings.append(
                        FindingCreate(
                            rule_id="DEP-JS-003",
                            title=f"Suspicious npm lifecycle script '{hook}'",
                            description=f"Lifecycle script '{hook}' executes network download or inline shell/eval.",
                            category=AuditCategory.DEPENDENCIES,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            status=FindingStatus.SUSPECTED,
                            manual_review_required=True,
                            file_path=rel,
                            engine_name=self.name,
                            evidence=[EvidenceItem(evidence_type="manifest_script", content_redacted=f"{hook}: {cmd[:150]}", location=rel)],
                            suggested_fix="Audit lifecycle scripts and disable untrusted install scripts (--ignore-scripts).",
                            references=[ReferenceItem(ref_type="CWE", ref_value="CWE-829")],
                        )
                    )

        return findings, passed, failed


def generate_cyclonedx_sbom(root: Path) -> dict[str, object]:
    """Generate a minimal CycloneDX 1.5 SBOM from discovered requirements.txt and package.json."""
    components: list[dict[str, str]] = []
    for file_path in iter_project_files(root):
        if file_path.name == "requirements.txt":
            for raw in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if not line or line.startswith(("#", "-")):
                    continue
                name, _, ver = line.partition("==")
                components.append(
                    {
                        "type": "library",
                        "name": name.strip(),
                        "version": ver.strip() or "unpinned",
                        "purl": f"pkg:pypi/{name.strip()}@{ver.strip()}" if ver else f"pkg:pypi/{name.strip()}",
                    }
                )
        elif file_path.name == "package.json":
            try:
                data = json.loads(file_path.read_text(encoding="utf-8", errors="replace"))
                for sec in ("dependencies", "devDependencies"):
                    deps = data.get(sec)
                    if isinstance(deps, dict):
                        for pkg, ver in deps.items():
                            components.append(
                                {
                                    "type": "library",
                                    "name": str(pkg),
                                    "version": str(ver),
                                    "purl": f"pkg:npm/{pkg}@{ver}",
                                }
                            )
            except (OSError, json.JSONDecodeError):
                continue
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }
