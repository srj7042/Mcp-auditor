"""Module 10: Production Readiness Auditor.

Note: Passing automated checks never guarantees an application is production-ready;
manual operational, load, backup, and security sign-off is always required.
"""

import time
from pathlib import Path
from typing import Any

from mcp_auditor.core.discovery import discover_project, iter_project_files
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
)
from mcp_auditor.scanners.base import ScannerOutput
from mcp_auditor.security.path_guard import safe_relative_path


def run_production_readiness_audit(root: Path) -> tuple[ScannerOutput, dict[str, Any]]:
    """Inspect a local project for production-readiness indicators and generate a checklist."""
    start = time.monotonic()
    info = discover_project(root)
    findings: list[FindingCreate] = []
    checklist: dict[str, str] = {}
    passed = 0
    failed = 0

    files = iter_project_files(root)
    rel_paths = [safe_relative_path(f, root).replace("\\", "/") for f in files]

    # 1. Tests present
    has_tests = any("/tests/" in p or p.startswith("tests/") or ".test." in p or "_test." in p for p in rel_paths)
    checklist["tests_present"] = "pass" if has_tests else "missing"
    if not has_tests:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="PROD-001",
                title="No automated test directory or test files detected",
                description="Production applications require automated tests to prevent regressions.",
                category=AuditCategory.PRODUCTION_READINESS,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                engine_name="mcp-auditor-prod-ready",
                evidence=[EvidenceItem(evidence_type="project_structure", content_redacted="No tests/ or *.test.* files", location=str(root))],
                suggested_fix="Add unit and integration tests and run them in CI.",
            )
        )
    else:
        passed += 1

    # 2. CI/CD workflow present
    has_ci = any(".github/workflows/" in p for p in rel_paths)
    checklist["ci_cd_configured"] = "pass" if has_ci else "missing"
    if not has_ci:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="PROD-002",
                title="No CI/CD workflow detected (.github/workflows)",
                description="Automated CI/CD ensures tests, linting, and security scans run before deployment.",
                category=AuditCategory.PRODUCTION_READINESS,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                engine_name="mcp-auditor-prod-ready",
                evidence=[EvidenceItem(evidence_type="project_structure", content_redacted="No .github/workflows/*.yml", location=str(root))],
                suggested_fix="Configure a CI pipeline to run tests and security checks on every PR.",
            )
        )
    else:
        passed += 1

    # 3. .env vs .gitignore check
    gitignore = root / ".gitignore"
    env_ignored = False
    if gitignore.is_file():
        gi_text = gitignore.read_text(encoding="utf-8", errors="replace")
        env_ignored = ".env" in gi_text
    checklist["env_gitignored"] = "pass" if env_ignored else "warning"
    if info.env_files and not env_ignored:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="PROD-003",
                title=".env file present without .env entry in .gitignore",
                description="Local .env files can accidentally be committed to version control if not ignored.",
                category=AuditCategory.PRODUCTION_READINESS,
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                engine_name="mcp-auditor-prod-ready",
                evidence=[EvidenceItem(evidence_type="project_structure", content_redacted=f"env_files={info.env_files}", location=".gitignore")],
                suggested_fix="Add '.env' and '.env.*' to .gitignore and use a secret manager in production.",
            )
        )
    else:
        passed += 1

    # 4. Health endpoint & rate limiting indicators in source
    has_health = False
    has_rate_limit = False
    for f in files:
        if f.suffix.lower() in (".py", ".js", ".ts", ".go"):
            try:
                txt = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "/health" in txt or "/healthz" in txt:
                has_health = True
            if "ratelimit" in txt.lower() or "rate_limit" in txt.lower() or "limiter" in txt.lower():
                has_rate_limit = True

    checklist["health_endpoint"] = "detected" if has_health else "not_detected"
    checklist["rate_limiting"] = "detected" if has_rate_limit else "not_detected"
    if not has_health:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="PROD-004",
                title="No /health or /healthz endpoint indicator detected",
                description="Production services need health/readiness endpoints for orchestrators and uptime monitoring.",
                category=AuditCategory.PRODUCTION_READINESS,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                status=FindingStatus.SUSPECTED,
                manual_review_required=True,
                engine_name="mcp-auditor-prod-ready",
                evidence=[EvidenceItem(evidence_type="code_search", content_redacted="No /health or /healthz route found", location=str(root))],
                suggested_fix="Expose a lightweight /healthz endpoint that verifies critical dependencies.",
            )
        )
    else:
        passed += 1

    duration_ms = int((time.monotonic() - start) * 1000)
    output = ScannerOutput(
        engine=EngineExecutionRecord(
            engine_name="mcp-auditor-prod-ready",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            duration_ms=duration_ms,
        ),
        findings=findings,
        checks_passed=passed,
        checks_failed=failed,
    )
    meta = {
        "checklist": checklist,
        "disclaimer": (
            "Automated production-readiness indicators only. Passing these checks does NOT certify "
            "production readiness without manual load, backup, DR, and security sign-off."
        ),
    }
    return output, meta
