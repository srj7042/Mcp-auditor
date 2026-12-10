"""Hardening tests for P2: fingerprints, redaction coverage, discovery walk, subprocess, partial scans, SQLite, MCP hygiene."""


from mcp_auditor.core.enums import AuditCategory, Confidence, Severity
from mcp_auditor.core.models import EvidenceItem, FindingCreate
from mcp_auditor.database.repository import compute_fingerprint


def test_fingerprint_uses_normalized_path_and_redacted_snippet() -> None:
    f1 = FindingCreate(
        rule_id="SEC-001",
        title="AWS Key",
        description="desc",
        category=AuditCategory.SECRETS,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        file_path=r"src\app.py",
        line_start=10,
        evidence=[EvidenceItem(evidence_type="code", content_redacted="KEY=AKIAIOSFODNN7EXAMPLE")],
    )
    f2 = FindingCreate(
        rule_id="SEC-001",
        title="AWS Key",
        description="desc",
        category=AuditCategory.SECRETS,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        file_path="src/app.py",
        line_start=25,
        evidence=[EvidenceItem(evidence_type="code", content_redacted="KEY=AKIAZZZZZZZZZZZZZZZZ")],
    )
    assert compute_fingerprint(f1) == compute_fingerprint(f2)
