"""Pydantic domain models for MCP Auditor."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from mcp_auditor.core.enums import (
    AuditCategory,
    Confidence,
    EngineStatus,
    FindingStatus,
    SafetyLevel,
    ScanStatus,
    Severity,
)


class EvidenceItem(BaseModel):
    evidence_type: str = Field(description="e.g. code_snippet, config_value, http_header, dom")
    content_redacted: str = Field(description="Redacted evidence content; never raw secrets")
    location: str = Field(default="", description="File path, URL, or JSON pointer")
    metadata: dict[str, Any] = Field(default_factory=dict)


class ReferenceItem(BaseModel):
    ref_type: str = Field(description="e.g. CWE, OWASP, STATUTE, URL")
    ref_value: str
    url: str | None = None


class FindingCreate(BaseModel):
    rule_id: str
    title: str
    description: str
    category: AuditCategory
    severity: Severity
    confidence: Confidence
    status: FindingStatus = FindingStatus.SUSPECTED
    exploitability: str = "unknown"
    impact: str = "unknown"
    evidence_quality: str = "medium"
    remediation_difficulty: str = "medium"
    standard: str | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    manual_review_required: bool = False
    engine_name: str = "built-in"
    evidence: list[EvidenceItem] = Field(default_factory=list)
    references: list[ReferenceItem] = Field(default_factory=list)
    suggested_fix: str | None = None


class EngineExecutionRecord(BaseModel):
    engine_name: str
    engine_version: str | None = None
    status: EngineStatus
    duration_ms: int = 0
    error_message: str | None = None


class DomainScores(BaseModel):
    mcp_infrastructure: float | None = None
    application_code: float | None = None
    website_security: float | None = None
    privacy_compliance: float | None = None
    accessibility: float | None = None
    performance: float | None = None
    production_readiness: float | None = None
    combined: float | None = None
    has_critical_findings: bool = False
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    engines_run: list[str] = Field(default_factory=list)
    engines_unavailable: list[str] = Field(default_factory=list)
    score_confidence: str = "high"


class ScanSummary(BaseModel):
    scan_run_id: str
    project_id: str
    project_name: str
    scan_type: str
    status: ScanStatus
    started_at: datetime
    completed_at: datetime | None = None
    checks_passed: int = 0
    checks_failed: int = 0
    checks_skipped: int = 0
    engines: list[EngineExecutionRecord] = Field(default_factory=list)
    scores: DomainScores = Field(default_factory=DomainScores)
    findings_count: int = 0
    findings: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class RemediationActionModel(BaseModel):
    action_id: str
    finding_id: str
    safety_level: SafetyLevel
    root_cause: str
    suggested_fix: str
    target_file: str | None = None
    proposed_patch: str | None = None
    side_effects: str = ""
    tests_required: list[str] = Field(default_factory=list)
    verification_procedure: str = ""
    status: str = "proposed"
