"""Deterministic, documented risk scoring system.

Scoring rules:
- Each audited domain starts at 100.0 and deducts deterministic penalties per finding
  based on Severity and Confidence.
- Only domains that were actually audited (have findings or were explicitly covered)
  receive a score; unaudited domains remain None.
- Combined score is the average of audited domain scores, capped at 49.0 if any
  Critical finding is present so critical issues can never be masked by high averages.
"""

from collections.abc import Iterable

from mcp_auditor.core.enums import AuditCategory, Confidence, EngineStatus, FindingStatus, Severity
from mcp_auditor.core.models import DomainScores, EngineExecutionRecord, FindingCreate

SEVERITY_PENALTY: dict[Severity, float] = {
    Severity.CRITICAL: 30.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 7.0,
    Severity.LOW: 2.5,
    Severity.INFORMATIONAL: 0.0,
}

CONFIDENCE_MULTIPLIER: dict[Confidence, float] = {
    Confidence.CONFIRMED: 1.0,
    Confidence.HIGH: 0.9,
    Confidence.MEDIUM: 0.7,
    Confidence.LOW: 0.4,
}

CATEGORY_TO_DOMAIN: dict[AuditCategory, str] = {
    AuditCategory.MCP_SECURITY: "mcp_infrastructure",
    AuditCategory.CODE_SECURITY: "application_code",
    AuditCategory.DEPENDENCIES: "application_code",
    AuditCategory.SECRETS: "application_code",
    AuditCategory.INFRASTRUCTURE: "application_code",
    AuditCategory.WEBSITE_SECURITY: "website_security",
    AuditCategory.API_SECURITY: "website_security",
    AuditCategory.PRIVACY: "privacy_compliance",
    AuditCategory.COMPLIANCE: "privacy_compliance",
    AuditCategory.DARK_PATTERNS: "privacy_compliance",
    AuditCategory.ACCESSIBILITY: "accessibility",
    AuditCategory.PERFORMANCE: "performance",
    AuditCategory.SEO: "performance",
    AuditCategory.PRODUCTION_READINESS: "production_readiness",
}


def compute_domain_scores(
    findings: Iterable[FindingCreate],
    audited_domains: set[str] | None = None,
    engines: Iterable[EngineExecutionRecord] | None = None,
) -> DomainScores:
    """Compute deterministic domain and combined scores from findings."""
    penalties: dict[str, float] = {}
    for domain in audited_domains or set():
        penalties[domain] = 0.0

    counts = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 0,
        Severity.MEDIUM: 0,
        Severity.LOW: 0,
        Severity.INFORMATIONAL: 0,
    }

    for f in findings:
        if f.status in (FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE, FindingStatus.EXCLUDED):
            continue
        counts[f.severity] += 1
        domain = CATEGORY_TO_DOMAIN.get(f.category, "application_code")
        penalties.setdefault(domain, 0.0)
        penalty = SEVERITY_PENALTY[f.severity] * CONFIDENCE_MULTIPLIER[f.confidence]
        penalties[domain] += penalty

    domain_values: dict[str, float | None] = {
        "mcp_infrastructure": None,
        "application_code": None,
        "website_security": None,
        "privacy_compliance": None,
        "accessibility": None,
        "performance": None,
        "production_readiness": None,
    }
    for domain, total_penalty in penalties.items():
        if domain in domain_values:
            domain_values[domain] = round(max(0.0, 100.0 - total_penalty), 2)

    active_scores = [v for v in domain_values.values() if v is not None]
    combined: float | None = None
    if active_scores:
        combined = round(sum(active_scores) / len(active_scores), 2)
        if counts[Severity.CRITICAL] > 0 and combined > 49.0:
            combined = 49.0

    engines_list = list(engines or [])
    engines_run = [e.engine_name for e in engines_list if e.status == EngineStatus.COMPLETED]
    engines_unavailable = [
        e.engine_name for e in engines_list if e.status != EngineStatus.COMPLETED
    ]
    if not engines_unavailable:
        score_confidence = "high"
    elif not engines_run or len(engines_unavailable) > len(engines_run):
        score_confidence = "low"
    else:
        score_confidence = "medium"

    return DomainScores(
        mcp_infrastructure=domain_values["mcp_infrastructure"],
        application_code=domain_values["application_code"],
        website_security=domain_values["website_security"],
        privacy_compliance=domain_values["privacy_compliance"],
        accessibility=domain_values["accessibility"],
        performance=domain_values["performance"],
        production_readiness=domain_values["production_readiness"],
        combined=combined,
        has_critical_findings=counts[Severity.CRITICAL] > 0,
        critical_count=counts[Severity.CRITICAL],
        high_count=counts[Severity.HIGH],
        medium_count=counts[Severity.MEDIUM],
        low_count=counts[Severity.LOW],
        info_count=counts[Severity.INFORMATIONAL],
        engines_run=engines_run,
        engines_unavailable=engines_unavailable,
        score_confidence=score_confidence,
    )
