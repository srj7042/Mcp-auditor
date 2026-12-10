"""Module 7: Dark Pattern & Deceptive Interface Auditor."""

import re
import time

import httpx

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
from mcp_auditor.scanners.base import ScannerOutput
from mcp_auditor.security.url_guard import validate_target_url

DARK_PATTERN_RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    (
        "DP-SHAME-001",
        "Potential confirm-shaming language",
        re.compile(r"(?i)(no thanks,?\s*i\s*(hate|don't want|prefer paying)|i\s+don't\s+want\s+to\s+save)"),
        "Guilt-inducing opt-out phrasing can manipulate users into unwanted choices.",
        "Use neutral decline wording such as 'No, thanks' or 'Continue without offer'.",
    ),
    (
        "DP-URGENCY-001",
        "Potential false urgency / scarcity claim",
        re.compile(r"(?i)(only\s+\d+\s+left\s+in\s+stock|offer\s+expires\s+in\s+\d|hurry!\s*\d+\s+people\s+viewing)"),
        "Scarcity or countdown urgency claims may constitute a dark pattern if not backed by real inventory/time limits.",
        "Display only verifiable, real-time inventory or genuine promotion end dates.",
    ),
    (
        "DP-DRIP-001",
        "Potential drip pricing / late fee disclosure indicator",
        re.compile(r"(?i)(convenience\s+fee|platform\s+fee|handling\s+charge).{0,60}(added\s+at\s+checkout|extra)"),
        "Revealing mandatory fees only late in the checkout flow can mislead users about total price.",
        "Show total price including mandatory fees upfront on product/pricing pages.",
    ),
    (
        "DP-PRESEL-001",
        "Potential pre-selected optional add-on or subscription",
        re.compile(
            r"<input[^>]+(?:insurance|protection|donation|warranty|auto-?renew)[^>]+checked[^>]*>"
            r"|<input[^>]+type=[\"']checkbox[\"'][^>]*checked[^>]*>[^<]{0,120}(?:insurance|protection|donation|warranty|auto-?renew)",
            re.IGNORECASE | re.DOTALL,
        ),
        "Pre-ticking optional paid add-ons or auto-renewals forces users to opt out.",
        "Leave optional add-ons unchecked by default and require affirmative user selection.",
    ),
]


def analyze_dark_patterns_html(url: str, html_body: str) -> tuple[list[FindingCreate], int, int]:
    """Inspect HTML content for potential dark pattern indicators (always SUSPECTED + manual review)."""
    findings: list[FindingCreate] = []
    passed = 0
    failed = 0

    for rule_id, title, pattern, explanation, alternative in DARK_PATTERN_RULES:
        match = pattern.search(html_body)
        if match:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id=rule_id,
                    title=title,
                    description=f"{explanation} Requires human review before classifying as a violation.",
                    category=AuditCategory.DARK_PATTERNS,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.SUSPECTED,
                    manual_review_required=True,
                    engine_name="mcp-auditor-dark-patterns",
                    evidence=[
                        EvidenceItem(
                            evidence_type="dom_excerpt",
                            content_redacted=match.group(0).strip()[:200],
                            location=url,
                        )
                    ],
                    suggested_fix=alternative,
                    references=[
                        ReferenceItem(
                            ref_type="GUIDELINE",
                            ref_value="CCPA Guidelines for Prevention and Regulation of Dark Patterns, 2023",
                        )
                    ],
                )
            )
        else:
            passed += 1

    return findings, passed, failed


def run_dark_pattern_audit(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
    timeout_seconds: int = 15,
) -> ScannerOutput:
    """Fetch an authorized URL and check for dark pattern indicators."""
    safe_url = validate_target_url(url, authorized=authorized, allow_local=allow_local)
    start = time.monotonic()
    with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as client:
        resp = client.get(safe_url)
    findings, passed, failed = analyze_dark_patterns_html(str(resp.url), resp.text[:500_000])
    duration_ms = int((time.monotonic() - start) * 1000)
    return ScannerOutput(
        engine=EngineExecutionRecord(
            engine_name="mcp-auditor-dark-patterns",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            duration_ms=duration_ms,
        ),
        findings=findings,
        checks_passed=passed,
        checks_failed=failed,
    )
