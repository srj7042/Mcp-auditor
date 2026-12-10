"""Module 6: Indian Legal, Business Website & Razorpay Readiness Auditor.

Disclaimer: Automated checks produce preliminary compliance indicators only, not legal opinions
or certifications. Every legal finding requires human/legal review. Missing business details
always produce INPUT_REQUIRED findings and are never fabricated.
"""

import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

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
from mcp_auditor.security.url_guard import safe_http_get, validate_target_url


@dataclass(frozen=True)
class IndiaComplianceRule:
    rule_id: str
    title: str
    jurisdiction: str
    applicable_entity_type: str
    source_url: str
    last_reviewed_date: str
    effective_date: str | None
    applicability_conditions: str
    severity: Severity
    keywords: tuple[str, ...]
    candidate_paths: tuple[str, ...]
    razorpay_item: bool = False


INDIA_COMPLIANCE_RULES: list[IndiaComplianceRule] = [
    IndiaComplianceRule(
        rule_id="IN-DPDP-001",
        title="Privacy Policy & DPDP Act 2023 Notice",
        jurisdiction="IN",
        applicable_entity_type="all_commercial_and_data_fiduciaries",
        source_url="https://www.meity.gov.in/writereaddata/files/Digital%20Personal%20Data%20Protection%20Act%202023.pdf",
        last_reviewed_date="2026-12-01",
        effective_date="2023-08-11 (enacted; rules/commencement staged)",
        applicability_conditions="Applies when processing digital personal data in India or offering goods/services to individuals in India.",
        severity=Severity.HIGH,
        keywords=("privacy policy", "privacy-policy", "/privacy"),
        candidate_paths=("/privacy", "/privacy-policy"),
        razorpay_item=True,
    ),
    IndiaComplianceRule(
        rule_id="IN-ITACT-001",
        title="Grievance Officer & Contact Disclosure (IT Act 2000 / SPDI / E-Commerce Rules)",
        jurisdiction="IN",
        applicable_entity_type="ecommerce_and_intermediaries",
        source_url="https://www.meity.gov.in/content/information-technology-act-2000",
        last_reviewed_date="2026-12-01",
        effective_date="2011-04-11 (SPDI Rules)",
        applicability_conditions="Applies to body corporates handling SPDI and e-commerce entities under Consumer Protection (E-Commerce) Rules, 2020.",
        severity=Severity.MEDIUM,
        keywords=("grievance officer", "grievance", "nodal officer"),
        candidate_paths=("/contact", "/contact-us", "/grievance"),
    ),
    IndiaComplianceRule(
        rule_id="IN-ECOM-001",
        title="Terms and Conditions Disclosure",
        jurisdiction="IN",
        applicable_entity_type="ecommerce_and_saas",
        source_url="https://consumeraffairs.nic.in/sites/default/files/E-commerce%20rules%202020.pdf",
        last_reviewed_date="2026-12-01",
        effective_date="2020-07-23",
        applicability_conditions="Required for commercial websites, SaaS, and payment-gateway onboarding.",
        severity=Severity.MEDIUM,
        keywords=("terms and conditions", "terms of service", "terms of use", "/terms"),
        candidate_paths=("/terms", "/terms-and-conditions", "/tos"),
        razorpay_item=True,
    ),
    IndiaComplianceRule(
        rule_id="IN-ECOM-002",
        title="Refund and Cancellation Policy Disclosure",
        jurisdiction="IN",
        applicable_entity_type="ecommerce_and_paid_services",
        source_url="https://consumeraffairs.nic.in/sites/default/files/E-commerce%20rules%202020.pdf",
        last_reviewed_date="2026-12-01",
        effective_date="2020-07-23",
        applicability_conditions="Applies to websites accepting online payments or selling goods/services.",
        severity=Severity.MEDIUM,
        keywords=("refund", "cancellation", "return policy"),
        candidate_paths=("/refund", "/refund-policy", "/cancellation-policy"),
        razorpay_item=True,
    ),
    IndiaComplianceRule(
        rule_id="IN-BIZ-001",
        title="About Us & Legal Business Identity Disclosure",
        jurisdiction="IN",
        applicable_entity_type="commercial_website",
        source_url="https://consumeraffairs.nic.in/sites/default/files/E-commerce%20rules%202020.pdf",
        last_reviewed_date="2026-12-01",
        effective_date="2020-07-23",
        applicability_conditions="E-commerce entities must display legal name, geographic address, and customer care details.",
        severity=Severity.MEDIUM,
        keywords=("about us", "/about"),
        candidate_paths=("/about", "/about-us"),
        razorpay_item=True,
    ),
    IndiaComplianceRule(
        rule_id="IN-BIZ-002",
        title="Contact Us & Customer Support Disclosure",
        jurisdiction="IN",
        applicable_entity_type="commercial_website",
        source_url="https://consumeraffairs.nic.in/sites/default/files/E-commerce%20rules%202020.pdf",
        last_reviewed_date="2026-12-01",
        effective_date="2020-07-23",
        applicability_conditions="Applies to commercial websites and payment-gateway onboarding.",
        severity=Severity.MEDIUM,
        keywords=("contact us", "/contact"),
        candidate_paths=("/contact", "/contact-us"),
        razorpay_item=True,
    ),
    IndiaComplianceRule(
        rule_id="IN-BIZ-003",
        title="Pricing Transparency Disclosure",
        jurisdiction="IN",
        applicable_entity_type="ecommerce_and_paid_services",
        source_url="https://consumeraffairs.nic.in/sites/default/files/E-commerce%20rules%202020.pdf",
        last_reviewed_date="2026-12-01",
        effective_date="2020-07-23",
        applicability_conditions="Applies when offering paid plans, products, or services online.",
        severity=Severity.LOW,
        keywords=("pricing", "/pricing", "plans"),
        candidate_paths=("/pricing", "/plans"),
        razorpay_item=True,
    ),
]


def run_india_compliance_audit(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
    entity_type: str = "ecommerce",
    check_razorpay_readiness: bool = True,
    timeout_seconds: int = 15,
) -> tuple[ScannerOutput, dict[str, Any]]:
    """Run preliminary India legal & Razorpay readiness checks on an authorized website."""
    safe_url = validate_target_url(url, authorized=authorized, allow_local=allow_local)
    start = time.monotonic()
    findings: list[FindingCreate] = []
    passed = 0
    failed = 0
    razorpay_checklist: dict[str, str] = {}

    with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as client:
        final_home_url, home_resp = safe_http_get(
            safe_url, authorized=authorized, allow_local=allow_local, timeout_seconds=timeout_seconds, client=client
        )
        home_lower = home_resp.text.lower()
        base = f"{urlparse(final_home_url).scheme}://{urlparse(final_home_url).netloc}"

        for rule in INDIA_COMPLIANCE_RULES:
            found_in_home = any(kw in home_lower for kw in rule.keywords)
            found_url: str | None = final_home_url if found_in_home else None

            if not found_in_home:
                for cand in rule.candidate_paths:
                    try:
                        probe_url, probe = safe_http_get(
                            urljoin(base, cand),
                            authorized=authorized,
                            allow_local=allow_local,
                            timeout_seconds=timeout_seconds,
                            client=client,
                        )
                        if probe.status_code == 200 and len(probe.text.strip()) > 20 and probe.text != home_resp.text:
                            found_url = probe_url
                            break
                    except httpx.HTTPError:
                        continue

            if found_url:
                passed += 1
                if rule.razorpay_item and check_razorpay_readiness:
                    razorpay_checklist[rule.rule_id] = f"found ({found_url}) - requires manual content verification"
            else:
                failed += 1
                if rule.razorpay_item and check_razorpay_readiness:
                    razorpay_checklist[rule.rule_id] = "missing (input_required)"

                findings.append(
                    FindingCreate(
                        rule_id=rule.rule_id,
                        title=f"Missing or unlinked: {rule.title}",
                        description=(
                            f"Preliminary check did not locate '{rule.title}'. "
                            f"Applicability: {rule.applicability_conditions} "
                            "Do not fabricate business or legal details; owner input is required."
                        ),
                        category=AuditCategory.COMPLIANCE,
                        severity=rule.severity,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.INPUT_REQUIRED,
                        manual_review_required=True,
                        standard=f"IN Legal ({rule.jurisdiction})",
                        engine_name="mcp-auditor-india-compliance",
                        evidence=[
                            EvidenceItem(
                                evidence_type="compliance_probe",
                                content_redacted=(
                                    f"Checked homepage and paths {list(rule.candidate_paths)}; not detected."
                                ),
                                location=final_home_url,
                                metadata={
                                    "rule_id": rule.rule_id,
                                    "jurisdiction": rule.jurisdiction,
                                    "applicable_entity_type": rule.applicable_entity_type,
                                    "source_url": rule.source_url,
                                    "last_reviewed_date": rule.last_reviewed_date,
                                    "effective_date": rule.effective_date,
                                    "applicability_conditions": rule.applicability_conditions,
                                },
                            )
                        ],
                        references=[
                            ReferenceItem(ref_type="STATUTE", ref_value=rule.rule_id, url=rule.source_url)
                        ],
                        suggested_fix=(
                            "Provide accurate business-owned content for this page/disclosure and have legal counsel review it."
                        ),
                    )
                )

    duration_ms = int((time.monotonic() - start) * 1000)
    output = ScannerOutput(
        engine=EngineExecutionRecord(
            engine_name="mcp-auditor-india-compliance",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            duration_ms=duration_ms,
        ),
        findings=findings,
        checks_passed=passed,
        checks_failed=failed,
    )
    meta = {
        "entity_type": entity_type,
        "razorpay_readiness_checklist": razorpay_checklist if check_razorpay_readiness else None,
        "disclaimer": (
            "Readiness checklist, not legal advice: preliminary automated compliance indicators only — "
            "NOT legal advice, certification, or a guarantee of Razorpay/payment-gateway activation."
        ),
    }
    return output, meta
