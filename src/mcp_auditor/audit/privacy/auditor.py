"""Module 5: Privacy & Data Protection Auditor (consent, trackers, forms, jurisdiction packs)."""

import re
import time
from html.parser import HTMLParser
from typing import Any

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

TRACKER_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("Google Analytics / Tag Manager", re.compile(r"(?i)(googletagmanager\.com|google-analytics\.com|gtag\()")),
    ("Meta / Facebook Pixel", re.compile(r"(?i)(connect\.facebook\.net|fbq\()")),
    ("Hotjar", re.compile(r"(?i)static\.hotjar\.com")),
    ("Mixpanel", re.compile(r"(?i)cdn\.mxpnl\.com|mixpanel\.init")),
    ("Segment", re.compile(r"(?i)cdn\.segment\.com|analytics\.load")),
]

SENSITIVE_EXTRA_FIELDS = re.compile(r"(?i)\b(aadhaar|pan_number|ssn|passport|dob|date_of_birth|income)\b")


class _PrivacyHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self.forms: list[dict[str, Any]] = []
        self.prechecked_inputs: list[dict[str, str]] = []
        self.scripts: list[str] = []
        self._current_link_href: str | None = None
        self._current_link_text: list[str] = []
        self._current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "a":
            self._current_link_href = attr_map.get("href", "")
            self._current_link_text = []
        elif t == "form":
            self._current_form = {"action": attr_map.get("action", ""), "inputs": [], "has_notice": False}
        elif t == "input":
            itype = attr_map.get("type", "text").lower()
            iname = attr_map.get("name", "") or attr_map.get("id", "")
            if self._current_form is not None:
                self._current_form["inputs"].append({"type": itype, "name": iname})
            if itype == "checkbox" and "checked" in attr_map:
                self.prechecked_inputs.append({"name": iname, "id": attr_map.get("id", "")})
        elif t == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"])

    def handle_data(self, data: str) -> None:
        if self._current_link_href is not None:
            self._current_link_text.append(data)
        if self._current_form is not None and any(
            kw in data.lower() for kw in ("privacy", "consent", "agree", "terms", "data protection")
        ):
            self._current_form["has_notice"] = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "a" and self._current_link_href is not None:
            self.links.append((self._current_link_href, "".join(self._current_link_text).strip()))
            self._current_link_href = None
            self._current_link_text = []
        elif t == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def analyze_privacy_html(
    url: str,
    html_body: str,
    *,
    jurisdiction: str = "india_dpdp",
) -> tuple[list[FindingCreate], int, int]:
    """Analyze HTML content for privacy policy, consent, trackers, and form data-use notices."""
    parser = _PrivacyHTMLParser()
    parser.feed(html_body)

    findings: list[FindingCreate] = []
    passed = 0
    failed = 0

    # 1. Privacy policy link check
    has_privacy_link = any(
        "privacy" in href.lower() or "privacy" in text.lower()
        for href, text in parser.links
    )
    if not has_privacy_link:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="PRIV-001",
                title="No Privacy Policy link detected on page",
                description="Visitors must be able to access a clear Privacy Policy explaining data collection and use.",
                category=AuditCategory.PRIVACY,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                status=FindingStatus.INPUT_REQUIRED,
                manual_review_required=True,
                engine_name="mcp-auditor-privacy",
                evidence=[EvidenceItem(evidence_type="dom", content_redacted="No <a> matching 'privacy' found", location=url)],
                suggested_fix="Publish an accurate Privacy Policy and link to it clearly in the site footer and forms.",
            )
        )
    else:
        passed += 1

    # 2. Pre-selected consent checkboxes
    for chk in parser.prechecked_inputs:
        name = chk.get("name") or chk.get("id") or "unnamed_checkbox"
        if any(kw in name.lower() for kw in ("consent", "agree", "marketing", "newsletter", "terms", "cookie", "opt")):
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="PRIV-002",
                    title=f"Pre-selected consent checkbox '{name}'",
                    description=(
                        f"Under {jurisdiction}, consent must be free, specific, informed, and unambiguous. "
                        "Pre-ticked consent boxes do not constitute valid affirmative consent."
                    ),
                    category=AuditCategory.PRIVACY,
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-privacy",
                    evidence=[EvidenceItem(evidence_type="dom_element", content_redacted=f"<input type='checkbox' name='{name}' checked>", location=url)],
                    suggested_fix="Remove the 'checked' attribute so users must actively opt in.",
                )
            )

    # 3. Third-party trackers loaded without consent gating
    body_and_scripts = html_body + "\n" + "\n".join(parser.scripts)
    has_consent_banner = any(
        kw in html_body.lower() for kw in ("cookie consent", "accept cookies", "reject all", "cookie-banner", "onetrust", "cookiebot")
    )
    for tracker_name, pattern in TRACKER_SIGNATURES:
        if pattern.search(body_and_scripts):
            if not has_consent_banner:
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="PRIV-003",
                        title=f"Third-party tracker '{tracker_name}' loaded without visible consent control",
                        description=(
                            f"Detected {tracker_name} in initial HTML/scripts without an apparent consent banner or reject/accept controls. "
                            "Verify whether non-essential tracking is gated on consent for the target jurisdiction."
                        ),
                        category=AuditCategory.PRIVACY,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        manual_review_required=True,
                        engine_name="mcp-auditor-privacy",
                        evidence=[EvidenceItem(evidence_type="tracker_script", content_redacted=tracker_name, location=url)],
                        suggested_fix="Gate non-essential analytics/advertising scripts behind explicit user consent where required.",
                        references=[ReferenceItem(ref_type="JURISDICTION", ref_value=jurisdiction)],
                    )
                )
            else:
                passed += 1

    # 4. Forms: data-use notice & excessive fields
    for form in parser.forms:
        if not form["has_notice"]:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="PRIV-004",
                    title="Form lacks visible data-use / privacy notice",
                    description="Data collection forms should inform users how submitted personal data will be used.",
                    category=AuditCategory.PRIVACY,
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.SUSPECTED,
                    manual_review_required=True,
                    engine_name="mcp-auditor-privacy",
                    evidence=[EvidenceItem(evidence_type="form", content_redacted=f"form action='{form['action']}'", location=url)],
                    suggested_fix="Add a concise privacy notice and link to the Privacy Policy near the form submit button.",
                )
            )
        for inp in form["inputs"]:
            if SENSITIVE_EXTRA_FIELDS.search(inp["name"]):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="PRIV-005",
                        title=f"Potentially excessive sensitive field '{inp['name']}' in form",
                        description="Collecting government IDs or DOB requires strict purpose limitation and legal basis.",
                        category=AuditCategory.PRIVACY,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        manual_review_required=True,
                        engine_name="mcp-auditor-privacy",
                        evidence=[EvidenceItem(evidence_type="form_field", content_redacted=f"input name='{inp['name']}'", location=url)],
                        suggested_fix="Remove sensitive fields unless strictly necessary for the stated purpose.",
                    )
                )

    return findings, passed, failed


def run_privacy_audit(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
    jurisdiction: str = "india_dpdp",
    timeout_seconds: int = 15,
) -> ScannerOutput:
    """Fetch an authorized URL and run privacy/consent/tracker checks."""
    safe_url = validate_target_url(url, authorized=authorized, allow_local=allow_local)
    start = time.monotonic()
    with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as client:
        resp = client.get(safe_url)
    findings, passed, failed = analyze_privacy_html(str(resp.url), resp.text[:500_000], jurisdiction=jurisdiction)
    duration_ms = int((time.monotonic() - start) * 1000)
    return ScannerOutput(
        engine=EngineExecutionRecord(
            engine_name="mcp-auditor-privacy",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            duration_ms=duration_ms,
        ),
        findings=findings,
        checks_passed=passed,
        checks_failed=failed,
    )
