"""Module 8: Accessibility & Quality Auditor (WCAG 2.2 AA baseline + manual AT notice)."""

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


class _A11yHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.html_lang: str | None = None
        self.has_title = False
        self.has_viewport = False
        self.images_missing_alt: list[str] = []
        self.headings: list[int] = []
        self.labels_for: set[str] = set()
        self.unlabeled_inputs: list[str] = []
        self.empty_links: list[str] = []
        self._in_title = False
        self._title_text: list[str] = []
        self._in_link = False
        self._link_href = ""
        self._link_has_aria = False
        self._link_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "html":
            self.html_lang = attr_map.get("lang")
        elif t == "title":
            self._in_title = True
        elif t == "meta" and attr_map.get("name", "").lower() == "viewport":
            self.has_viewport = True
        elif t == "img":
            if "alt" not in attr_map:
                self.images_missing_alt.append(attr_map.get("src", "(no src)"))
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.headings.append(int(t[1]))
        elif t == "label" and attr_map.get("for"):
            self.labels_for.add(attr_map["for"])
        elif t in ("input", "select", "textarea"):
            itype = attr_map.get("type", "text").lower()
            if itype not in ("hidden", "submit", "button", "reset"):
                iid = attr_map.get("id", "")
                has_aria = bool(attr_map.get("aria-label") or attr_map.get("aria-labelledby"))
                if not has_aria and (not iid or iid not in self.labels_for):
                    self.unlabeled_inputs.append(attr_map.get("name") or iid or t)
        elif t == "a":
            self._in_link = True
            self._link_href = attr_map.get("href", "")
            self._link_has_aria = bool(attr_map.get("aria-label") or attr_map.get("title"))
            self._link_text = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_text.append(data)
        if self._in_link:
            self._link_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
            if "".join(self._title_text).strip():
                self.has_title = True
        elif t == "a" and self._in_link:
            if not self._link_has_aria and not "".join(self._link_text).strip():
                self.empty_links.append(self._link_href or "(no href)")
            self._in_link = False


def analyze_accessibility_html(url: str, html_body: str) -> tuple[list[FindingCreate], int, int]:
    """Run automated WCAG 2.2 AA HTML checks."""
    parser = _A11yHTMLParser()
    parser.feed(html_body)
    findings: list[FindingCreate] = []
    passed = 0
    failed = 0

    if not parser.html_lang:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="A11Y-WCAG-001",
                title="Missing 'lang' attribute on <html> element",
                description="Screen readers rely on <html lang='...'> to select the correct pronunciation profile (WCAG 3.1.1).",
                category=AuditCategory.ACCESSIBILITY,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                standard="WCAG 2.2 AA (3.1.1)",
                engine_name="mcp-auditor-accessibility",
                evidence=[EvidenceItem(evidence_type="dom", content_redacted="<html> without lang", location=url)],
                suggested_fix="Add a valid BCP 47 language tag, e.g. <html lang='en'>.",
            )
        )
    else:
        passed += 1

    if not parser.has_title:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="A11Y-WCAG-002",
                title="Missing or empty <title> element",
                description="Pages must have a descriptive <title> for assistive technologies and browser tabs (WCAG 2.4.2).",
                category=AuditCategory.ACCESSIBILITY,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                standard="WCAG 2.2 AA (2.4.2)",
                engine_name="mcp-auditor-accessibility",
                evidence=[EvidenceItem(evidence_type="dom", content_redacted="<title> missing or empty", location=url)],
                suggested_fix="Provide a unique, descriptive <title> in <head>.",
            )
        )
    else:
        passed += 1

    if parser.images_missing_alt:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="A11Y-WCAG-003",
                title=f"{len(parser.images_missing_alt)} image(s) missing 'alt' attribute",
                description="Non-text content must have text alternatives (WCAG 1.1.1).",
                category=AuditCategory.ACCESSIBILITY,
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                standard="WCAG 2.2 AA (1.1.1)",
                engine_name="mcp-auditor-accessibility",
                evidence=[EvidenceItem(evidence_type="dom_element", content_redacted=f"img src={parser.images_missing_alt[0]}", location=url)],
                suggested_fix="Add descriptive alt='...' text, or alt='' for purely decorative images.",
            )
        )
    else:
        passed += 1

    # Heading hierarchy skip check
    for i in range(1, len(parser.headings)):
        if parser.headings[i] - parser.headings[i - 1] > 1:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="A11Y-WCAG-004",
                    title=f"Skipped heading level (h{parser.headings[i - 1]} -> h{parser.headings[i]})",
                    description="Heading levels should descend sequentially without skipping levels for screen reader navigation.",
                    category=AuditCategory.ACCESSIBILITY,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    standard="WCAG 2.2 AA (1.3.1)",
                    engine_name="mcp-auditor-accessibility",
                    evidence=[EvidenceItem(evidence_type="dom", content_redacted=f"Headings sequence: {parser.headings}", location=url)],
                    suggested_fix="Use sequential heading levels (h1 -> h2 -> h3).",
                )
            )
            break

    if parser.unlabeled_inputs:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="A11Y-WCAG-005",
                title=f"{len(parser.unlabeled_inputs)} form control(s) lack accessible labels",
                description="Form inputs must have an associated <label for='...'> or aria-label (WCAG 1.3.1 / 4.1.2).",
                category=AuditCategory.ACCESSIBILITY,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                standard="WCAG 2.2 AA (4.1.2)",
                engine_name="mcp-auditor-accessibility",
                evidence=[EvidenceItem(evidence_type="dom_element", content_redacted=f"Unlabeled: {parser.unlabeled_inputs[:5]}", location=url)],
                suggested_fix="Associate a <label for='id'> or add aria-label to each form input.",
            )
        )
    else:
        passed += 1

    if parser.empty_links:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="A11Y-WCAG-006",
                title=f"{len(parser.empty_links)} link(s) have no discernible text",
                description="Links without text or aria-label cannot be understood by screen reader users (WCAG 2.4.4).",
                category=AuditCategory.ACCESSIBILITY,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                standard="WCAG 2.2 AA (2.4.4)",
                engine_name="mcp-auditor-accessibility",
                evidence=[EvidenceItem(evidence_type="dom_element", content_redacted=f"Empty link href={parser.empty_links[0]}", location=url)],
                suggested_fix="Add visible link text or an aria-label attribute.",
            )
        )
    else:
        passed += 1

    if not parser.has_viewport:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="A11Y-WCAG-007",
                title="Missing responsive viewport meta tag",
                description="Missing <meta name='viewport'> can impair mobile usability and zoom.",
                category=AuditCategory.ACCESSIBILITY,
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                standard="WCAG 2.2 AA (1.4.4)",
                engine_name="mcp-auditor-accessibility",
                evidence=[EvidenceItem(evidence_type="dom", content_redacted="No viewport meta tag", location=url)],
                suggested_fix="Add <meta name='viewport' content='width=device-width, initial-scale=1'>.",
                references=[ReferenceItem(ref_type="URL", ref_value="WCAG 2.2", url="https://www.w3.org/TR/WCAG22/")],
            )
        )

    return findings, passed, failed


def run_accessibility_audit(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
    timeout_seconds: int = 15,
) -> tuple[ScannerOutput, dict[str, Any]]:
    """Fetch an authorized URL and run WCAG 2.2 AA baseline HTML checks."""
    safe_url = validate_target_url(url, authorized=authorized, allow_local=allow_local)
    start = time.monotonic()
    with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as client:
        resp = client.get(safe_url)
    findings, passed, failed = analyze_accessibility_html(str(resp.url), resp.text[:500_000])
    duration_ms = int((time.monotonic() - start) * 1000)
    output = ScannerOutput(
        engine=EngineExecutionRecord(
            engine_name="mcp-auditor-accessibility",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            duration_ms=duration_ms,
        ),
        findings=findings,
        checks_passed=passed,
        checks_failed=failed,
    )
    meta = {
        "wcag_target": "WCAG 2.2 AA",
        "manual_testing_required": [
            "Keyboard-only navigation & focus order",
            "Color contrast ratios on rendered CSS",
            "Screen reader (NVDA/VoiceOver) verification",
        ],
    }
    return output, meta
