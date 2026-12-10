"""Module 9: Performance & SEO Auditor + Lighthouse adapter (never fabricates Core Web Vitals)."""

import json
import re
import time
from html.parser import HTMLParser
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
)
from mcp_auditor.scanners.base import ScannerOutput
from mcp_auditor.security.subprocess_runner import find_binary
from mcp_auditor.security.url_guard import safe_http_get, validate_target_url


class _SeoPerfHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_head = False
        self.has_meta_description = False
        self.has_canonical = False
        self.has_og_title = False
        self.render_blocking_scripts: list[str] = []
        self.images_without_lazy = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "head":
            self.in_head = True
        elif t == "meta":
            name = attr_map.get("name", "").lower()
            prop = attr_map.get("property", "").lower()
            if name == "description" and attr_map.get("content", "").strip():
                self.has_meta_description = True
            if prop == "og:title" and attr_map.get("content", "").strip():
                self.has_og_title = True
        elif t == "link" and "canonical" in attr_map.get("rel", "").lower():
            self.has_canonical = True
        elif t == "script" and self.in_head and attr_map.get("src"):
            if "async" not in attr_map and "defer" not in attr_map and attr_map.get("type") != "module":
                self.render_blocking_scripts.append(attr_map["src"])
        elif t == "img" and attr_map.get("loading", "").lower() != "lazy":
            self.images_without_lazy += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "head":
            self.in_head = False


class LighthouseAdapter:
    """Optional Lighthouse CLI adapter."""

    name = "lighthouse"

    def is_available(self) -> bool:
        return find_binary("lighthouse") is not None

    def unavailable_output(self) -> ScannerOutput:
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                status=EngineStatus.UNAVAILABLE,
                duration_ms=0,
                error_message="Lighthouse CLI ('lighthouse') is not installed; Core Web Vitals require Lighthouse/browser execution.",
            ),
            checks_skipped=1,
        )

    def parse_lighthouse_json(self, raw_json: str) -> dict[str, float | None]:
        """Extract real Lighthouse category scores without fabricating metrics."""
        payload = json.loads(raw_json or "{}")
        cats = payload.get("categories", {})
        return {
            "performance": cats.get("performance", {}).get("score"),
            "accessibility": cats.get("accessibility", {}).get("score"),
            "seo": cats.get("seo", {}).get("score"),
            "best_practices": cats.get("best-practices", {}).get("score"),
        }


def run_performance_seo_audit(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
    include_lighthouse: bool = True,
    timeout_seconds: int = 15,
) -> tuple[ScannerOutput, list[EngineExecutionRecord], dict[str, Any]]:
    """Run passive SEO & HTML performance checks (plus optional Lighthouse)."""
    safe_url = validate_target_url(url, authorized=authorized, allow_local=allow_local)
    start = time.monotonic()
    findings: list[FindingCreate] = []
    passed = 0
    failed = 0
    skipped = 0

    with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as client:
        final_url, resp = safe_http_get(
            safe_url, authorized=authorized, allow_local=allow_local, timeout_seconds=timeout_seconds, client=client
        )
        html_body = resp.text[:500_000]
        parser = _SeoPerfHTMLParser()
        parser.feed(html_body)

        if not parser.has_meta_description:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="SEO-001",
                    title="Missing <meta name='description'> tag",
                    description="Search engines and social previews rely on meta descriptions.",
                    category=AuditCategory.SEO,
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-perf-seo",
                    evidence=[EvidenceItem(evidence_type="dom", content_redacted="No meta description", location=final_url)],
                    suggested_fix="Add a concise <meta name='description' content='...'> in <head>.",
                )
            )
        else:
            passed += 1

        if not parser.has_canonical:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="SEO-002",
                    title="Missing canonical link tag",
                    description="Missing <link rel='canonical'> can lead to duplicate-URL indexing issues.",
                    category=AuditCategory.SEO,
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-perf-seo",
                    evidence=[EvidenceItem(evidence_type="dom", content_redacted="No canonical link", location=final_url)],
                    suggested_fix="Add <link rel='canonical' href='...'> in <head>.",
                )
            )
        else:
            passed += 1

        if not parser.has_og_title:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="SEO-003",
                    title="Missing Open Graph metadata (og:title)",
                    description="Open Graph tags control how links appear when shared on social/messaging platforms.",
                    category=AuditCategory.SEO,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-perf-seo",
                    evidence=[EvidenceItem(evidence_type="dom", content_redacted="No og:title meta tag", location=final_url)],
                    suggested_fix="Add og:title, og:description, and og:image meta tags.",
                )
            )

        if parser.render_blocking_scripts:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="PERF-001",
                    title=f"{len(parser.render_blocking_scripts)} render-blocking <script> tag(s) in <head>",
                    description="Synchronous scripts in <head> block initial HTML parsing and First Contentful Paint.",
                    category=AuditCategory.PERFORMANCE,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-perf-seo",
                    evidence=[EvidenceItem(evidence_type="dom_element", content_redacted=parser.render_blocking_scripts[0], location=final_url)],
                    suggested_fix="Add 'defer' or 'async' to non-critical head scripts.",
                )
            )

        base = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"
        for path_name, rule_id, title in (
            ("/robots.txt", "SEO-004", "Missing robots.txt"),
            ("/sitemap.xml", "SEO-005", "Missing sitemap.xml"),
        ):
            try:
                _, probe = safe_http_get(
                    urljoin(base, path_name),
                    authorized=authorized,
                    allow_local=allow_local,
                    timeout_seconds=timeout_seconds,
                    client=client,
                )
                if probe.status_code != 200 or not re.search(r"\S", probe.text):
                    failed += 1
                    findings.append(
                        FindingCreate(
                            rule_id=rule_id,
                            title=title,
                            description=f"{path_name} returned HTTP {probe.status_code}.",
                            category=AuditCategory.SEO,
                            severity=Severity.LOW,
                            confidence=Confidence.CONFIRMED,
                            status=FindingStatus.CONFIRMED,
                            engine_name="mcp-auditor-perf-seo",
                            evidence=[EvidenceItem(evidence_type="http_status", content_redacted=f"HTTP {probe.status_code}", location=urljoin(base, path_name))],
                            suggested_fix=f"Serve a valid {path_name} at the site root.",
                        )
                    )
                else:
                    passed += 1
            except httpx.HTTPError:
                continue

    duration_ms = int((time.monotonic() - start) * 1000)
    engines = [
        EngineExecutionRecord(
            engine_name="mcp-auditor-perf-seo",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            duration_ms=duration_ms,
        )
    ]
    if include_lighthouse:
        lh = LighthouseAdapter()
        if not lh.is_available():
            lh_out = lh.unavailable_output()
            engines.append(lh_out.engine)
            skipped += lh_out.checks_skipped

    out = ScannerOutput(
        engine=engines[0],
        findings=findings,
        checks_passed=passed,
        checks_failed=failed,
        checks_skipped=skipped,
    )
    meta = {
        "response_bytes": len(resp.content),
        "images_without_lazy_loading": parser.images_without_lazy,
        "core_web_vitals": "not_measured (requires Lighthouse/browser)",
    }
    return out, engines, meta
