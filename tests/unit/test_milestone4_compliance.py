"""Tests for Milestone 4: Privacy, Indian Legal & Razorpay Compliance, and Dark Pattern Auditors."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.audit.compliance.india_auditor import INDIA_COMPLIANCE_RULES
from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.core.enums import FindingStatus
from mcp_auditor.server.app import create_server


def _extract_json(result: Any) -> dict[str, Any]:
    if hasattr(result, "structuredContent") and isinstance(result.structuredContent, dict):
        return result.structuredContent
    if hasattr(result, "content") and result.content:
        return json.loads(result.content[0].text)
    raise AssertionError(f"Unexpected tool result: {result}")


class _ComplianceTestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/about":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>About Us</h1><p>Example Company</p></body></html>")
            return
        if self.path != "/":
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            b"""<html>
            <head><script src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script></head>
            <body>
              <a href="/about">About Us</a>
              <p>Hurry! 12 people viewing! Only 1 left in stock!</p>
              <form action="/signup">
                <input type="email" name="email" />
                <input type="text" name="aadhaar" />
                <input type="checkbox" name="marketing_consent" checked />
                <input type="checkbox" name="protection_insurance" checked />
                <button>Submit</button>
              </form>
              <a href="#">No thanks, I hate saving money</a>
            </body></html>"""
        )

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def test_india_compliance_rules_have_required_metadata() -> None:
    for rule in INDIA_COMPLIANCE_RULES:
        assert rule.rule_id
        assert rule.jurisdiction == "IN"
        assert rule.applicable_entity_type
        assert rule.source_url.startswith("https://")
        assert rule.last_reviewed_date
        assert rule.applicability_conditions


@pytest.mark.asyncio
async def test_milestone4_privacy_india_compliance_and_dark_patterns(tmp_path: Path) -> None:
    httpd = HTTPServer(("127.0.0.1", 0), _ComplianceTestHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        url = f"http://127.0.0.1:{port}/"
        server = create_server(AuditorConfig(data_dir=tmp_path / "db", allowed_urls=[url]))

        # 1. Privacy audit
        priv_res = _extract_json(
            await server.call_tool(
                "audit_website_privacy",
                {"url": url, "authorized": True, "allow_local": True, "jurisdiction": "india_dpdp"},
            )
        )
        priv_rules = {f["rule_id"] for f in priv_res["findings"]}
        assert {"PRIV-001", "PRIV-002", "PRIV-003", "PRIV-004", "PRIV-005"}.issubset(priv_rules)

        # 2. India compliance & Razorpay readiness
        comp_res = _extract_json(
            await server.call_tool(
                "audit_website_compliance",
                {"url": url, "authorized": True, "allow_local": True, "check_razorpay_readiness": True},
            )
        )
        assert "NOT legal advice" in comp_res["disclaimer"]
        checklist = comp_res["razorpay_readiness_checklist"]
        assert "IN-BIZ-001" in checklist and checklist["IN-BIZ-001"].startswith("found")
        assert "IN-DPDP-001" in checklist and "missing" in checklist["IN-DPDP-001"]
        for f in comp_res["findings"]:
            assert f["status"] == FindingStatus.INPUT_REQUIRED.value
            assert f["manual_review_required"] is True

        # 3. Dark pattern audit
        dp_res = _extract_json(
            await server.call_tool(
                "audit_dark_patterns",
                {"url": url, "authorized": True, "allow_local": True},
            )
        )
        dp_rules = {f["rule_id"] for f in dp_res["findings"]}
        assert {"DP-SHAME-001", "DP-URGENCY-001", "DP-PRESEL-001"}.issubset(dp_rules)
        for f in dp_res["findings"]:
            assert f["status"] == FindingStatus.SUSPECTED.value
            assert f["manual_review_required"] is True
    finally:
        httpd.shutdown()
        httpd.server_close()
