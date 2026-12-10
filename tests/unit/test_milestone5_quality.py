"""Tests for Milestone 5: Accessibility, Performance/SEO, Lighthouse parser, and Production Readiness."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.audit.performance.auditor import LighthouseAdapter
from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.server.app import create_server


def _extract_json(result: Any) -> dict[str, Any]:
    if hasattr(result, "structuredContent") and isinstance(result.structuredContent, dict):
        return result.structuredContent
    if hasattr(result, "content") and result.content:
        return json.loads(result.content[0].text)
    raise AssertionError(f"Unexpected tool result: {result}")


class _QualityTestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/":
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            b"""<html>
            <head><script src="/app.js"></script></head>
            <body>
              <h1>Title</h1>
              <h3>Skipped h2</h3>
              <img src="/logo.png" />
              <form><input type="text" name="email" /></form>
              <a href="/next"></a>
            </body></html>"""
        )

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.mark.asyncio
async def test_milestone5_accessibility_perf_seo_and_prod_readiness(tmp_path: Path) -> None:
    httpd = HTTPServer(("127.0.0.1", 0), _QualityTestHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        url = f"http://127.0.0.1:{port}/"
        server = create_server(AuditorConfig(data_dir=tmp_path / "db", allowed_urls=[url]))

        # 1. Accessibility
        a11y_res = _extract_json(
            await server.call_tool("audit_accessibility", {"url": url, "authorized": True, "allow_local": True})
        )
        a11y_rules = {f["rule_id"] for f in a11y_res["findings"]}
        assert {
            "A11Y-WCAG-001",
            "A11Y-WCAG-002",
            "A11Y-WCAG-003",
            "A11Y-WCAG-004",
            "A11Y-WCAG-005",
            "A11Y-WCAG-006",
            "A11Y-WCAG-007",
        }.issubset(a11y_rules)
        assert a11y_res["wcag_target"] == "WCAG 2.2 AA"
        assert len(a11y_res["manual_testing_required"]) >= 1

        # 2. Performance & SEO
        perf_res = _extract_json(
            await server.call_tool("audit_performance_seo", {"url": url, "authorized": True, "allow_local": True})
        )
        perf_rules = {f["rule_id"] for f in perf_res["findings"]}
        assert {"SEO-001", "SEO-002", "SEO-003", "SEO-004", "SEO-005", "PERF-001"}.issubset(perf_rules)
        assert "not_measured" in perf_res["metrics"]["core_web_vitals"]

        # 3. Production Readiness
        proj = tmp_path / "app_proj"
        proj.mkdir()
        (proj / ".env").write_text("SECRET=123\n")
        (proj / "main.py").write_text("print('hello')\n")

        prod_res = _extract_json(
            await server.call_tool("audit_production_readiness", {"project_path": str(proj)})
        )
        prod_rules = {f["rule_id"] for f in prod_res["findings"]}
        assert {"PROD-001", "PROD-002", "PROD-003", "PROD-004"}.issubset(prod_rules)
        assert "does NOT certify" in prod_res["disclaimer"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_lighthouse_json_parser() -> None:
    sample = json.dumps(
        {
            "categories": {
                "performance": {"score": 0.91},
                "accessibility": {"score": 0.88},
                "seo": {"score": 0.95},
                "best-practices": {"score": 0.83},
            }
        }
    )
    scores = LighthouseAdapter().parse_lighthouse_json(sample)
    assert scores["performance"] == 0.91
    assert scores["seo"] == 0.95
