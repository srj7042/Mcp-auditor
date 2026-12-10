"""Tests for Milestone 3: Website Security Auditor, SSRF/Auth guards, and OWASP ZAP adapter."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.core.enums import Severity
from mcp_auditor.scanners.zap_adapter import OwaspZapAdapter
from mcp_auditor.server.app import create_server


def _extract_json(result: Any) -> dict[str, Any]:
    if hasattr(result, "structuredContent") and isinstance(result.structuredContent, dict):
        return result.structuredContent
    if hasattr(result, "content") and result.content:
        return json.loads(result.content[0].text)
    raise AssertionError(f"Unexpected tool result: {result}")


class _InsecureTestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"DB_PASSWORD=supersecretpassword123\n")
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "Express 4.18.2")
        self.send_header("Set-Cookie", "session=abc123; Path=/")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(b"<html><body><h1>Demo</h1><!-- //# sourceMappingURL=app.js.map --></body></html>")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.mark.asyncio
async def test_audit_website_local_server_and_auth_guards(tmp_path: Path) -> None:
    httpd = HTTPServer(("127.0.0.1", 0), _InsecureTestHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        url = f"http://127.0.0.1:{port}/"
        server = create_server(AuditorConfig(data_dir=tmp_path / "db", allowed_urls=[url]))

        # 1. Unauthorized must fail
        with pytest.raises(Exception) as exc_auth:
            await server.call_tool("audit_website", {"url": url, "authorized": False, "allow_local": True})
        assert "Explicit authorization" in str(exc_auth.value.__cause__ or exc_auth.value)

        # 2. Localhost without allow_local=True must fail (SSRF guard)
        with pytest.raises(Exception) as exc_ssrf:
            await server.call_tool("audit_website", {"url": url, "authorized": True, "allow_local": False})
        assert "restricted" in str(exc_ssrf.value.__cause__ or exc_ssrf.value)

        # 3. Authorized + allow_local=True succeeds and detects real issues
        res = _extract_json(
            await server.call_tool(
                "audit_website",
                {"url": url, "authorized": True, "allow_local": True, "include_zap": True},
            )
        )
        rule_ids = {f["rule_id"] for f in res["findings"]}
        assert "WEB-HDR-001" in rule_ids  # missing CSP
        assert "WEB-HDR-002" in rule_ids  # missing X-Content-Type-Options
        assert "WEB-HDR-006" in rule_ids  # missing X-Frame-Options
        assert "WEB-COOKIE-001" in rule_ids  # missing HttpOnly/SameSite
        assert "WEB-CORS-001" in rule_ids  # wildcard CORS
        assert "WEB-INFO-001" in rule_ids  # X-Powered-By version
        assert "WEB-EXP-001" in rule_ids  # exposed /.env
        assert "WEB-MAP-001" in rule_ids  # sourceMappingURL
        assert res["scores"]["website_security"] is not None
        assert len(res["limitations"]) >= 1

        # Secret from /.env must be redacted
        for f in res["findings"]:
            for ev in f["evidence"]:
                assert "supersecretpassword123" not in ev["content_redacted"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_zap_json_parser() -> None:
    zap_json = json.dumps(
        {
            "site": [
                {
                    "@name": "https://staging.example.com",
                    "alerts": [
                        {
                            "pluginid": "10038",
                            "name": "Content Security Policy (CSP) Header Not Set",
                            "riskcode": "2",
                            "cweid": "693",
                            "desc": "CSP is not set",
                            "solution": "Configure CSP",
                        }
                    ],
                }
            ]
        }
    )
    findings = OwaspZapAdapter().parse_zap_json(zap_json)
    assert len(findings) == 1
    assert findings[0].rule_id == "ZAP-10038"
    assert findings[0].severity == Severity.MEDIUM
