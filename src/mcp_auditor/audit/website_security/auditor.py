"""Module 4: Authorized Website & HTTP Security Auditor (passive, rate-limited, SSRF-guarded)."""

import re
import time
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
from mcp_auditor.security.redaction import redact_text
from mcp_auditor.security.url_guard import safe_http_get, validate_target_url

_REQUIRED_HEADERS: list[tuple[str, str, str, Severity, str]] = [
    (
        "content-security-policy",
        "WEB-HDR-001",
        "Missing Content-Security-Policy (CSP) header",
        Severity.MEDIUM,
        "Configure a strict Content-Security-Policy header to mitigate XSS and data injection.",
    ),
    (
        "x-content-type-options",
        "WEB-HDR-002",
        "Missing X-Content-Type-Options header",
        Severity.LOW,
        "Set 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
    ),
    (
        "referrer-policy",
        "WEB-HDR-003",
        "Missing Referrer-Policy header",
        Severity.LOW,
        "Set 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
    ),
    (
        "permissions-policy",
        "WEB-HDR-004",
        "Missing Permissions-Policy header",
        Severity.LOW,
        "Set a Permissions-Policy header to restrict sensitive browser features.",
    ),
]

_EXPOSED_PATHS: list[tuple[str, str, str, Severity]] = [
    ("/.env", "WEB-EXP-001", "Publicly accessible .env file", Severity.CRITICAL),
    ("/.git/HEAD", "WEB-EXP-002", "Publicly accessible .git repository metadata", Severity.HIGH),
]


def inspect_http_response(
    url: str,
    headers: httpx.Headers,
    body: str = "",
    status_code: int = 200,
) -> tuple[list[FindingCreate], int, int]:
    """Analyze HTTP response headers, cookies, CORS, and HTML body for security issues."""
    findings: list[FindingCreate] = []
    passed = 0
    failed = 0
    parsed = urlparse(url)
    is_https = parsed.scheme == "https"
    lower_headers = {k.lower(): v for k, v in headers.items()}

    # 1. HTTPS & HSTS
    if not is_https and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="WEB-TLS-001",
                title="Website served over unencrypted HTTP",
                description="Target URL uses plaintext http:// instead of https://.",
                category=AuditCategory.WEBSITE_SECURITY,
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                engine_name="mcp-auditor-website",
                evidence=[EvidenceItem(evidence_type="url", content_redacted=url, location=url)],
                suggested_fix="Enforce HTTPS with TLS 1.2+ and redirect all HTTP traffic to HTTPS.",
                references=[ReferenceItem(ref_type="CWE", ref_value="CWE-319")],
            )
        )
    elif is_https:
        if "strict-transport-security" not in lower_headers:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="WEB-HDR-005",
                    title="Missing Strict-Transport-Security (HSTS) header",
                    description="HTTPS response does not include HSTS to prevent protocol downgrade attacks.",
                    category=AuditCategory.WEBSITE_SECURITY,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-website",
                    evidence=[EvidenceItem(evidence_type="http_header", content_redacted="Strict-Transport-Security absent", location=url)],
                    suggested_fix="Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                )
            )
        else:
            passed += 1

    # 2. Standard security headers
    for hdr_name, rule_id, title, sev, fix in _REQUIRED_HEADERS:
        if hdr_name not in lower_headers:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id=rule_id,
                    title=title,
                    description=f"HTTP response from {url} is missing the '{hdr_name}' security header.",
                    category=AuditCategory.WEBSITE_SECURITY,
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-website",
                    evidence=[EvidenceItem(evidence_type="http_header", content_redacted=f"Missing {hdr_name}", location=url)],
                    suggested_fix=fix,
                )
            )
        else:
            passed += 1

    # Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
    csp_val = lower_headers.get("content-security-policy", "")
    if "x-frame-options" not in lower_headers and "frame-ancestors" not in csp_val.lower():
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="WEB-HDR-006",
                title="Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
                description="Neither X-Frame-Options nor CSP frame-ancestors is configured.",
                category=AuditCategory.WEBSITE_SECURITY,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                engine_name="mcp-auditor-website",
                evidence=[EvidenceItem(evidence_type="http_header", content_redacted="No frame restriction header", location=url)],
                suggested_fix="Set 'X-Frame-Options: DENY' or CSP 'frame-ancestors 'none''.",
                references=[ReferenceItem(ref_type="CWE", ref_value="CWE-1021")],
            )
        )
    else:
        passed += 1

    # 3. Server / Technology disclosure
    for leak_hdr in ("x-powered-by", "server"):
        if leak_hdr in lower_headers and any(ch.isdigit() for ch in lower_headers[leak_hdr]):
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="WEB-INFO-001",
                    title=f"Server technology version disclosed in '{leak_hdr}' header",
                    description="Exposing exact server/framework versions helps attackers target known CVEs.",
                    category=AuditCategory.WEBSITE_SECURITY,
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-website",
                    evidence=[
                        EvidenceItem(
                            evidence_type="http_header",
                            content_redacted=f"{leak_hdr}: {lower_headers[leak_hdr]}",
                            location=url,
                        )
                    ],
                    suggested_fix=f"Remove or suppress the '{leak_hdr}' header in production.",
                )
            )

    # 4. Cookie attributes
    set_cookies = headers.get_list("set-cookie") if hasattr(headers, "get_list") else []
    for cookie in set_cookies:
        cookie_lower = cookie.lower()
        cookie_name = cookie.split("=", 1)[0].strip()
        missing_attrs: list[str] = []
        if "httponly" not in cookie_lower:
            missing_attrs.append("HttpOnly")
        if is_https and "secure" not in cookie_lower:
            missing_attrs.append("Secure")
        if "samesite" not in cookie_lower:
            missing_attrs.append("SameSite")
        if missing_attrs:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="WEB-COOKIE-001",
                    title=f"Cookie '{cookie_name}' missing security attributes: {', '.join(missing_attrs)}",
                    description="Session or application cookies without HttpOnly/Secure/SameSite are vulnerable to theft or CSRF.",
                    category=AuditCategory.WEBSITE_SECURITY,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-website",
                    evidence=[
                        EvidenceItem(
                            evidence_type="http_header",
                            content_redacted=f"Set-Cookie: {cookie_name}=[REDACTED]; missing={missing_attrs}",
                            location=url,
                        )
                    ],
                    suggested_fix=f"Add {', '.join(missing_attrs)} attributes to cookie '{cookie_name}'.",
                    references=[ReferenceItem(ref_type="CWE", ref_value="CWE-614")],
                )
            )
        else:
            passed += 1

    # 5. CORS misconfiguration
    acao = lower_headers.get("access-control-allow-origin", "")
    acac = lower_headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" or (acao == "https://untrusted.example" and acac == "true"):
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="WEB-CORS-001",
                title="Permissive CORS Access-Control-Allow-Origin configuration",
                description=(
                    f"Server returned Access-Control-Allow-Origin: {acao} "
                    f"(Allow-Credentials: {acac or 'false'})."
                ),
                category=AuditCategory.API_SECURITY,
                severity=Severity.HIGH if acac == "true" else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                engine_name="mcp-auditor-website",
                evidence=[
                    EvidenceItem(
                        evidence_type="http_header",
                        content_redacted=f"Access-Control-Allow-Origin: {acao}",
                        location=url,
                    )
                ],
                suggested_fix="Restrict Access-Control-Allow-Origin to an explicit allow-list of trusted origins.",
                references=[ReferenceItem(ref_type="CWE", ref_value="CWE-942")],
            )
        )

    # 6. Mixed content & source map indicators in HTML
    if is_https and body:
        mixed = re.findall(r'(?i)(?:src|href)=["\'](http://[^"\']+)["\']', body)
        if mixed:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="WEB-MIXED-001",
                    title="Mixed content: HTTPS page references insecure http:// resources",
                    description=f"Found {len(mixed)} http:// asset references on an HTTPS page.",
                    category=AuditCategory.WEBSITE_SECURITY,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    engine_name="mcp-auditor-website",
                    evidence=[
                        EvidenceItem(
                            evidence_type="html_attribute",
                            content_redacted=mixed[0][:200],
                            location=url,
                        )
                    ],
                    suggested_fix="Serve all subresources over HTTPS.",
                )
            )

    if body and "sourceMappingURL=" in body:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="WEB-MAP-001",
                title="Source map reference detected in public response",
                description="Exposed source maps can reveal original frontend source code and internal comments.",
                category=AuditCategory.WEBSITE_SECURITY,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                status=FindingStatus.SUSPECTED,
                engine_name="mcp-auditor-website",
                evidence=[EvidenceItem(evidence_type="body_pattern", content_redacted="sourceMappingURL= found", location=url)],
                suggested_fix="Disable public source map generation or restrict .map access in production.",
            )
        )

    return findings, passed, failed


def run_website_security_audit(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
    check_exposed_paths: bool = True,
    timeout_seconds: int = 15,
) -> tuple[ScannerOutput, dict[str, Any]]:
    """Run passive, rate-limited HTTP security checks against an authorized target URL."""
    safe_url = validate_target_url(url, authorized=authorized, allow_local=allow_local)
    start = time.monotonic()
    findings: list[FindingCreate] = []
    passed = 0
    failed = 0

    with httpx.Client(
        timeout=timeout_seconds,
        follow_redirects=False,
        headers={"User-Agent": "MCP-Auditor/0.1.0 (Passive Security Check)"},
    ) as client:
        final_url, resp = safe_http_get(
            safe_url,
            authorized=authorized,
            allow_local=allow_local,
            timeout_seconds=timeout_seconds,
            headers={"Origin": "https://untrusted.example"},
            client=client,
        )
        f_list, p, fl = inspect_http_response(
            final_url,
            resp.headers,
            body=resp.text[:500_000],
            status_code=resp.status_code,
        )
        findings.extend(f_list)
        passed += p
        failed += fl

        if check_exposed_paths:
            base = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"
            for rel_path, rule_id, title, sev in _EXPOSED_PATHS:
                probe_url = urljoin(base, rel_path)
                try:
                    _, probe = safe_http_get(
                        probe_url,
                        authorized=authorized,
                        allow_local=allow_local,
                        timeout_seconds=timeout_seconds,
                        client=client,
                    )
                    text_lower = probe.text.lower()
                    is_exposed = False
                    if probe.status_code == 200 and probe.text.strip():
                        if rel_path == "/.env" and ("=" in probe.text and "<html" not in text_lower):
                            is_exposed = True
                        elif rel_path == "/.git/HEAD" and "ref:" in text_lower:
                            is_exposed = True
                    if is_exposed:
                        failed += 1
                        findings.append(
                            FindingCreate(
                                rule_id=rule_id,
                                title=title,
                                description=f"Passive probe to {probe_url} returned HTTP 200 with sensitive content.",
                                category=AuditCategory.WEBSITE_SECURITY,
                                severity=sev,
                                confidence=Confidence.CONFIRMED,
                                status=FindingStatus.CONFIRMED,
                                engine_name="mcp-auditor-website",
                                evidence=[
                                    EvidenceItem(
                                        evidence_type="http_response",
                                        content_redacted=redact_text(probe.text[:150]),
                                        location=probe_url,
                                    )
                                ],
                                suggested_fix=f"Block public web server access to '{rel_path}' and rotate any exposed secrets.",
                                references=[ReferenceItem(ref_type="CWE", ref_value="CWE-538")],
                            )
                        )
                    else:
                        passed += 1
                except httpx.HTTPError:
                    continue

    duration_ms = int((time.monotonic() - start) * 1000)
    output = ScannerOutput(
        engine=EngineExecutionRecord(
            engine_name="mcp-auditor-website",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            duration_ms=duration_ms,
        ),
        findings=findings,
        checks_passed=passed,
        checks_failed=failed,
    )
    meta = {
        "final_url": final_url,
        "status_code": resp.status_code,
        "limitations": [
            "URL-only passive HTTP audit cannot inspect backend source code, database configs, "
            "server-side authentication logic, or unlinked internal routes."
        ],
    }
    return output, meta
