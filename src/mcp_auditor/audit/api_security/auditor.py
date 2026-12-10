"""Static API (OpenAPI/GraphQL) and Database configuration security auditor."""

import json
import re
import time
from pathlib import Path

from mcp_auditor.core.discovery import is_binary_file, iter_project_files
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
from mcp_auditor.scanners.base import ScannerAdapter, ScannerOutput
from mcp_auditor.security.path_guard import safe_relative_path
from mcp_auditor.security.redaction import redact_text

_DB_CONN_RE = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|mssql)://[^:\s'\"]+:([^@\s'\"]{3,})@[^\s'\"]+"
)


class BuiltinApiAndDbScanner(ScannerAdapter):
    """Static auditor for OpenAPI specs, GraphQL schemas/configs, and database connection security."""

    name = "mcp-auditor-builtin-api-db"

    def is_available(self) -> bool:
        return True

    def get_version(self) -> str | None:
        return "0.1.0"

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        start = time.monotonic()
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0

        for file_path in iter_project_files(target):
            if is_binary_file(file_path):
                continue
            rel = safe_relative_path(file_path, target)
            name = file_path.name.lower()
            suffix = file_path.suffix.lower()

            if name in ("openapi.json", "swagger.json"):
                f_list, p, fl = self._scan_openapi_json(file_path, rel)
                findings.extend(f_list)
                passed += p
                failed += fl
            elif name in ("openapi.yaml", "openapi.yml", "swagger.yaml", "swagger.yml"):
                f_list, p, fl = self._scan_openapi_yaml_text(file_path, rel)
                findings.extend(f_list)
                passed += p
                failed += fl

            if suffix in (".py", ".js", ".ts", ".yml", ".yaml", ".env", ".toml", ".json"):
                f_list, p, fl = self._scan_db_and_graphql_text(file_path, rel)
                findings.extend(f_list)
                passed += p
                failed += fl

        duration_ms = int((time.monotonic() - start) * 1000)
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=self.get_version(),
                status=EngineStatus.COMPLETED,
                duration_ms=duration_ms,
            ),
            findings=findings,
            checks_passed=passed,
            checks_failed=failed,
        )

    def _scan_openapi_json(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            spec = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return findings, passed, failed

        if not isinstance(spec, dict) or ("openapi" not in spec and "swagger" not in spec):
            return findings, passed, failed

        for srv in spec.get("servers", []) or []:
            url = str(srv.get("url", "") or "") if isinstance(srv, dict) else ""
            if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="API-SPEC-001",
                        title="OpenAPI spec declares unencrypted http:// server URL",
                        description="API server URL uses plaintext HTTP instead of HTTPS.",
                        category=AuditCategory.API_SECURITY,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="openapi", content_redacted=url, location=rel)],
                        suggested_fix="Use https:// for all non-local API server URLs.",
                    )
                )

        comps = spec.get("components", {}) if isinstance(spec.get("components"), dict) else {}
        sec_schemes = comps.get("securitySchemes") or spec.get("securityDefinitions")
        if not sec_schemes:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="API-SPEC-002",
                    title="OpenAPI spec defines no securitySchemes",
                    description="No authentication/authorization scheme is declared in the OpenAPI specification.",
                    category=AuditCategory.API_SECURITY,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.SUSPECTED,
                    manual_review_required=True,
                    file_path=rel,
                    engine_name=self.name,
                    evidence=[EvidenceItem(evidence_type="openapi", content_redacted="securitySchemes missing", location=rel)],
                    suggested_fix="Define components.securitySchemes (Bearer/OAuth2/API key) and apply security requirements.",
                )
            )
        else:
            passed += 1

        global_sec = spec.get("security")
        paths = spec.get("paths", {}) if isinstance(spec.get("paths"), dict) else {}
        for api_path, ops in paths.items():
            if not isinstance(ops, dict):
                continue
            for method in ("post", "put", "patch", "delete"):
                op = ops.get(method)
                if not isinstance(op, dict):
                    continue
                op_sec = op.get("security")
                if op_sec == [] or (op_sec is None and not global_sec):
                    failed += 1
                    findings.append(
                        FindingCreate(
                            rule_id="API-SPEC-003",
                            title=f"Mutating endpoint {method.upper()} {api_path} has no security requirement",
                            description="Static OpenAPI analysis shows a state-changing endpoint without declared auth.",
                            category=AuditCategory.API_SECURITY,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            status=FindingStatus.SUSPECTED,
                            manual_review_required=True,
                            file_path=rel,
                            engine_name=self.name,
                            evidence=[EvidenceItem(evidence_type="openapi", content_redacted=f"{method.upper()} {api_path}", location=rel)],
                            suggested_fix="Attach an appropriate security requirement or document intentional public access.",
                        )
                    )
                    break

        return findings, passed, failed

    def _scan_openapi_yaml_text(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return findings, passed, failed
        if "openapi:" not in text and "swagger:" not in text:
            return findings, passed, failed

        if "securitySchemes:" not in text and "securityDefinitions:" not in text:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="API-SPEC-002",
                    title="OpenAPI YAML spec defines no securitySchemes",
                    description="No authentication scheme is declared in the OpenAPI YAML specification.",
                    category=AuditCategory.API_SECURITY,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.SUSPECTED,
                    manual_review_required=True,
                    file_path=rel,
                    engine_name=self.name,
                    evidence=[EvidenceItem(evidence_type="openapi", content_redacted="securitySchemes missing", location=rel)],
                    suggested_fix="Define components.securitySchemes and apply security requirements.",
                )
            )
        else:
            passed += 1
        return findings, passed, failed

    def _scan_db_and_graphql_text(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            if path.stat().st_size > 1_000_000:
                return findings, passed, failed
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings, passed, failed

        for idx, raw in enumerate(lines, start=1):
            m = _DB_CONN_RE.search(raw)
            if m and not m.group(1).startswith(("${", "<", "YOUR_")):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="DB-CONN-001",
                        title="Hardcoded database credentials in connection string",
                        description="Database URI embeds a literal password in repository files.",
                        category=AuditCategory.SECRETS,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[
                            EvidenceItem(
                                evidence_type="db_uri",
                                content_redacted=redact_text(raw.strip())[:200],
                                location=f"{rel}:{idx}",
                            )
                        ],
                        suggested_fix="Move database credentials to environment variables or a secret manager.",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-798")],
                    )
                )
            if re.search(r"(?i)(sslmode\s*=\s*disable|ssl\s*=\s*false)", raw):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="DB-SSL-001",
                        title="Database TLS/SSL verification disabled",
                        description="Disabling TLS for database connections exposes queries and credentials in transit.",
                        category=AuditCategory.CODE_SECURITY,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="config", content_redacted=redact_text(raw.strip())[:200], location=f"{rel}:{idx}")],
                        suggested_fix="Require TLS (e.g. sslmode=require or verify-full).",
                    )
                )
            if re.search(r"(?i)(introspection\s*:\s*true|graphiql\s*=\s*True)", raw):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="API-GQL-001",
                        title="GraphQL introspection or GraphiQL enabled",
                        description="Leaving GraphQL introspection/GraphiQL enabled in production exposes the full API schema.",
                        category=AuditCategory.API_SECURITY,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        manual_review_required=True,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="graphql", content_redacted=raw.strip()[:200], location=f"{rel}:{idx}")],
                        suggested_fix="Disable introspection and GraphiQL in production environments.",
                    )
                )

        return findings, passed, failed
