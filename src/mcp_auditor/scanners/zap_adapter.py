"""OWASP ZAP scanner adapter (passive/authorized mode)."""

import json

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
from mcp_auditor.security.subprocess_runner import find_binary

_ZAP_RISK_MAP = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFORMATIONAL,
}


class OwaspZapAdapter:
    """Modular adapter for OWASP ZAP baseline/JSON output."""

    name = "owasp-zap"

    def is_available(self) -> bool:
        return any(find_binary(b) is not None for b in ("zap-cli", "zaproxy", "zap.sh"))

    def parse_zap_json(self, raw_json: str) -> list[FindingCreate]:
        """Parse OWASP ZAP JSON report into normalized FindingCreate objects."""
        payload = json.loads(raw_json or "{}")
        findings: list[FindingCreate] = []
        for site in payload.get("site", []):
            site_name = str(site.get("@name", ""))
            for alert in site.get("alerts", []):
                risk_code = str(alert.get("riskcode", "1"))
                sev = _ZAP_RISK_MAP.get(risk_code, Severity.LOW)
                plugin_id = str(alert.get("pluginid", "ZAP"))
                cwe_id = alert.get("cweid")
                refs = [ReferenceItem(ref_type="CWE", ref_value=f"CWE-{cwe_id}")] if cwe_id else []
                findings.append(
                    FindingCreate(
                        rule_id=f"ZAP-{plugin_id}",
                        title=str(alert.get("name", alert.get("alert", "ZAP Alert"))),
                        description=str(alert.get("desc", "")),
                        category=AuditCategory.WEBSITE_SECURITY,
                        severity=sev,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        engine_name=self.name,
                        suggested_fix=str(alert.get("solution", "")) or None,
                        evidence=[
                            EvidenceItem(
                                evidence_type="zap_alert",
                                content_redacted=str(alert.get("alert", ""))[:200],
                                location=site_name,
                            )
                        ],
                        references=refs,
                    )
                )
        return findings

    def unavailable_output(self) -> ScannerOutput:
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                status=EngineStatus.UNAVAILABLE,
                duration_ms=0,
                error_message="OWASP ZAP ('zap-cli' / 'zaproxy' / 'zap.sh') is not installed in PATH.",
            ),
            checks_skipped=1,
        )

    def scan_target(self, target_url: str, *, authorized: bool = False, active: bool = False) -> ScannerOutput:
        if not authorized:
            raise PermissionError("Explicit authorization is required for OWASP ZAP scanning.")
        if active:
            raise PermissionError("Active ZAP scanning requires separate explicit approval; passive baseline only.")
        if not self.is_available():
            return self.unavailable_output()
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                status=EngineStatus.NOT_CONFIGURED,
                duration_ms=0,
                error_message="ZAP binary found; configure ZAP daemon/API key to run automated baseline scans.",
            ),
            checks_skipped=1,
        )
