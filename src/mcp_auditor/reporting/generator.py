"""Report generator supporting JSON, Markdown, HTML, and SARIF 2.1.0."""

import html
import json
from datetime import UTC, datetime
from typing import Any

from mcp_auditor.database.models import ScanRun
from mcp_auditor.security.redaction import redact_text


def _scan_run_to_dict(scan_run: ScanRun) -> dict[str, Any]:
    findings_list = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in scan_run.findings:
        sev = f.severity.lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        findings_list.append(
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "title": redact_text(f.title),
                "description": redact_text(f.description),
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "status": f.status,
                "file_path": f.file_path,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "engine_name": f.engine_name,
                "manual_review_required": f.manual_review_required,
                "suggested_fix": redact_text(f.suggested_fix) if f.suggested_fix else None,
                "evidence": [
                    {
                        "type": ev.evidence_type,
                        "content_redacted": redact_text(ev.content_redacted),
                        "location": ev.location,
                    }
                    for ev in f.evidence_items
                ],
                "references": [
                    {"type": r.ref_type, "value": r.ref_value, "url": r.url}
                    for r in f.references
                ],
            }
        )

    engines_list = [
        {
            "engine_name": e.engine_name,
            "engine_version": e.engine_version,
            "status": e.status,
            "duration_ms": e.duration_ms,
            "error_message": e.error_message,
        }
        for e in scan_run.engines
    ]
    unavailable = [
        e["engine_name"]
        for e in engines_list
        if e["status"] in ("unavailable", "not_configured", "failed", "timed_out", "skipped")
    ]
    partial_banner = (
        f"PARTIAL SCAN: Unavailable/skipped engines ({', '.join(unavailable)}). "
        "This result does not represent complete coverage."
        if (scan_run.status == "partial" or unavailable)
        else None
    )

    has_compliance = scan_run.scan_type == "india_compliance" or any(
        f["category"] == "compliance" for f in findings_list
    )
    compliance_notice = (
        "Readiness checklist, not legal advice: compliance findings are preliminary indicators only."
        if has_compliance
        else None
    )

    snap = scan_run.config_snapshot or {}
    excluded_count = sum(1 for f in findings_list if f["status"] == "excluded")

    return {
        "scan_run_id": scan_run.id,
        "project_name": scan_run.project.name if scan_run.project else "unknown",
        "scan_type": scan_run.scan_type,
        "status": scan_run.status,
        "git_revision": snap.get("git_revision"),
        "repository_info": {
            "languages": snap.get("languages", []),
            "frameworks": snap.get("frameworks", []),
            "is_monorepo": snap.get("is_monorepo", False),
        },
        "excluded_count": excluded_count,
        "partial_scan_banner": partial_banner,
        "compliance_notice": compliance_notice,
        "started_at": scan_run.started_at.isoformat() if scan_run.started_at else None,
        "completed_at": scan_run.completed_at.isoformat() if scan_run.completed_at else None,
        "generated_at": datetime.now(UTC).isoformat(),
        "checks_passed": scan_run.checks_passed,
        "checks_failed": scan_run.checks_failed,
        "checks_skipped": scan_run.checks_skipped,
        "scores": scan_run.summary_scores or {},
        "severity_breakdown": severity_counts,
        "engines": engines_list,
        "unavailable_engines": unavailable,
        "findings": findings_list,
    }


def render_report(scan_run: ScanRun, report_format: str) -> str:
    """Render a ScanRun into json, markdown, html, or sarif."""
    fmt = report_format.lower().strip()
    data = _scan_run_to_dict(scan_run)

    if fmt == "json":
        return json.dumps(data, indent=2)

    if fmt == "sarif":
        return json.dumps(_to_sarif(data), indent=2)

    if fmt == "markdown":
        return _to_markdown(data)

    if fmt == "html":
        return _to_html(data)

    raise ValueError(f"Unsupported report format '{report_format}'. Choose json, markdown, html, or sarif.")


def _to_sarif(data: dict[str, Any]) -> dict[str, Any]:
    sev_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "informational": "note",
    }
    results = []
    for f in data["findings"]:
        loc = {}
        if f["file_path"]:
            loc = {
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file_path"]},
                    "region": {"startLine": f["line_start"] or 1},
                }
            }
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": sev_map.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}: {f['description']}"},
                "locations": [loc] if loc else [],
                "properties": {
                    "confidence": f["confidence"],
                    "status": f["status"],
                    "engine": f["engine_name"],
                },
            }
        )
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCP Auditor",
                        "version": "0.1.0",
                    }
                },
                "results": results,
            }
        ],
    }


def _to_markdown(data: dict[str, Any]) -> str:
    lines = [
        f"# MCP Auditor Report: {data['project_name']}",
        "",
    ]
    if data.get("partial_scan_banner"):
        lines.extend([f"> **WARNING — {data['partial_scan_banner']}**", ""])
    if data.get("compliance_notice"):
        lines.extend([f"> **NOTE — {data['compliance_notice']}**", ""])
    lines.extend([
        f"- **Scan Run ID:** `{data['scan_run_id']}`",
        f"- **Scan Type:** `{data['scan_type']}`",
        f"- **Status:** `{data['status']}`",
        f"- **Git Revision:** `{data.get('git_revision') or 'N/A'}`",
        f"- **Checks Passed:** {data['checks_passed']} | **Failed:** {data['checks_failed']} | **Skipped:** {data['checks_skipped']} | **Excluded:** {data['excluded_count']}",
        "",
        "## Scanner Engines",
    ])
    for e in data["engines"]:
        ver = f" ({e['engine_version']})" if e["engine_version"] else ""
        err = f" — {e['error_message']}" if e["error_message"] else ""
        lines.append(f"- `{e['engine_name']}`{ver}: **{e['status']}** ({e['duration_ms']} ms){err}")

    lines.extend(["", "## Severity Breakdown"])
    for sev, count in data["severity_breakdown"].items():
        lines.append(f"- **{sev.upper()}**: {count}")

    lines.extend(["", "## Findings"])
    if not data["findings"]:
        lines.append("No findings recorded for executed checks.")
    for idx, f in enumerate(data["findings"], start=1):
        loc = f"{f['file_path']}:{f['line_start']}" if f["file_path"] else "N/A"
        lines.extend(
            [
                f"### {idx}. [{f['severity'].upper()}] {f['title']} (`{f['rule_id']}`)",
                f"- **Status:** `{f['status']}` | **Confidence:** `{f['confidence']}` | **Location:** `{loc}`",
                f"- **Description:** {f['description']}",
            ]
        )
        if f["suggested_fix"]:
            lines.append(f"- **Suggested Fix:** {f['suggested_fix']}")
        for ev in f["evidence"]:
            lines.append(f"- **Evidence ({ev['type']}):** `{ev['content_redacted']}`")
        lines.append("")
    return "\n".join(lines)


def _to_html(data: dict[str, Any]) -> str:
    esc = html.escape
    rows = []
    for f in data["findings"]:
        loc = f"{f['file_path']}:{f['line_start']}" if f["file_path"] else "N/A"
        rows.append(
            f"<tr>"
            f"<td>{esc(f['severity'].upper())}</td>"
            f"<td>{esc(f['rule_id'])}</td>"
            f"<td>{esc(f['title'])}</td>"
            f"<td>{esc(f['status'])}</td>"
            f"<td>{esc(loc)}</td>"
            f"</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='5'>No findings recorded.</td></tr>"
    banner_html = (
        f"<div style='padding:0.75rem;border:1px solid #d97706;background:#fef3c7;color:#92400e;margin-bottom:1rem;'>"
        f"<strong>WARNING:</strong> {esc(data['partial_scan_banner'])}</div>"
        if data.get("partial_scan_banner")
        else ""
    )
    if data.get("compliance_notice"):
        banner_html += (
            f"<div style='padding:0.75rem;border:1px solid #2563eb;background:#eff6ff;color:#1e40af;margin-bottom:1rem;'>"
            f"{esc(data['compliance_notice'])}</div>"
        )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>MCP Auditor Report - {esc(data['project_name'])}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #111827; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
    th, td {{ border: 1px solid #d1d5db; padding: 0.5rem 0.75rem; text-align: left; }}
    th {{ background: #f3f4f6; }}
  </style>
</head>
<body>
  <h1>MCP Auditor Report: {esc(data['project_name'])}</h1>
  {banner_html}
  <p><strong>Scan ID:</strong> {esc(data['scan_run_id'])} | <strong>Status:</strong> {esc(data['status'])}</p>
  <p><strong>Passed:</strong> {data['checks_passed']} | <strong>Failed:</strong> {data['checks_failed']} | <strong>Skipped:</strong> {data['checks_skipped']}</p>
  <h2>Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Status</th><th>Location</th></tr></thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</body>
</html>"""
