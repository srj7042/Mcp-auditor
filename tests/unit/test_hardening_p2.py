"""Hardening tests for P2: fingerprints, redaction coverage, discovery walk, subprocess, partial scans, SQLite, MCP hygiene."""


from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.core.enums import AuditCategory, Confidence, Severity
from mcp_auditor.core.models import EvidenceItem, FindingCreate
from mcp_auditor.database.repository import compute_fingerprint


def test_fingerprint_uses_normalized_path_and_redacted_snippet() -> None:
    f1 = FindingCreate(
        rule_id="SEC-001",
        title="AWS Key",
        description="desc",
        category=AuditCategory.SECRETS,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        file_path=r"src\app.py",
        line_start=10,
        evidence=[EvidenceItem(evidence_type="code", content_redacted="KEY=AKIAIOSFODNN7EXAMPLE")],
    )
    f2 = FindingCreate(
        rule_id="SEC-001",
        title="AWS Key",
        description="desc",
        category=AuditCategory.SECRETS,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        file_path="src/app.py",
        line_start=25,
        evidence=[EvidenceItem(evidence_type="code", content_redacted="KEY=AKIAZZZZZZZZZZZZZZZZ")],
    )
    assert compute_fingerprint(f1) == compute_fingerprint(f2)


@pytest.mark.asyncio
async def test_redaction_covers_db_all_reports_and_tool_responses(tmp_path: Path) -> None:
    import json

    from mcp_auditor.core.config import AuditorConfig
    from mcp_auditor.server.app import create_server

    aws = "AKIAIOSFODNN7EXAMPLE"
    gh = "ghp_abcdefghijklmnopqrstuvwxyz123456"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

    proj = tmp_path / "leaky_proj"
    proj.mkdir()
    (proj / "secrets.py").write_text(
        f'A = "{aws}"\nG = "{gh}"\nJ = "{jwt}"\n',
        encoding="utf-8",
    )

    cfg = AuditorConfig(data_dir=tmp_path / "db")
    srv = create_server(cfg)

    scan_raw = (await srv.call_tool("audit_project", {"project_path": str(proj), "include_external": False})).content[0].text
    scan_data = json.loads(scan_raw)
    assert scan_data["findings_count"] >= 3

    for secret in (aws, gh, jwt):
        assert secret not in scan_raw

    for fmt in ("json", "markdown", "html", "sarif"):
        rep_raw = (
            await srv.call_tool(
                "generate_audit_report",
                {"scan_run_id": scan_data["scan_run_id"], "report_format": fmt},
            )
        ).content[0].text
        for secret in (aws, gh, jwt):
            assert secret not in rep_raw

    db_bytes = (cfg.data_dir / "mcp_auditor.db").read_bytes()
    for secret in (aws, gh, jwt):
        assert secret.encode("utf-8") not in db_bytes


def test_discovery_walk_skips_symlinks_and_outside_targets(tmp_path: Path) -> None:
    from mcp_auditor.core.discovery import iter_project_files

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.py"
    outside_file.write_text("SECRET = 'leak'\n", encoding="utf-8")

    proj = tmp_path / "proj"
    proj.mkdir()
    safe_file = proj / "main.py"
    safe_file.write_text("print('ok')\n", encoding="utf-8")
    (proj / "link_file.py").symlink_to(outside_file)
    (proj / "link_dir").symlink_to(outside_dir)

    found = iter_project_files(proj)
    assert [f.name for f in found] == ["main.py"]


def test_subprocess_runner_caps_output_and_kills_on_timeout() -> None:
    import sys

    from mcp_auditor.security.subprocess_runner import run_safe_subprocess

    out_res = run_safe_subprocess(
        [sys.executable, "-c", "print('X' * 5000)"],
        max_output_bytes=200,
    )
    assert out_res.returncode == 0
    assert len(out_res.stdout) <= 200

    to_res = run_safe_subprocess(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout_seconds=1,
    )
    assert to_res.timed_out is True
    assert to_res.returncode == -1


@pytest.mark.asyncio
async def test_partial_scan_populates_engine_confidence_and_report_banner(tmp_path: Path) -> None:
    import json

    from mcp_auditor.core.config import AuditorConfig
    from mcp_auditor.server.app import create_server

    proj = tmp_path / "clean_proj"
    proj.mkdir()
    (proj / "ok.py").write_text("x = 1\n", encoding="utf-8")

    srv = create_server(AuditorConfig(data_dir=tmp_path / "db"))
    scan = json.loads(
        (await srv.call_tool("audit_project", {"project_path": str(proj), "include_external": True})).content[0].text
    )
    scores = scan["scores"]
    assert len(scores["engines_run"]) >= 3
    assert "semgrep" in scores["engines_unavailable"] or scores["score_confidence"] in ("low", "medium")
    if scores["engines_unavailable"]:
        assert scan["status"] == "partial"
        assert scores["score_confidence"] in ("low", "medium")

        md = json.loads(
            (await srv.call_tool("generate_audit_report", {"scan_run_id": scan["scan_run_id"], "report_format": "markdown"})).content[0].text
        )["content"]
        html_rep = json.loads(
            (await srv.call_tool("generate_audit_report", {"scan_run_id": scan["scan_run_id"], "report_format": "html"})).content[0].text
        )["content"]
        assert "PARTIAL SCAN" in md
        assert "PARTIAL SCAN" in html_rep


def test_sqlite_enables_wal_busy_timeout_and_foreign_keys(tmp_path: Path) -> None:
    from mcp_auditor.database.base import DatabaseManager

    db = DatabaseManager(f"sqlite:///{tmp_path / 'wal.db'}")
    db.init_db()
    with db.engine.connect() as conn:
        fk = conn.exec_driver_sql("PRAGMA foreign_keys").scalar()
        jm = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
        bt = conn.exec_driver_sql("PRAGMA busy_timeout").scalar()
    assert fk == 1
    assert str(jm).lower() == "wal"
    assert bt == 5000


@pytest.mark.asyncio
async def test_mcp_hygiene_tool_annotations_and_no_stdout(tmp_path: Path, capsys: Any) -> None:
    from mcp_auditor.core.config import AuditorConfig
    from mcp_auditor.server.app import create_server

    proj = tmp_path / "hygiene"
    proj.mkdir()
    (proj / "a.py").write_text("x = 1\n", encoding="utf-8")

    srv = create_server(AuditorConfig(data_dir=tmp_path / "db"))
    tools = await srv.list_tools()
    assert len(tools) == 26
    by_name = {t.name: t for t in tools}

    for name, tool in by_name.items():
        assert tool.annotations is not None, f"Missing annotations on {name}"

    assert by_name["apply_approved_fix"].annotations.destructive_hint is True
    assert by_name["rollback_fix"].annotations.destructive_hint is True
    assert by_name["audit_project"].annotations.read_only_hint is True

    await srv.call_tool("audit_project", {"project_path": str(proj), "include_external": False})
    captured = capsys.readouterr()
    assert captured.out == ""


@pytest.mark.asyncio
async def test_india_compliance_wording_readiness_checklist_not_legal_advice(tmp_path: Path) -> None:
    from mcp_auditor.core.config import AuditorConfig
    from mcp_auditor.server.app import create_server

    srv = create_server(AuditorConfig(data_dir=tmp_path / "db"))
    tools = await srv.list_tools()
    comp_tool = next(t for t in tools if t.name == "audit_website_compliance")
    assert "readiness checklist, not legal advice" in (comp_tool.description or "").lower()
