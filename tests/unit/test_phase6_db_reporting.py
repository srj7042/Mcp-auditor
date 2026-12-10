"""Tests for Phase 6: ScanExclusion, ConfigurationProfile, ComplianceRule sync, and revision-aware reports."""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.core.enums import FindingStatus
from mcp_auditor.database.base import DatabaseManager
from mcp_auditor.database.repository import AuditorRepository
from mcp_auditor.server.app import create_server


def _extract_json(result: Any) -> dict[str, Any]:
    return json.loads(result.content[0].text)


@pytest.mark.asyncio
async def test_phase6_db_exclusions_profiles_compliance_sync_and_revision_report(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "git_proj"
    proj.mkdir()
    subprocess.run(["git", "init"], cwd=proj, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=proj, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=proj, check=True)
    (proj / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=proj, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=proj, check=True, capture_output=True)

    cfg = AuditorConfig(data_dir=tmp_path / "db")
    srv = create_server(cfg)

    db = DatabaseManager(cfg.resolved_database_url())
    with db.session() as sess:
        repo = AuditorRepository(sess)
        p = repo.get_or_create_project("git_proj", root_path=str(proj.resolve()))
        repo.add_scan_exclusion(p.id, rule_id="CODE-DBG-001", path_pattern="app.py", reason="Intentional dev fixture")
        repo.upsert_configuration_profile("default", {"include_external": False})
        synced = repo.sync_compliance_rules()
        assert synced >= 7
        assert repo.get_configuration_profile("default") is not None

    scan = _extract_json(await srv.call_tool("audit_project", {"project_path": str(proj), "include_external": False}))
    dbg = [f for f in scan["findings"] if f["rule_id"] == "CODE-DBG-001"]
    assert dbg and dbg[0]["status"] == FindingStatus.EXCLUDED.value

    rep = _extract_json(
        await srv.call_tool("generate_audit_report", {"scan_run_id": scan["scan_run_id"], "report_format": "json"})
    )
    rep_json = json.loads(rep["content"])
    assert rep_json["git_revision"] is not None
    assert rep_json["excluded_count"] >= 1
