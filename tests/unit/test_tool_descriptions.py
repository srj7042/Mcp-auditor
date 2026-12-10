"""Tests for Task 4: tool description clarity, prerequisites, return/write docs, and tool count."""

from pathlib import Path

import pytest

from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.server.app import create_server


@pytest.mark.asyncio
async def test_all_tools_have_clear_return_and_write_descriptions(tmp_path: Path) -> None:
    srv = create_server(AuditorConfig(database_url=f"sqlite:///{tmp_path / 'db.sqlite'}"))
    tools = await srv.list_tools()
    assert len(tools) == 27
    by_name = {t.name: t.description or "" for t in tools}

    for name, desc in by_name.items():
        assert "Returns" in desc, f"{name} missing Returns sentence"
        assert ("writes" in desc or "overwrites" in desc), f"{name} missing writes/side-effects note"

    assert "audit_website" in by_name["audit_website_headers"]
    assert "focused re-runs" in by_name["audit_project"]
    assert "scan_run_id" in by_name["get_audit_status"]
    assert "baseline_run_id" in by_name["compare_audit_runs"]
    assert "action_id" in by_name["approve_fix"]
    assert "action_id" in by_name["rollback_fix"]
    assert "scan_run_id" in by_name["generate_audit_report"]
