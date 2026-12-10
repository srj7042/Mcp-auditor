"""Tests for Milestone 6 & 7: Expanded remediation, preview_fix, get_audit_status, and compare_audit_runs."""

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.server.app import cli_approve_action, create_server


def _extract_json(result: Any) -> dict[str, Any]:
    if hasattr(result, "structuredContent") and isinstance(result.structuredContent, dict):
        return result.structuredContent
    if hasattr(result, "content") and result.content:
        return json.loads(result.content[0].text)
    raise AssertionError(f"Unexpected tool result: {result}")


@pytest.mark.asyncio
async def test_remediation_docker_and_compare_audit_runs(tmp_path: Path) -> None:
    proj = tmp_path / "docker_app"
    proj.mkdir()
    dockerfile = proj / "Dockerfile"
    dockerfile.write_text("FROM python:3.12-slim\nCOPY . /app\n", encoding="utf-8")

    cfg = AuditorConfig(data_dir=tmp_path / "db")
    server = create_server(cfg)

    # 1. Baseline scan
    base_res = _extract_json(
        await server.call_tool("audit_project", {"project_path": str(proj), "include_external": False})
    )
    base_run_id = base_res["scan_run_id"]

    status_res = _extract_json(await server.call_tool("get_audit_status", {"scan_run_id": base_run_id}))
    assert status_res["scan_run_id"] == base_run_id
    assert status_res["findings_count"] >= 1

    # 2. Fix plan + preview_fix for INFRA-DOCKER-002
    plan_res = _extract_json(await server.call_tool("generate_fix_plan", {"scan_run_id": base_run_id}))
    docker_actions = [a for a in plan_res["actions"] if a["rule_id"] == "INFRA-DOCKER-002"]
    assert len(docker_actions) == 1
    action_id = docker_actions[0]["action_id"]

    preview = _extract_json(await server.call_tool("preview_fix", {"action_id": action_id}))
    assert "+USER nobody" in preview["proposed_patch"]

    # 3. Out-of-band human CLI approve with patch-hash challenge, apply, verify
    pending = _extract_json(
        await server.call_tool("approve_fix", {"action_id": action_id, "decision": "approved", "approver": "lead"})
    )
    assert pending["decision"] == "pending"
    assert "pending_code" not in pending
    from mcp_auditor.remediation.engine import sha256_text

    patch_prefix = sha256_text(preview["proposed_patch"])[:8]
    cli_approve_action(cfg, action_id, approver="lead", tty_prompt_fn=lambda _p: patch_prefix)
    await server.call_tool("apply_approved_fix", {"action_id": action_id})
    ver = _extract_json(await server.call_tool("verify_fix", {"action_id": action_id}))
    assert ver["status"] == "verified"
    assert ver["finding_resolved"] is True

    # 4. Second scan + compare_audit_runs
    curr_res = _extract_json(
        await server.call_tool("audit_project", {"project_path": str(proj), "include_external": False})
    )
    cmp_res = _extract_json(
        await server.call_tool(
            "compare_audit_runs",
            {"baseline_run_id": base_run_id, "current_run_id": curr_res["scan_run_id"]},
        )
    )
    assert cmp_res["resolved_count"] >= 1
    assert any(r["rule_id"] == "INFRA-DOCKER-002" for r in cmp_res["resolved"])
