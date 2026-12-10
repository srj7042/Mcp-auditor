"""End-to-end integration tests for MCP Auditor server, persistence, reporting, and remediation."""

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.server.app import cli_approve_action, create_server


def _extract_json(result: Any) -> dict[str, Any]:
    """Extract dict payload from MCPServer.call_tool result."""
    if hasattr(result, "structuredContent") and isinstance(result.structuredContent, dict):
        return result.structuredContent
    if hasattr(result, "content") and result.content:
        return json.loads(result.content[0].text)
    raise AssertionError(f"Unexpected tool result format: {result}")


@pytest.mark.asyncio
async def test_mcp_server_tool_discovery_and_e2e_audit_remediation(tmp_path: Path) -> None:
    data_dir = tmp_path / "auditor_data"
    project_dir = tmp_path / "sample_app"
    project_dir.mkdir()

    target_py = project_dir / "config_loader.py"
    target_py.write_text(
        "import yaml\n\nDEBUG = True\n\ndef parse_cfg(data):\n    return yaml.load(data)\n",
        encoding="utf-8",
    )
    (project_dir / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"bad": {"command": "sh", "args": ["-c", "echo 1"]}}}),
        encoding="utf-8",
    )

    cfg = AuditorConfig(data_dir=data_dir)
    server = create_server(cfg)

    # 1. Tool discovery
    tools = await server.list_tools()
    tool_names = {t.name for t in tools}
    assert {
        "discover_project_targets",
        "audit_mcp_config",
        "audit_mcp_tools",
        "audit_project",
        "get_audit_findings",
        "generate_audit_report",
        "generate_fix_plan",
        "approve_fix",
        "apply_approved_fix",
        "verify_fix",
        "rollback_fix",
    }.issubset(tool_names)

    # 2. Run audit_project
    audit_res = _extract_json(
        await server.call_tool("audit_project", {"project_path": str(project_dir), "include_external": True})
    )
    scan_run_id = audit_res["scan_run_id"]
    assert audit_res["findings_count"] >= 3
    assert audit_res["scores"]["application_code"] is not None
    assert audit_res["scores"]["mcp_infrastructure"] is not None

    # 3. Generate SARIF, Markdown, and HTML reports
    sarif_res = _extract_json(
        await server.call_tool(
            "generate_audit_report",
            {"scan_run_id": scan_run_id, "report_format": "sarif", "save_to_file": True},
        )
    )
    assert sarif_res["output_path"] is not None
    sarif_doc = json.loads(sarif_res["content"])
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) >= 3

    html_res = _extract_json(
        await server.call_tool(
            "generate_audit_report",
            {"scan_run_id": scan_run_id, "report_format": "html"},
        )
    )
    assert "<!DOCTYPE html>" in html_res["content"]

    # 4. Generate fix plan
    plan_res = _extract_json(await server.call_tool("generate_fix_plan", {"scan_run_id": scan_run_id}))
    yaml_actions = [a for a in plan_res["actions"] if a["rule_id"] == "PY-DESER-002"]
    assert len(yaml_actions) == 1
    action_id = yaml_actions[0]["action_id"]
    assert yaml_actions[0]["has_patch"] is True
    assert "-    return yaml.load(data)" in yaml_actions[0]["proposed_patch"]
    assert "+    return yaml.safe_load(data)" in yaml_actions[0]["proposed_patch"]

    # 5. Applying without approval MUST fail
    with pytest.raises(Exception, match="approved"):
        await server.call_tool("apply_approved_fix", {"action_id": action_id})

    # 6. Agent-only approve_fix falls back to pending (no pending_code); human runs CLI approve with patch hash challenge
    pending_res = _extract_json(
        await server.call_tool("approve_fix", {"action_id": action_id, "decision": "approved", "approver": "tester"})
    )
    assert pending_res["decision"] == "pending"
    assert "pending_code" not in pending_res
    from mcp_auditor.remediation.engine import sha256_text

    patch_prefix = sha256_text(yaml_actions[0]["proposed_patch"])[:8]
    cli_approve_action(cfg, action_id, approver="tester", tty_prompt_fn=lambda _p: patch_prefix)
    apply_res = _extract_json(await server.call_tool("apply_approved_fix", {"action_id": action_id}))
    assert apply_res["status"] == "applied"
    assert "yaml.safe_load(data)" in target_py.read_text(encoding="utf-8")

    verify_res = _extract_json(await server.call_tool("verify_fix", {"action_id": action_id}))
    assert verify_res["status"] == "verified"
    assert verify_res["finding_resolved"] is True

    rollback_res = _extract_json(await server.call_tool("rollback_fix", {"action_id": action_id}))
    assert rollback_res["status"] == "rolled_back"
    assert "yaml.load(data)" in target_py.read_text(encoding="utf-8")
