"""Tests for Phase 5: Nginx & K8s deterministic patchers, syntax validation, and verify_fix."""

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.server.app import cli_approve_action, create_server


def _extract_json(result: Any) -> dict[str, Any]:
    return json.loads(result.content[0].text)


@pytest.mark.asyncio
async def test_phase5_k8s_and_nginx_remediation_and_verify_test_gate(tmp_path: Path) -> None:
    proj = tmp_path / "k8s_nginx"
    proj.mkdir()
    deploy = proj / "deploy.yaml"
    deploy.write_text(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  containers:\n    - name: web\n      securityContext:\n        privileged: true\n",
        encoding="utf-8",
    )
    nginx = proj / "nginx.conf"
    nginx.write_text("server {\n  location / {\n    autoindex on;\n  }\n}\n", encoding="utf-8")

    cfg = AuditorConfig(data_dir=tmp_path / "db")
    srv = create_server(cfg)

    scan = _extract_json(await srv.call_tool("audit_project", {"project_path": str(proj), "include_external": False}))
    plan = _extract_json(await srv.call_tool("generate_fix_plan", {"scan_run_id": scan["scan_run_id"]}))

    for rule_id in ("K8S-PRIV-001", "NGINX-AUTOINDEX-001"):
        action = next(a for a in plan["actions"] if a["rule_id"] == rule_id)
        assert action["has_patch"] is True
        aid = action["action_id"]
        cli_approve_action(cfg, aid, tty_prompt_fn=lambda p: p.split("(")[1].split(")")[0])
        await srv.call_tool("apply_approved_fix", {"action_id": aid})
        ver = _extract_json(await srv.call_tool("verify_fix", {"action_id": aid}))
        assert ver["status"] == "verified"
        assert ver["finding_resolved"] is True
        assert ver["syntax_valid"] is True

    assert "privileged: false" in deploy.read_text(encoding="utf-8")
    assert "autoindex off;" in nginx.read_text(encoding="utf-8")

    # verify_fix with run_tests=True on a project with no supported test runner reports it without executing anything
    any_aid = plan["actions"][0]["action_id"]
    ver_no_runner = _extract_json(
        await srv.call_tool("verify_fix", {"action_id": any_aid, "run_tests": True, "approve_test_execution": True})
    )
    assert "no supported test runner found" in ver_no_runner["details"]
