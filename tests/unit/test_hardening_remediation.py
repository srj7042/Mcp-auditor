"""Hardening tests for content-bound approvals, single-use, expiry, and SQLite migration."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.database.base import DatabaseManager
from mcp_auditor.database.repository import AuditorRepository
from mcp_auditor.remediation.engine import (
    apply_approved_action,
    sha256_file,
    sha256_text,
)
from mcp_auditor.server.app import create_server


@pytest.mark.asyncio
async def test_content_bound_approval_rejects_modified_file_patch_expiry_and_reuse(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "app"
    proj.mkdir()
    target = proj / "cfg.py"
    target.write_text("import yaml\n\ndef load(d):\n    return yaml.load(d)\n", encoding="utf-8")

    cfg = AuditorConfig(data_dir=tmp_path / "db")
    server = create_server(cfg)

    import json

    scan_res = json.loads(
        (await server.call_tool("audit_project", {"project_path": str(proj), "include_external": False})).content[0].text
    )
    plan_res = json.loads(
        (await server.call_tool("generate_fix_plan", {"scan_run_id": scan_res["scan_run_id"]})).content[0].text
    )
    action_id = [a for a in plan_res["actions"] if a["rule_id"] == "PY-DESER-002"][0]["action_id"]

    # Helper to insert an approval bound to current file/patch directly in DB
    db = DatabaseManager(cfg.resolved_database_url())

    # 1. Expired approval must be rejected
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        repo.record_approval(
            action_id,
            "approved",
            approver="human",
            patch_sha256=sha256_text(act.proposed_patch or ""),
            file_sha256=sha256_file(target),
            resolved_path=str(target.resolve()),
            expires_at=datetime.now(UTC) - timedelta(minutes=5),
        )
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        with pytest.raises(PermissionError, match="expired"):
            apply_approved_action(repo, act, proj, cfg.backups_dir())

    # 2. Modified target file after approval must be rejected
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        repo.record_approval(
            action_id,
            "approved",
            approver="human",
            patch_sha256=sha256_text(act.proposed_patch or ""),
            file_sha256=sha256_file(target),
            resolved_path=str(target.resolve()),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    target.write_text("import yaml\n# tampered\ndef load(d):\n    return yaml.load(d)\n", encoding="utf-8")
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        with pytest.raises(PermissionError, match="Target file was modified"):
            apply_approved_action(repo, act, proj, cfg.backups_dir())

    # 3. Modified proposed_patch after approval must be rejected
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        repo.record_approval(
            action_id,
            "approved",
            approver="human",
            patch_sha256=sha256_text(act.proposed_patch or ""),
            file_sha256=sha256_file(target),
            resolved_path=str(target.resolve()),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        act.proposed_patch = (act.proposed_patch or "") + "\n# tampered patch"
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        with pytest.raises(PermissionError, match="Proposed patch has changed"):
            apply_approved_action(repo, act, proj, cfg.backups_dir())

    # 4. Valid approval succeeds ONCE and cannot be reused
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        act.proposed_patch = "restored"
        repo.record_approval(
            action_id,
            "approved",
            approver="human",
            patch_sha256=sha256_text("restored"),
            file_sha256=sha256_file(target),
            resolved_path=str(target.resolve()),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        res = apply_approved_action(repo, act, proj, cfg.backups_dir())
        assert res["status"] == "applied"

    # Reuse must fail
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        with pytest.raises(PermissionError, match="already been consumed"):
            apply_approved_action(repo, act, proj, cfg.backups_dir())


@pytest.mark.asyncio
async def test_safe_apply_permissions_mode_preservation_and_rollback_integrity(
    tmp_path: Path,
) -> None:
    import json
    import os

    from mcp_auditor.remediation.engine import rollback_action

    proj = tmp_path / "app2"
    proj.mkdir()
    target = proj / "cfg.py"
    target.write_text("import yaml\n\ndef load(d):\n    return yaml.load(d)\n", encoding="utf-8")
    os.chmod(target, 0o700)

    cfg = AuditorConfig(data_dir=tmp_path / "db")
    server = create_server(cfg)

    scan_res = json.loads(
        (await server.call_tool("audit_project", {"project_path": str(proj), "include_external": False})).content[0].text
    )
    plan_res = json.loads(
        (await server.call_tool("generate_fix_plan", {"scan_run_id": scan_res["scan_run_id"]})).content[0].text
    )
    action_id = [a for a in plan_res["actions"] if a["rule_id"] == "PY-DESER-002"][0]["action_id"]

    db = DatabaseManager(cfg.resolved_database_url())
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        repo.record_approval(
            action_id,
            "approved",
            approver="human",
            patch_sha256=sha256_text(act.proposed_patch or ""),
            file_sha256=sha256_file(target),
            resolved_path=str(target.resolve()),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )

    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        res = apply_approved_action(repo, act, proj, cfg.backups_dir())
        bak_path = Path(res["backup_path"])

        # Check 0700 dir and 0600 backup file permissions
        assert (cfg.backups_dir().stat().st_mode & 0o777) == 0o700
        assert (bak_path.stat().st_mode & 0o777) == 0o600
        # Check target file mode preserved (0o700)
        assert (target.stat().st_mode & 0o777) == 0o700
        assert act.patched_file_sha256 == sha256_file(target)

    # Simulate later user edit -> rollback must refuse without force
    target.write_text("# user edited later\n", encoding="utf-8")
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        with pytest.raises(PermissionError, match="modified after patch was applied"):
            rollback_action(repo, act, proj)

    # Tamper backup -> rollback even with force=True must refuse
    bak_path.write_text("# corrupted backup", encoding="utf-8")
    with db.session() as sess:
        repo = AuditorRepository(sess)
        act = repo.get_remediation_action(action_id)
        assert act is not None
        with pytest.raises(PermissionError, match="Backup file integrity check failed"):
            rollback_action(repo, act, proj, force=True)


@pytest.mark.asyncio
async def test_agent_only_sequence_cannot_modify_file_and_url_requires_human_auth(
    tmp_path: Path,
) -> None:
    import json

    proj = tmp_path / "agent_only"
    proj.mkdir()
    target = proj / "cfg.py"
    original_code = "import yaml\n\ndef load(d):\n    return yaml.load(d)\n"
    target.write_text(original_code, encoding="utf-8")

    cfg = AuditorConfig(data_dir=tmp_path / "db")
    server = create_server(cfg)

    scan_res = json.loads(
        (await server.call_tool("audit_project", {"project_path": str(proj), "include_external": False})).content[0].text
    )
    plan_res = json.loads(
        (await server.call_tool("generate_fix_plan", {"scan_run_id": scan_res["scan_run_id"]})).content[0].text
    )
    action_id = [a for a in plan_res["actions"] if a["rule_id"] == "PY-DESER-002"][0]["action_id"]

    await server.call_tool("preview_fix", {"action_id": action_id})
    app_res = json.loads(
        (await server.call_tool("approve_fix", {"action_id": action_id, "decision": "approved"})).content[0].text
    )
    assert app_res["decision"] == "pending"
    assert "mcp-auditor approve" in app_res["message"]

    # apply_approved_fix MUST fail because no out-of-band human approval happened
    with pytest.raises(Exception) as exc:
        await server.call_tool("apply_approved_fix", {"action_id": action_id})
    assert "no 'approved' record" in str(exc.value.__cause__ or exc.value)
    assert target.read_text(encoding="utf-8") == original_code

    # URL scan with authorized=True but NOT in human allowlist and no elicitation MUST fail
    with pytest.raises(Exception) as url_exc:
        await server.call_tool(
            "audit_website",
            {"url": "http://127.0.0.1:9999/", "authorized": True, "allow_local": True},
        )
    assert "allowlist" in str(url_exc.value.__cause__ or url_exc.value)
