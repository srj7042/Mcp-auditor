"""Tests for out-of-band CLI TTY enforcement, challenge prompts, and no-MCP-self-approval."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.database.base import DatabaseManager
from mcp_auditor.database.repository import AuditorRepository
from mcp_auditor.server.app import cli_allow_url, cli_approve_action, create_server


@pytest.mark.asyncio
async def test_cli_refuses_piped_stdin_no_tty_and_rejects_bypass_flags(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "cfg.py").write_text("import yaml\n\ndef f(x):\n    return yaml.load(x)\n", encoding="utf-8")

    data_dir = tmp_path / "db"
    cfg = AuditorConfig(data_dir=data_dir)
    srv = create_server(cfg)

    scan = json.loads(
        (await srv.call_tool("audit_project", {"project_path": str(proj), "include_external": False})).content[0].text
    )
    plan = json.loads(
        (await srv.call_tool("generate_fix_plan", {"scan_run_id": scan["scan_run_id"]})).content[0].text
    )
    action_id = [a for a in plan["actions"] if a["rule_id"] == "PY-DESER-002"][0]["action_id"]

    env = dict(os.environ)
    env["MCP_AUDITOR_DATA_DIR"] = str(data_dir)
    env["MCP_AUDITOR_AUTO_APPROVE"] = "1"

    # Piped stdin / no TTY must fail for approve
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_auditor.server.app", "approve", action_id],
        input="y\n",
        text=True,
        capture_output=True,
        env=env,
    )
    assert proc.returncode != 0
    assert "interactive TTY" in proc.stderr

    # --yes flag must be rejected
    proc_yes = subprocess.run(
        [sys.executable, "-m", "mcp_auditor.server.app", "approve", action_id, "--yes"],
        input="y\n",
        text=True,
        capture_output=True,
        env=env,
    )
    assert proc_yes.returncode != 0

    # Piped stdin / no TTY must fail for allow-url
    proc_url = subprocess.run(
        [sys.executable, "-m", "mcp_auditor.server.app", "allow-url", "https://example.com"],
        input="https://example.com\n",
        text=True,
        capture_output=True,
        env=env,
    )
    assert proc_url.returncode != 0
    assert "interactive TTY" in proc_url.stderr


@pytest.mark.asyncio
async def test_cli_challenge_rejects_bare_y_and_mcp_tools_cannot_self_approve_or_edit_allowlist(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "proj2"
    proj.mkdir()
    (proj / "cfg.py").write_text("import yaml\n\ndef f(x):\n    return yaml.load(x)\n", encoding="utf-8")

    cfg = AuditorConfig(data_dir=tmp_path / "db")
    srv = create_server(cfg)

    scan_raw = (await srv.call_tool("audit_project", {"project_path": str(proj), "include_external": False})).content[0].text
    assert "pending_code" not in scan_raw
    scan = json.loads(scan_raw)

    plan_raw = (await srv.call_tool("generate_fix_plan", {"scan_run_id": scan["scan_run_id"]})).content[0].text
    assert "pending_code" not in plan_raw
    plan = json.loads(plan_raw)
    action = [a for a in plan["actions"] if a["rule_id"] == "PY-DESER-002"][0]
    action_id = action["action_id"]

    # approve_fix without elicitation returns pending and NEVER pending_code
    app_raw = (await srv.call_tool("approve_fix", {"action_id": action_id, "decision": "approved"})).content[0].text
    assert "pending_code" not in app_raw
    assert json.loads(app_raw)["decision"] == "pending"

    # Verify DB has NO approved rows and allowed_urls.json does not exist
    db = DatabaseManager(cfg.resolved_database_url())
    with db.session() as sess:
        act = AuditorRepository(sess).get_remediation_action(action_id)
        assert act is not None
        assert not any(a.decision == "approved" for a in act.approvals)
    assert not (cfg.data_dir / "allowed_urls.json").exists()

    # Bare "y" must be rejected by cli_approve_action
    with pytest.raises(PermissionError, match="challenge mismatch"):
        cli_approve_action(cfg, action_id, tty_prompt_fn=lambda _p: "y")

    # Wrong origin must be rejected by cli_allow_url
    with pytest.raises(PermissionError, match="Origin confirmation mismatch"):
        cli_allow_url(cfg, "https://example.com", tty_prompt_fn=lambda _p: "y")

    # Exact random terminal challenge succeeds; exact origin echo succeeds; check 0700/0600 permissions
    res = cli_approve_action(
        cfg,
        action_id,
        tty_prompt_fn=lambda prompt: prompt.split("(")[1].split(")")[0],
    )
    assert res["decision"] == "approved"

    added = cli_allow_url(cfg, "https://example.com/path", tty_prompt_fn=lambda _p: "https://example.com")
    assert added == "https://example.com"

    assert (cfg.data_dir.stat().st_mode & 0o777) == 0o700
    assert ((cfg.data_dir / "mcp_auditor.db").stat().st_mode & 0o777) == 0o600
    assert ((cfg.data_dir / "allowed_urls.json").stat().st_mode & 0o777) == 0o600


def test_old_sqlite_db_migrates_new_columns_without_data_loss(tmp_path: Path) -> None:
    import sqlite3

    old_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(old_db)
    conn.execute("CREATE TABLE projects (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255) NOT NULL, root_path TEXT, project_type VARCHAR(64), created_at DATETIME, updated_at DATETIME)")
    conn.execute("CREATE TABLE remediation_actions (id VARCHAR(36) PRIMARY KEY, plan_id VARCHAR(36), finding_id VARCHAR(36), safety_level VARCHAR(32), root_cause TEXT, suggested_fix TEXT, target_file TEXT, proposed_patch TEXT, side_effects TEXT, tests_required JSON, verification_procedure TEXT, status VARCHAR(32), backup_path TEXT)")
    conn.execute("CREATE TABLE fix_approvals (id VARCHAR(36) PRIMARY KEY, action_id VARCHAR(36), decision VARCHAR(32), approver VARCHAR(128), notes TEXT, decided_at DATETIME)")
    conn.execute("INSERT INTO fix_approvals (id, action_id, decision, approver) VALUES ('old-1', 'act-1', 'approved', 'legacy')")
    conn.commit()
    conn.close()

    db = DatabaseManager(f"sqlite:///{old_db}")
    db.init_db()

    with db.engine.connect() as c:
        fa_cols = {r[1] for r in c.exec_driver_sql("PRAGMA table_info(fix_approvals)").fetchall()}
        ra_cols = {r[1] for r in c.exec_driver_sql("PRAGMA table_info(remediation_actions)").fetchall()}
        row = c.exec_driver_sql("SELECT id, approver FROM fix_approvals WHERE id = 'old-1'").fetchone()

    assert {"patch_sha256", "file_sha256", "resolved_path", "expires_at", "consumed_at", "pending_code"}.issubset(fa_cols)
    assert {"patched_file_sha256", "backup_sha256"}.issubset(ra_cols)
    assert row == ("old-1", "legacy")
    assert (old_db.stat().st_mode & 0o777) == 0o600
