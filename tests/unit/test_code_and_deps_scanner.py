"""Unit tests for built-in code, secret, and dependency/infra scanners."""

from pathlib import Path

from mcp_auditor.audit.code_security.builtin_scanner import BuiltinCodeScanner
from mcp_auditor.audit.dependencies.builtin_scanner import BuiltinDependencyAndInfraScanner
from mcp_auditor.audit.infrastructure.scanner import BuiltinInfrastructureScanner


def test_builtin_code_scanner_detects_vulns_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_py = tmp_path / "app.py"
    fake_aws = "AKIAIOSFODNN7EXAMPLE"
    vuln_py.write_text(
        f'''import subprocess, yaml

AWS_KEY = "{fake_aws}"
DEBUG = True

def run_user_cmd(cmd):
    return subprocess.run(cmd, shell=True)

def load_cfg(raw):
    return yaml.load(raw)

def get_user(cursor, user_id):
    return cursor.execute(f"SELECT * FROM users WHERE id = {{user_id}}")
''',
        encoding="utf-8",
    )

    out = BuiltinCodeScanner().scan(tmp_path)
    rule_ids = {f.rule_id for f in out.findings}
    assert "SEC-001" in rule_ids
    assert "CODE-DBG-001" in rule_ids
    assert "PY-CMD-001" in rule_ids
    assert "PY-DESER-002" in rule_ids
    assert "PY-SQLI-001" in rule_ids

    # Secret must be redacted in evidence
    for f in out.findings:
        for ev in f.evidence:
            assert fake_aws not in ev.content_redacted


def test_builtin_deps_and_infra_scanner(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask\nrequests==2.32.3\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nCOPY . /app\n", encoding="utf-8")

    deps_out = BuiltinDependencyAndInfraScanner().scan(tmp_path)
    infra_out = BuiltinInfrastructureScanner().scan(tmp_path)
    rule_ids = {f.rule_id for f in deps_out.findings + infra_out.findings}
    assert "DEP-PY-001" in rule_ids
    assert "INFRA-DOCKER-001" in rule_ids
    assert "INFRA-DOCKER-002" in rule_ids
