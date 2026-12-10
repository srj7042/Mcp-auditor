"""Tests for Milestone 2 security engines: Git history, infra/CI, external parsers, and MCP tools."""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.audit.code_security.git_history_scanner import GitHistorySecretScanner
from mcp_auditor.audit.infrastructure.scanner import BuiltinInfrastructureScanner
from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.core.enums import AuditCategory, Severity
from mcp_auditor.scanners.external import GitleaksAdapter, SemgrepAdapter, TrivyAdapter
from mcp_auditor.server.app import create_server


def _extract_json(result: Any) -> dict[str, Any]:
    if hasattr(result, "structuredContent") and isinstance(result.structuredContent, dict):
        return result.structuredContent
    if hasattr(result, "content") and result.content:
        return json.loads(result.content[0].text)
    raise AssertionError(f"Unexpected tool result: {result}")


def test_git_history_scanner_finds_deleted_secret_and_redacts(tmp_path: Path) -> None:
    repo = tmp_path / "git_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)

    secret_file = repo / "creds.py"
    fake_aws = "AKIAIOSFODNN7EXAMPLE"
    secret_file.write_text(f'AWS_KEY = "{fake_aws}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "creds.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "add creds"], cwd=repo, check=True, capture_output=True)

    # Delete secret in later commit
    secret_file.write_text("AWS_KEY = ''\n", encoding="utf-8")
    subprocess.run(["git", "add", "creds.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "remove creds"], cwd=repo, check=True, capture_output=True)

    out = GitHistorySecretScanner().scan(repo)
    assert len(out.findings) >= 1
    assert out.findings[0].rule_id == "GIT-SEC-001"
    for ev in out.findings[0].evidence:
        assert fake_aws not in ev.content_redacted


def test_infrastructure_scanner_ci_cd_terraform_compose(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(
        "on: pull_request_target\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@main\n",
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        'resource "aws_security_group" "sg" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  app:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )

    out = BuiltinInfrastructureScanner().scan(tmp_path)
    rule_ids = {f.rule_id for f in out.findings}
    assert {"CICD-GHA-001", "CICD-GHA-002", "INFRA-TF-001", "INFRA-COMPOSE-001", "INFRA-COMPOSE-002"}.issubset(rule_ids)


def test_external_scanner_parsers(tmp_path: Path) -> None:
    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.eval-detected",
                    "path": str(tmp_path / "app.py"),
                    "start": {"line": 12},
                    "end": {"line": 12},
                    "extra": {"severity": "ERROR", "message": "Detected eval()", "lines": "eval(user_input)"},
                }
            ]
        }
    )
    semgrep_findings = SemgrepAdapter().parse_output(semgrep_json, tmp_path)
    assert len(semgrep_findings) == 1
    assert semgrep_findings[0].severity == Severity.HIGH
    assert semgrep_findings[0].file_path == "app.py"

    gitleaks_json = json.dumps(
        [{"RuleID": "github-pat", "Description": "GitHub PAT", "File": "env.py", "StartLine": 3, "EndLine": 3}]
    )
    gitleaks_findings = GitleaksAdapter().parse_output(gitleaks_json)
    assert len(gitleaks_findings) == 1
    assert gitleaks_findings[0].category == AuditCategory.SECRETS

    trivy_json = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0001",
                            "PkgName": "requests",
                            "InstalledVersion": "2.20.0",
                            "FixedVersion": "2.32.3",
                            "Severity": "HIGH",
                            "Title": "Example CVE",
                        }
                    ],
                }
            ]
        }
    )
    trivy_findings = TrivyAdapter().parse_output(trivy_json)
    assert len(trivy_findings) == 1
    assert trivy_findings[0].rule_id == "CVE-2024-0001"


@pytest.mark.asyncio
async def test_milestone2_mcp_tools(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package.json").write_text(json.dumps({"name": "demo", "dependencies": {"lodash": "latest"}}))
    (proj / "Dockerfile").write_text("FROM node:latest\n")

    server = create_server(AuditorConfig(data_dir=tmp_path / "db"))
    deps_res = _extract_json(await server.call_tool("audit_dependencies", {"project_path": str(proj)}))
    dep_rules = {f["rule_id"] for f in deps_res["findings"]}
    assert "DEP-JS-001" in dep_rules
    assert "DEP-JS-002" in dep_rules

    infra_res = _extract_json(await server.call_tool("audit_infrastructure", {"project_path": str(proj)}))
    infra_rules = {f["rule_id"] for f in infra_res["findings"]}
    assert "INFRA-DOCKER-001" in infra_rules
    assert "INFRA-DOCKER-002" in infra_rules
