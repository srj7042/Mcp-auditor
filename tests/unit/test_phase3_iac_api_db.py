"""Tests for Phase 3: K8s, Helm, Nginx, Terraform IAM, OpenAPI, GraphQL, and DB connection audits."""

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_auditor.audit.infrastructure.scanner import BuiltinInfrastructureScanner
from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.server.app import create_server


def _extract_json(result: Any) -> dict[str, Any]:
    return json.loads(result.content[0].text)


def test_phase3_k8s_helm_nginx_and_terraform_iam(tmp_path: Path) -> None:
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  hostNetwork: true\n  securityContext:\n    runAsNonRoot: false\n  containers:\n    - name: app\n      securityContext:\n        privileged: true\n",
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text(
        "server {\n  ssl_protocols TLSv1.1 TLSv1.2;\n  location / { autoindex on; }\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "iam.tf").write_text(
        'resource "aws_iam_policy" "p" {\n  policy = "{\\"Action\\": \\"*\\"}"\n}\nresource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )

    out = BuiltinInfrastructureScanner().scan(tmp_path)
    rules = {f.rule_id for f in out.findings}
    assert {
        "K8S-PRIV-001",
        "K8S-HOST-001",
        "K8S-ROOT-001",
        "K8S-RES-001",
        "NGINX-AUTOINDEX-001",
        "NGINX-TLS-001",
        "INFRA-TF-002",
        "INFRA-TF-003",
    }.issubset(rules)


@pytest.mark.asyncio
async def test_phase3_audit_api_specs_openapi_graphql_and_db_redaction(tmp_path: Path) -> None:
    proj = tmp_path / "api_proj"
    proj.mkdir()
    (proj / "openapi.json").write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "http://api.example.com"}],
                "paths": {"/users": {"post": {"summary": "create"}}},
            }
        ),
        encoding="utf-8",
    )
    db_pass = "SuperSecretDbPass999"
    (proj / "settings.py").write_text(
        f'DB_URL = "postgres://admin:{db_pass}@db.internal:5432/prod?sslmode=disable"\n'
        "graphiql = True\n",
        encoding="utf-8",
    )

    srv = create_server(AuditorConfig(data_dir=tmp_path / "db"))
    res = _extract_json(await srv.call_tool("audit_api_specs", {"project_path": str(proj)}))
    rules = {f["rule_id"] for f in res["findings"]}
    assert {"API-SPEC-001", "API-SPEC-002", "API-SPEC-003", "DB-CONN-001", "DB-SSL-001", "API-GQL-001"}.issubset(rules)
    assert db_pass not in json.dumps(res)
