"""Tests for Phase 1: Repository Intelligence Engine (multi-language, monorepo, frameworks, exclusions, binaries)."""

import json
from pathlib import Path

from mcp_auditor.core.discovery import discover_project


def test_discovery_detects_monorepo_frameworks_dbs_k8s_and_api_specs(tmp_path: Path) -> None:
    (tmp_path / "pnpm-workspace.yaml").write_text("packages:\n  - 'apps/*'\n", encoding="utf-8")
    (tmp_path / ".mcp-auditor-ignore").write_text("ignored_dir\n", encoding="utf-8")

    # Ignored dir
    ign = tmp_path / "ignored_dir"
    ign.mkdir()
    (ign / "skip.py").write_text("x = 1\n", encoding="utf-8")

    # Backend Python FastAPI + SQLAlchemy
    api_dir = tmp_path / "apps" / "api"
    api_dir.mkdir(parents=True)
    (api_dir / "pyproject.toml").write_text(
        '[project]\ndependencies = ["fastapi", "sqlalchemy", "pytest"]\n',
        encoding="utf-8",
    )
    (api_dir / "main.py").write_text("from fastapi import FastAPI\n", encoding="utf-8")
    (api_dir / "openapi.yaml").write_text("openapi: 3.0.0\n", encoding="utf-8")

    # Frontend TS React
    web_dir = tmp_path / "apps" / "web"
    web_dir.mkdir(parents=True)
    (web_dir / "package.json").write_text(
        json.dumps({"name": "web", "dependencies": {"react": "^18.0.0"}, "devDependencies": {"vitest": "^1.0.0"}}),
        encoding="utf-8",
    )
    (web_dir / "index.tsx").write_text("export const App = () => null;\n", encoding="utf-8")

    # Go service
    go_dir = tmp_path / "services" / "worker"
    go_dir.mkdir(parents=True)
    (go_dir / "go.mod").write_text("module example.com/worker\n", encoding="utf-8")
    (go_dir / "main.go").write_text("package main\n", encoding="utf-8")

    # K8s manifest
    k8s_dir = tmp_path / "deploy"
    k8s_dir.mkdir()
    (k8s_dir / "deployment.yaml").write_text("apiVersion: apps/v1\nkind: Deployment\n", encoding="utf-8")

    # Binary file masquerading with .py extension should be skipped from source count
    (api_dir / "blob.py").write_bytes(b"\x00\x01\x02binary")

    info = discover_project(tmp_path)
    assert info.is_monorepo is True
    assert "apps/api" in info.monorepo_packages
    assert "apps/web" in info.monorepo_packages
    assert {"python", "typescript", "javascript", "go"}.issubset(set(info.languages))
    assert {"fastapi", "react"}.issubset(set(info.frameworks))
    assert "sqlalchemy" in info.databases
    assert {"pytest", "vitest"}.issubset(set(info.test_frameworks))
    assert "apps/api/openapi.yaml" in [p.replace("\\", "/") for p in info.api_specs]
    assert "deploy/deployment.yaml" in [p.replace("\\", "/") for p in info.infra_files]
    assert info.binary_files_skipped == 1
    assert info.source_files_count == 3  # main.py, index.tsx, main.go (ignored_dir/skip.py & blob.py excluded)
