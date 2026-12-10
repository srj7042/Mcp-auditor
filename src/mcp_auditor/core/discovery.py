"""Local project and MCP configuration discovery."""

import os
from dataclasses import dataclass, field
from pathlib import Path

from mcp_auditor.security.path_guard import safe_relative_path

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "target",
}

MCP_CONFIG_CANDIDATES = [
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".claude/mcp.json",
    "claude_desktop_config.json",
]

MANIFEST_FILES = {
    "package.json": "javascript",
    "package-lock.json": "javascript",
    "yarn.lock": "javascript",
    "pnpm-lock.yaml": "javascript",
    "requirements.txt": "python",
    "pyproject.toml": "python",
    "Pipfile": "python",
    "Pipfile.lock": "python",
    "poetry.lock": "python",
    "uv.lock": "python",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "pom.xml": "java",
    "build.gradle": "java",
    "Gemfile": "ruby",
    "composer.json": "php",
}

EXTENSION_LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".rb": "ruby",
    ".php": "php",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
    ".hpp": "cpp",
}


@dataclass
class ProjectDiscovery:
    root_path: Path
    languages: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    mcp_configs: list[str] = field(default_factory=list)
    infra_files: list[str] = field(default_factory=list)
    env_files: list[str] = field(default_factory=list)
    source_files_count: int = 0


def iter_project_files(root: Path) -> list[Path]:
    """Walk project directory safely with followlinks=False, skipping symlinks and escapes."""
    root_resolved = root.resolve()
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dir_path = Path(dirpath)
        dirnames[:] = [
            d for d in dirnames
            if d not in IGNORED_DIRS and not (dir_path / d).is_symlink()
        ]
        for fname in filenames:
            candidate = dir_path / fname
            if candidate.is_symlink():
                continue
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(root_resolved):
                continue
            if resolved.is_file():
                files.append(candidate)
    return files


def discover_project(root: Path) -> ProjectDiscovery:
    """Inspect a local project directory to identify languages, manifests, MCP configs, and infra."""
    languages: set[str] = set()
    manifests: list[str] = []
    mcp_configs: list[str] = []
    infra_files: list[str] = []
    env_files: list[str] = []
    source_count = 0

    for rel_candidate in MCP_CONFIG_CANDIDATES:
        candidate = root / rel_candidate
        if candidate.is_file():
            mcp_configs.append(rel_candidate)

    for f in iter_project_files(root):
        rel = safe_relative_path(f, root)
        name = f.name
        suffix = f.suffix.lower()

        if name in MANIFEST_FILES:
            manifests.append(rel)
            languages.add(MANIFEST_FILES[name])

        if suffix in EXTENSION_LANGUAGES:
            languages.add(EXTENSION_LANGUAGES[suffix])
            source_count += 1

        if name == "Dockerfile" or name.startswith("Dockerfile.") or name in (
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
        ):
            infra_files.append(rel)
        elif ".github/workflows" in rel.replace("\\", "/") and suffix in (".yml", ".yaml"):
            infra_files.append(rel)
        elif suffix in (".tf", ".tfvars"):
            infra_files.append(rel)

        if name == ".env" or name.startswith(".env."):
            env_files.append(rel)

        if name.endswith("mcp.json") and rel not in mcp_configs:
            mcp_configs.append(rel)

    return ProjectDiscovery(
        root_path=root,
        languages=sorted(languages),
        manifests=sorted(manifests),
        mcp_configs=sorted(mcp_configs),
        infra_files=sorted(infra_files),
        env_files=sorted(env_files),
        source_files_count=source_count,
    )
