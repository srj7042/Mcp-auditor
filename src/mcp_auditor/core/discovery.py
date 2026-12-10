"""Local project, monorepo, and MCP configuration discovery engine."""

import fnmatch
import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from mcp_auditor.security.path_guard import safe_relative_path
from mcp_auditor.security.subprocess_runner import find_binary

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
    "vendor",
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
    "go.sum": "go",
    "Cargo.toml": "rust",
    "Cargo.lock": "rust",
    "pom.xml": "java",
    "build.gradle": "java",
    "build.gradle.kts": "kotlin",
    "Gemfile": "ruby",
    "Gemfile.lock": "ruby",
    "composer.json": "php",
    "composer.lock": "php",
}

LOCKFILE_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "go.sum",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
}

PACKAGE_MANAGER_SIGNALS = {
    "uv.lock": "uv",
    "poetry.lock": "poetry",
    "Pipfile": "pipenv",
    "requirements.txt": "pip",
    "package-lock.json": "npm",
    "yarn.lock": "yarn",
    "pnpm-lock.yaml": "pnpm",
    "go.mod": "go",
    "Cargo.toml": "cargo",
    "pom.xml": "maven",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle",
    "Gemfile": "bundler",
    "composer.json": "composer",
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
    ".cs": "csharp",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
    ".hpp": "cpp",
    ".swift": "swift",
    ".scala": "scala",
    ".sh": "shell",
    ".sql": "sql",
    ".graphql": "graphql",
    ".gql": "graphql",
}

_FRAMEWORK_KEYWORDS = {
    "fastapi": "fastapi",
    "django": "django",
    "flask": "flask",
    "starlette": "starlette",
    '"mcp"': "mcp-sdk",
    "mcp>=": "mcp-sdk",
    "mcp==": "mcp-sdk",
    "react": "react",
    '"next"': "nextjs",
    "express": "express",
    "@nestjs/core": "nestjs",
    "vue": "vue",
    "spring-boot": "spring-boot",
    "gin-gonic": "gin",
    "actix-web": "actix-web",
    "laravel": "laravel",
    "rails": "rails",
}

_DATABASE_KEYWORDS = {
    "sqlalchemy": "sqlalchemy",
    "psycopg": "postgresql",
    "pg": "postgresql",
    "asyncpg": "postgresql",
    "mysql": "mysql",
    "pymysql": "mysql",
    "pymongo": "mongodb",
    "mongoose": "mongodb",
    "redis": "redis",
    "ioredis": "redis",
    "prisma": "prisma",
    "typeorm": "typeorm",
    "sqlite": "sqlite",
    "alembic": "alembic",
}

_TEST_FRAMEWORK_KEYWORDS = {
    "pytest": "pytest",
    "jest": "jest",
    "vitest": "vitest",
    "playwright": "playwright",
    "cypress": "cypress",
    "mocha": "mocha",
    "junit": "junit",
}

_K8S_KINDS = (
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Pod",
    "Service",
    "Ingress",
    "NetworkPolicy",
    "Role",
    "ClusterRole",
    "CronJob",
    "Job",
    "ConfigMap",
    "Secret",
)


@dataclass
class ProjectDiscovery:
    root_path: Path
    languages: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    mcp_configs: list[str] = field(default_factory=list)
    infra_files: list[str] = field(default_factory=list)
    env_files: list[str] = field(default_factory=list)
    source_files_count: int = 0
    package_managers: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    databases: list[str] = field(default_factory=list)
    api_specs: list[str] = field(default_factory=list)
    test_frameworks: list[str] = field(default_factory=list)
    is_monorepo: bool = False
    monorepo_packages: list[str] = field(default_factory=list)
    git_revision: str | None = None
    binary_files_skipped: int = 0
    excluded_paths_count: int = 0


def is_binary_file(path: Path) -> bool:
    """Return True if the file appears to contain null bytes in its first 4 KB."""
    try:
        with path.open("rb") as f:
            chunk = f.read(4096)
        return b"\x00" in chunk
    except OSError:
        return True


def _load_ignore_patterns(root: Path, extra_patterns: list[str] | None = None) -> list[str]:
    patterns = list(extra_patterns or [])
    ignore_file = root / ".mcp-auditor-ignore"
    if ignore_file.is_file() and not ignore_file.is_symlink():
        try:
            for line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    patterns.append(stripped)
        except OSError:
            pass
    return patterns


def _is_excluded(rel_path: str, patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/")
    for pat in patterns:
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(Path(norm).name, pat):
            return True
    return False


def _get_git_revision(root: Path) -> str | None:
    if not (root / ".git").exists():
        return None
    git_bin = find_binary("git")
    if not git_bin:
        return None
    try:
        proc = subprocess.run(  # noqa: S603
            [git_bin, "-c", "core.hooksPath=/dev/null", "rev-parse", "HEAD"],
            cwd=str(root),
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else None
    except (OSError, subprocess.SubprocessError):
        return None


def iter_project_files(
    root: Path,
    exclude_patterns: list[str] | None = None,
) -> list[Path]:
    """Walk project directory safely with followlinks=False, skipping symlinks, escapes, and exclusions."""
    root_resolved = root.resolve()
    patterns = _load_ignore_patterns(root_resolved, exclude_patterns)
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dir_path = Path(dirpath)
        kept_dirs: list[str] = []
        for d in dirnames:
            if d in IGNORED_DIRS or (dir_path / d).is_symlink():
                continue
            rel_dir = safe_relative_path(dir_path / d, root_resolved)
            if patterns and _is_excluded(rel_dir, patterns):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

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
            if patterns and _is_excluded(safe_relative_path(candidate, root_resolved), patterns):
                continue
            if resolved.is_file():
                files.append(candidate)
    return files


def discover_project(
    root: Path,
    exclude_patterns: list[str] | None = None,
) -> ProjectDiscovery:
    """Inspect a local repository to identify languages, frameworks, manifests, monorepo, MCP configs, and infra."""
    languages: set[str] = set()
    manifests: list[str] = []
    lockfiles: list[str] = []
    package_managers: set[str] = set()
    frameworks: set[str] = set()
    databases: set[str] = set()
    test_frameworks: set[str] = set()
    api_specs: list[str] = []
    mcp_configs: list[str] = []
    infra_files: list[str] = []
    env_files: list[str] = []
    monorepo_packages: set[str] = set()
    is_monorepo = False
    source_count = 0
    binary_skipped = 0

    for rel_candidate in MCP_CONFIG_CANDIDATES:
        candidate = root / rel_candidate
        if candidate.is_file() and not candidate.is_symlink():
            mcp_configs.append(rel_candidate)

    for monorepo_marker in ("pnpm-workspace.yaml", "lerna.json", "nx.json", "turbo.json"):
        if (root / monorepo_marker).is_file():
            is_monorepo = True

    for f in iter_project_files(root, exclude_patterns=exclude_patterns):
        rel = safe_relative_path(f, root)
        norm_rel = rel.replace("\\", "/")
        name = f.name
        suffix = f.suffix.lower()

        if name in MANIFEST_FILES:
            manifests.append(rel)
            languages.add(MANIFEST_FILES[name])
            if "/" in norm_rel:
                pkg_dir = norm_rel.rsplit("/", 1)[0]
                if pkg_dir.split("/")[0] in ("apps", "packages", "services", "libs"):
                    monorepo_packages.add(pkg_dir)
                    is_monorepo = True
        elif suffix == ".csproj" or suffix == ".sln":
            manifests.append(rel)
            languages.add("csharp")
            package_managers.add("dotnet")

        if name in LOCKFILE_NAMES:
            lockfiles.append(rel)
        if name in PACKAGE_MANAGER_SIGNALS:
            package_managers.add(PACKAGE_MANAGER_SIGNALS[name])

        if suffix in EXTENSION_LANGUAGES:
            languages.add(EXTENSION_LANGUAGES[suffix])
            if is_binary_file(f):
                binary_skipped += 1
            else:
                source_count += 1

        # Inspect manifests for frameworks, databases, test frameworks, and workspaces
        if name in ("package.json", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml", "pom.xml", "Gemfile", "composer.json"):
            try:
                if f.stat().st_size <= 512_000:
                    text_lower = f.read_text(encoding="utf-8", errors="replace").lower()
                    for kw, fw in _FRAMEWORK_KEYWORDS.items():
                        if kw in text_lower:
                            frameworks.add(fw)
                    for kw, db in _DATABASE_KEYWORDS.items():
                        if kw in text_lower:
                            databases.add(db)
                    for kw, tfw in _TEST_FRAMEWORK_KEYWORDS.items():
                        if kw in text_lower:
                            test_frameworks.add(tfw)
                    if name == "package.json":
                        try:
                            pkg_json = json.loads(text_lower)
                            if isinstance(pkg_json, dict) and "workspaces" in pkg_json:
                                is_monorepo = True
                        except json.JSONDecodeError:
                            pass
            except OSError:
                pass

        # API specs
        if name in ("openapi.yaml", "openapi.yml", "openapi.json", "swagger.json", "swagger.yaml") or suffix in (".graphql", ".gql"):
            api_specs.append(rel)

        # Infrastructure & CI/CD
        if name == "Dockerfile" or name.startswith("Dockerfile.") or name in (
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
            "Chart.yaml",
            "nginx.conf",
            ".gitlab-ci.yml",
            "Jenkinsfile",
        ) or name.endswith(".nginx.conf"):
            infra_files.append(rel)
        elif ".github/workflows" in norm_rel and suffix in (".yml", ".yaml"):
            infra_files.append(rel)
        elif suffix in (".tf", ".tfvars"):
            infra_files.append(rel)
        elif suffix in (".yml", ".yaml"):
            try:
                if f.stat().st_size <= 256_000:
                    head_text = f.read_text(encoding="utf-8", errors="replace")[:4096]
                    if "apiVersion:" in head_text and "kind:" in head_text and any(k in head_text for k in _K8S_KINDS):
                        infra_files.append(rel)
            except OSError:
                pass

        if name == ".env" or name.startswith(".env."):
            env_files.append(rel)

        if name.endswith("mcp.json") and rel not in mcp_configs:
            mcp_configs.append(rel)

    if len(monorepo_packages) >= 2:
        is_monorepo = True

    return ProjectDiscovery(
        root_path=root,
        languages=sorted(languages),
        manifests=sorted(manifests),
        mcp_configs=sorted(mcp_configs),
        infra_files=sorted(infra_files),
        env_files=sorted(env_files),
        source_files_count=source_count,
        package_managers=sorted(package_managers),
        lockfiles=sorted(lockfiles),
        frameworks=sorted(frameworks),
        databases=sorted(databases),
        api_specs=sorted(api_specs),
        test_frameworks=sorted(test_frameworks),
        is_monorepo=is_monorepo,
        monorepo_packages=sorted(monorepo_packages),
        git_revision=_get_git_revision(root),
        binary_files_skipped=binary_skipped,
    )
