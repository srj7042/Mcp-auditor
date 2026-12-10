"""Runtime configuration for MCP Auditor."""

import json
import os
from pathlib import Path
from urllib.parse import urlparse

from pydantic import BaseModel, Field


class AuditorConfig(BaseModel):
    """Configuration for MCP Auditor server, database, and scanner limits."""

    data_dir: Path = Field(
        default_factory=lambda: Path(
            os.environ.get("MCP_AUDITOR_DATA_DIR", Path.home() / ".mcp-auditor")
        )
    )
    database_url: str | None = Field(
        default_factory=lambda: os.environ.get("MCP_AUDITOR_DATABASE_URL")
    )
    allowed_urls: list[str] = Field(default_factory=list)
    subprocess_timeout_seconds: int = 120
    http_timeout_seconds: int = 15
    max_file_size_bytes: int = 2 * 1024 * 1024  # 2 MB per source file for built-in scanners
    max_output_bytes: int = 5 * 1024 * 1024  # 5 MB scanner output cap
    retention_days: int = 90

    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.chmod(0o700)
        db_path = (self.data_dir / "mcp_auditor.db").resolve()
        return f"sqlite:///{db_path}"

    def backups_dir(self) -> Path:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.chmod(0o700)
        path = self.data_dir / "backups"
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o700)
        return path

    def reports_dir(self) -> Path:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.chmod(0o700)
        path = self.data_dir / "reports"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def allowlist_file(self) -> Path:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.chmod(0o700)
        return self.data_dir / "allowed_urls.json"

    def get_allowed_urls(self) -> set[str]:
        origins = {_normalize_origin(u) for u in self.allowed_urls if u}
        al_file = self.data_dir / "allowed_urls.json"
        if al_file.is_file():
            try:
                data = json.loads(al_file.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    origins.update(_normalize_origin(str(u)) for u in data if u)
            except (OSError, json.JSONDecodeError):
                pass
        return origins

    def add_allowed_url(self, url: str) -> str:
        origin = _normalize_origin(url)
        current = sorted(self.get_allowed_urls() | {origin})
        al_file = self.allowlist_file()
        al_file.write_text(json.dumps(current, indent=2), encoding="utf-8")
        al_file.chmod(0o600)
        return origin


def _normalize_origin(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    return url.strip().lower().rstrip("/")
