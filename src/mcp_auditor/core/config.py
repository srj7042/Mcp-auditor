"""Runtime configuration for MCP Auditor."""

import os
from pathlib import Path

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
    subprocess_timeout_seconds: int = 120
    http_timeout_seconds: int = 15
    max_file_size_bytes: int = 2 * 1024 * 1024  # 2 MB per source file for built-in scanners
    max_output_bytes: int = 10 * 1024 * 1024  # 10 MB scanner output cap
    retention_days: int = 90

    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        self.data_dir.mkdir(parents=True, exist_ok=True)
        db_path = (self.data_dir / "mcp_auditor.db").resolve()
        return f"sqlite:///{db_path}"

    def backups_dir(self) -> Path:
        path = self.data_dir / "backups"
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o700)
        return path

    def reports_dir(self) -> Path:
        path = self.data_dir / "reports"
        path.mkdir(parents=True, exist_ok=True)
        return path
