"""Base interfaces for modular security scanner adapters."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from mcp_auditor.core.enums import EngineStatus
from mcp_auditor.core.models import EngineExecutionRecord, FindingCreate


@dataclass
class ScannerOutput:
    engine: EngineExecutionRecord
    findings: list[FindingCreate] = field(default_factory=list)
    checks_passed: int = 0
    checks_failed: int = 0
    checks_skipped: int = 0


class ScannerAdapter(ABC):
    """Abstract base class for all built-in and external security scanners."""

    name: str = "base"

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the scanner binary/library is available on this system."""

    def get_version(self) -> str | None:
        """Return scanner version string if available."""
        return None

    @abstractmethod
    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        """Run the scanner against target and return normalized findings."""

    def unavailable_output(self, reason: str | None = None) -> ScannerOutput:
        """Return an honest EngineStatus.UNAVAILABLE result (never simulate success)."""
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=None,
                status=EngineStatus.UNAVAILABLE,
                duration_ms=0,
                error_message=reason or f"Scanner '{self.name}' is not installed or not in PATH.",
            ),
            checks_skipped=1,
        )
