"""Static performance and code-quality AST auditor (potential risks, not measured runtime metrics)."""

import ast
import time
from pathlib import Path

from mcp_auditor.core.discovery import is_binary_file, iter_project_files
from mcp_auditor.core.enums import (
    AuditCategory,
    Confidence,
    EngineStatus,
    FindingStatus,
    Severity,
)
from mcp_auditor.core.models import (
    EngineExecutionRecord,
    EvidenceItem,
    FindingCreate,
)
from mcp_auditor.scanners.base import ScannerAdapter, ScannerOutput
from mcp_auditor.security.path_guard import safe_relative_path

_BLOCKING_CALLS = {
    "time.sleep",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "subprocess.run",
}

_HTTP_CALLS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.request",
    "httpx.get",
    "httpx.post",
}


class BuiltinStaticPerformanceScanner(ScannerAdapter):
    """AST-based static analyzer for potential performance bottlenecks in Python repositories."""

    name = "mcp-auditor-static-perf"

    def is_available(self) -> bool:
        return True

    def get_version(self) -> str | None:
        return "0.1.0"

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        start = time.monotonic()
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0

        for file_path in iter_project_files(target):
            if file_path.suffix.lower() != ".py" or is_binary_file(file_path):
                continue
            try:
                source = file_path.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source)
            except (OSError, SyntaxError):
                continue

            rel = safe_relative_path(file_path, target)
            lines = source.splitlines()
            file_findings = self._analyze_ast(tree, rel, lines)
            if file_findings:
                findings.extend(file_findings)
                failed += len(file_findings)
            else:
                passed += 1

        duration_ms = int((time.monotonic() - start) * 1000)
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=self.get_version(),
                status=EngineStatus.COMPLETED,
                duration_ms=duration_ms,
            ),
            findings=findings,
            checks_passed=passed,
            checks_failed=failed,
        )

    def _analyze_ast(self, tree: ast.AST, rel: str, lines: list[str]) -> list[FindingCreate]:
        findings: list[FindingCreate] = []

        def _visit(node: ast.AST, *, in_async: bool = False, in_loop: bool = False) -> None:
            if isinstance(node, ast.AsyncFunctionDef):
                in_async = True
            elif isinstance(node, ast.FunctionDef):
                in_async = False
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                in_loop = True

            if isinstance(node, ast.Call):
                cname = self._call_name(node.func)
                lineno = getattr(node, "lineno", 1)
                snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""

                if in_async and cname in _BLOCKING_CALLS:
                    findings.append(
                        FindingCreate(
                            rule_id="PERF-STATIC-001",
                            title=f"Potential blocking call '{cname}' inside async function",
                            description=(
                                "Static potential performance risk (not a measured runtime metric): "
                                "synchronous I/O or sleep inside an async function blocks the event loop."
                            ),
                            category=AuditCategory.PERFORMANCE,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            status=FindingStatus.SUSPECTED,
                            manual_review_required=True,
                            file_path=rel,
                            line_start=lineno,
                            line_end=lineno,
                            engine_name=self.name,
                            evidence=[EvidenceItem(evidence_type="code_snippet", content_redacted=snippet[:200], location=f"{rel}:{lineno}")],
                            suggested_fix="Use async equivalents (e.g. asyncio.sleep, httpx.AsyncClient, asyncio.to_thread).",
                        )
                    )

                if cname in _HTTP_CALLS and not any(kw.arg == "timeout" for kw in node.keywords):
                    findings.append(
                        FindingCreate(
                            rule_id="PERF-STATIC-002",
                            title=f"Outbound HTTP call '{cname}' missing explicit timeout",
                            description=(
                                "Static potential performance risk (not a measured runtime metric): "
                                "HTTP calls without a timeout can hang threads indefinitely."
                            ),
                            category=AuditCategory.PERFORMANCE,
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            status=FindingStatus.CONFIRMED,
                            file_path=rel,
                            line_start=lineno,
                            line_end=lineno,
                            engine_name=self.name,
                            evidence=[EvidenceItem(evidence_type="code_snippet", content_redacted=snippet[:200], location=f"{rel}:{lineno}")],
                            suggested_fix="Pass an explicit timeout=... parameter.",
                        )
                    )

                if in_loop and any(cname.endswith(sfx) for sfx in (".execute", ".scalar", ".scalars", ".query")):
                    findings.append(
                        FindingCreate(
                            rule_id="PERF-STATIC-003",
                            title=f"Potential N+1 database query pattern ('{cname}' in loop)",
                            description=(
                                "Static potential performance risk (not a measured runtime metric): "
                                "executing queries inside a loop can cause N+1 latency."
                            ),
                            category=AuditCategory.PERFORMANCE,
                            severity=Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            status=FindingStatus.SUSPECTED,
                            manual_review_required=True,
                            file_path=rel,
                            line_start=lineno,
                            line_end=lineno,
                            engine_name=self.name,
                            evidence=[EvidenceItem(evidence_type="code_snippet", content_redacted=snippet[:200], location=f"{rel}:{lineno}")],
                            suggested_fix="Batch queries or use eager loading (e.g. selectinload / IN clause).",
                        )
                    )

            for child in ast.iter_child_nodes(node):
                _visit(child, in_async=in_async, in_loop=in_loop)

        _visit(tree)
        return findings

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = BuiltinStaticPerformanceScanner._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""
