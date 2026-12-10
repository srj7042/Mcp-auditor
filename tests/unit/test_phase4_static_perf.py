"""Tests for Phase 4: Static performance and code-quality AST auditor."""

from pathlib import Path

from mcp_auditor.audit.performance.static_auditor import BuiltinStaticPerformanceScanner


def test_static_performance_scanner_detects_blocking_async_missing_timeout_and_n_plus_1(
    tmp_path: Path,
) -> None:
    (tmp_path / "svc.py").write_text(
        """import requests, time

async def fetch_data(cursor, ids):
    time.sleep(1)
    r = requests.get("https://example.com")
    for item_id in ids:
        cursor.execute("SELECT * FROM items WHERE id = ?", (item_id,))
    return r
""",
        encoding="utf-8",
    )

    out = BuiltinStaticPerformanceScanner().scan(tmp_path)
    rules = {f.rule_id for f in out.findings}
    assert {"PERF-STATIC-001", "PERF-STATIC-002", "PERF-STATIC-003"}.issubset(rules)
    for f in out.findings:
        assert "not a measured runtime metric" in f.description
