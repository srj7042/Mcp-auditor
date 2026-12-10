"""Unit tests for security guards: path traversal, SSRF, and secret redaction."""

from pathlib import Path

import pytest

from mcp_auditor.security.path_guard import PathSecurityError, validate_safe_path
from mcp_auditor.security.redaction import redact_text
from mcp_auditor.security.url_guard import URLSecurityError, validate_target_url


def test_path_guard_blocks_traversal(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("sensitive")

    with pytest.raises(PathSecurityError):
        validate_safe_path(root / ".." / "secret.txt", allowed_root=root)

    with pytest.raises(PathSecurityError):
        validate_safe_path("/tmp/foo\x00bar")


def test_path_guard_allows_contained_path(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    inside = root / "app.py"
    inside.write_text("print('ok')")

    resolved = validate_safe_path(inside, allowed_root=root)
    assert resolved == inside.resolve()


def test_url_guard_requires_authorization() -> None:
    with pytest.raises(URLSecurityError, match="Explicit authorization"):
        validate_target_url("https://example.com", authorized=False)


def test_url_guard_blocks_ssrf_private_and_localhost() -> None:
    with pytest.raises(URLSecurityError, match="localhost"):
        validate_target_url("http://localhost:8080", authorized=True, allow_local=False)

    with pytest.raises(URLSecurityError, match="restricted"):
        validate_target_url("http://169.254.169.254/latest/meta-data/", authorized=True)

    with pytest.raises(URLSecurityError, match="restricted"):
        validate_target_url("http://10.0.0.1/admin", authorized=True)

    # Explicitly allowed local dev server works
    assert validate_target_url("http://127.0.0.1:3000", authorized=True, allow_local=True) == "http://127.0.0.1:3000"


def test_secret_redaction_masks_credentials() -> None:
    raw = (
        "AWS=AKIAIOSFODNN7EXAMPLE "
        "GH=ghp_abcdefghijklmnopqrstuvwxyz123456 "
        "PG=postgres://admin:supersecretpass@db.example.com:5432/app "
        "api_key='my_very_secret_key_value'"
    )
    redacted = redact_text(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in redacted
    assert "supersecretpass" not in redacted
    assert "my_very_secret_key_value" not in redacted
    assert "[REDACTED]" in redacted
