"""Controlled remediation engine with patch preview, approval gate, backup, and rollback."""

import ast
import difflib
import hashlib
import json
import os
import re
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from mcp_auditor.core.enums import SafetyLevel
from mcp_auditor.database.models import Finding, FixApproval, RemediationAction
from mcp_auditor.database.repository import AuditorRepository
from mcp_auditor.security.path_guard import validate_safe_path


def sha256_text(text: str) -> str:
    """Compute SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file's raw bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _atomic_write_bytes(target: Path, data: bytes, mode: int) -> None:
    """Write bytes atomically via same-directory temp file, fsync, chmod, and os.replace."""
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def classify_safety(finding: Finding) -> SafetyLevel:
    """Classify remediation safety level based on category and rule."""
    if finding.category in ("privacy", "compliance", "dark_patterns") or finding.manual_review_required:
        return SafetyLevel.MANUAL
    if finding.category in ("secrets", "infrastructure") or finding.rule_id.startswith(("PY-SQLI", "PY-CMD")):
        return SafetyLevel.HIGH_RISK
    if finding.rule_id in ("PY-DESER-002", "CODE-DBG-001", "INFRA-DOCKER-001"):
        return SafetyLevel.SAFE
    return SafetyLevel.REVIEW_REQUIRED


def _compute_patched_content(rule_id: str, original: str) -> str | None:
    """Apply deterministic, narrowly scoped patch logic for supported rules."""
    if rule_id == "PY-DESER-002":
        updated = original.replace("yaml.load(", "yaml.safe_load(")
    elif rule_id == "CODE-DBG-001":
        updated = original.replace("DEBUG = True", "DEBUG = False").replace("debug=True", "debug=False")
    elif rule_id == "INFRA-DOCKER-002" and "USER " not in original:
        updated = original.rstrip() + "\nUSER nobody\n"
    elif rule_id == "NGINX-AUTOINDEX-001":
        updated = re.sub(r"(?i)\bautoindex\s+on\s*;", "autoindex off;", original)
    elif rule_id == "K8S-PRIV-001":
        updated = re.sub(r"(?i)(privileged:\s*)true\b", r"\1false", original)
    else:
        return None
    return updated if updated != original else None


def validate_file_syntax(target: Path) -> tuple[bool, str]:
    """Validate syntax of modified Python or JSON files after patching."""
    suffix = target.suffix.lower()
    if not target.is_file():
        return False, f"File '{target}' does not exist."
    text = target.read_text(encoding="utf-8", errors="replace")
    if suffix == ".py":
        try:
            ast.parse(text)
            return True, "Python AST syntax valid."
        except SyntaxError as exc:
            return False, f"Python syntax error: {exc}"
    if suffix == ".json":
        try:
            json.loads(text)
            return True, "JSON syntax valid."
        except json.JSONDecodeError as exc:
            return False, f"JSON syntax error: {exc}"
    return True, f"No syntax parser for '{suffix}'; skipped."


def generate_patch_for_finding(finding: Finding, project_root: Path) -> tuple[str | None, str]:
    """Generate a unified diff preview for supported deterministic fixes."""
    if not finding.file_path:
        return None, "No target file associated with finding."

    try:
        target = validate_safe_path(project_root / finding.file_path, allowed_root=project_root)
    except ValueError as exc:
        return None, str(exc)

    if not target.is_file():
        return None, f"Target file '{finding.file_path}' not found."

    original = target.read_text(encoding="utf-8", errors="replace")
    updated = _compute_patched_content(finding.rule_id, original)
    if updated is None:
        return None, "Automatic patch generation not supported or pattern not matched verbatim."

    diff = "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{finding.file_path}",
            tofile=f"b/{finding.file_path}",
        )
    )
    return diff, "Generated unified diff patch preview."


def _select_valid_approval(
    action: RemediationAction,
    target: Path,
) -> FixApproval:
    """Validate that an unused, unexpired, content-bound approval exists for this action."""
    now = datetime.now(UTC)
    approved_records = [a for a in action.approvals if a.decision == "approved"]
    if not approved_records:
        raise PermissionError(
            f"Remediation action '{action.id}' has no 'approved' record in fix_approvals. "
            "Explicit human approval is required before modifying any file."
        )

    approval = approved_records[-1]
    if approval.consumed_at is not None:
        raise PermissionError(
            f"Approval '{approval.id}' for action '{action.id}' has already been consumed (single-use)."
        )
    if approval.expires_at is not None:
        exp = approval.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        if exp < now:
            raise PermissionError(f"Approval '{approval.id}' has expired.")

    if approval.resolved_path and approval.resolved_path != str(target):
        raise PermissionError(
            f"Target path mismatch: approved '{approval.resolved_path}', current '{target}'."
        )

    current_patch_hash = sha256_text(action.proposed_patch or "")
    if approval.patch_sha256 and approval.patch_sha256 != current_patch_hash:
        raise PermissionError("Proposed patch has changed since approval was granted.")

    current_file_hash = sha256_file(target)
    if approval.file_sha256 and approval.file_sha256 != current_file_hash:
        raise PermissionError("Target file was modified after approval was granted.")

    return approval


def apply_approved_action(
    repo: AuditorRepository,
    action: RemediationAction,
    project_root: Path,
    backups_dir: Path,
) -> dict[str, str]:
    """Apply a remediation action ONLY if explicitly approved, creating a backup first."""
    if not action.target_file:
        raise ValueError("Remediation action has no target_file.")

    target = validate_safe_path(project_root / action.target_file, allowed_root=project_root)
    if not target.is_file():
        raise FileNotFoundError(f"Target file '{target}' does not exist.")

    approval = _select_valid_approval(action, target)

    # Create backup before modifying with 0700 dir / 0600 file permissions
    backups_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backups_dir, 0o700)
    backup_file = backups_dir / f"{action.id}_{target.name}.bak"
    shutil.copy2(target, backup_file)
    os.chmod(backup_file, 0o600)
    action.backup_path = str(backup_file)
    action.backup_sha256 = sha256_file(backup_file)

    finding = repo.get_finding(action.finding_id)
    if not finding:
        raise ValueError(f"Associated finding '{action.finding_id}' not found.")

    original = target.read_text(encoding="utf-8", errors="replace")
    updated = _compute_patched_content(finding.rule_id, original)
    if updated is None:
        raise ValueError("Target file content does not match deterministic patchable rule; aborting apply.")

    orig_mode = target.stat().st_mode & 0o777
    _atomic_write_bytes(target, updated.encode("utf-8"), orig_mode)
    action.patched_file_sha256 = sha256_file(target)
    approval.consumed_at = datetime.now(UTC)
    action.status = "applied"
    repo.log_history(
        "remediation_action",
        action.id,
        "applied",
        {"target_file": action.target_file, "backup_path": str(backup_file)},
    )
    return {"status": "applied", "target_file": action.target_file, "backup_path": str(backup_file)}


def rollback_action(
    repo: AuditorRepository,
    action: RemediationAction,
    project_root: Path,
    *,
    force: bool = False,
) -> dict[str, str]:
    """Restore the target file from its pre-edit backup after verifying hashes."""
    if not action.backup_path or not action.target_file:
        raise ValueError("Cannot rollback: missing backup_path or target_file.")

    backup = Path(action.backup_path)
    if not backup.is_file():
        raise FileNotFoundError(f"Backup file '{backup}' not found.")

    if action.backup_sha256 and sha256_file(backup) != action.backup_sha256:
        raise PermissionError("Backup file integrity check failed (SHA-256 mismatch); aborting rollback.")

    target = validate_safe_path(project_root / action.target_file, allowed_root=project_root)
    if (
        target.is_file()
        and action.patched_file_sha256
        and sha256_file(target) != action.patched_file_sha256
        and not force
    ):
        raise PermissionError(
            "Target file was modified after patch was applied; refusing to overwrite later edits without force=True."
        )

    orig_mode = target.stat().st_mode & 0o777 if target.exists() else 0o644
    _atomic_write_bytes(target, backup.read_bytes(), orig_mode)
    action.status = "rolled_back"
    repo.log_history("remediation_action", action.id, "rolled_back", {"target_file": action.target_file})
    return {"status": "rolled_back", "target_file": action.target_file}
