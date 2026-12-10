"""Path traversal and symlink boundary enforcement."""

from pathlib import Path


class PathSecurityError(ValueError):
    """Raised when a path violates security boundaries."""


def validate_safe_path(target_path: str | Path, allowed_root: str | Path | None = None) -> Path:
    """Canonicalize a path, reject null bytes, and enforce optional root containment."""
    raw = str(target_path)
    if "\x00" in raw:
        raise PathSecurityError("Path contains null byte.")

    resolved = Path(raw).expanduser().resolve()
    if allowed_root is not None:
        root_resolved = Path(str(allowed_root)).expanduser().resolve()
        if resolved != root_resolved and not resolved.is_relative_to(root_resolved):
            raise PathSecurityError(
                f"Path '{resolved}' escapes authorized root '{root_resolved}'."
            )
    return resolved


def safe_relative_path(file_path: Path, root: Path) -> str:
    """Return a clean relative path string if inside root, else the resolved name."""
    try:
        return str(file_path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(file_path.resolve())
