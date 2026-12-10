"""Secret redaction utilities to ensure raw secrets never appear in logs, DB, or reports."""

import re

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # AWS access keys
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA[REDACTED]"),
    # GitHub tokens
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), r"\1_[REDACTED]"),
    # OpenAI / Anthropic / Stripe / Slack / generic sk- keys
    (re.compile(r"\b(sk|pk)_(live|test)_[A-Za-z0-9]{12,}\b"), r"\1_\2_[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "sk-[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "xox-[REDACTED]"),
    # JWTs
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    # Bearer tokens
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1[REDACTED]"),
    # Connection strings with credentials
    (
        re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^:\s/]+:)[^@\s]+(@)"),
        r"\1[REDACTED]\2",
    ),
    # Key=value or key: value assignments for secret-like names (including prefixed env vars like DB_PASSWORD)
    (
        re.compile(
            r"(?i)\b([a-z0-9_]*(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|password|passwd|pwd|private[_-]?key|db[_-]?pass|secret|token))"
            r"(\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})(['\"]?)"
        ),
        r"\1\2[REDACTED]\4",
    ),
]


def redact_text(text: str) -> str:
    """Redact known secret patterns from text."""
    if not text:
        return text
    result = text
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def sanitize_untrusted_text(text: str, max_len: int = 300) -> str:
    """Redact secrets, strip control characters, and truncate untrusted target text."""
    if not text:
        return text
    redacted = redact_text(text)
    cleaned = "".join(ch if (ch == " " or (ord(ch) >= 32 and ord(ch) != 127)) else " " for ch in redacted)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def mask_value(value: str, visible_prefix: int = 4) -> str:
    """Mask a specific secret value, keeping at most a short prefix."""
    if not value:
        return "[REDACTED]"
    if len(value) <= visible_prefix + 2:
        return "[REDACTED]"
    return f"{value[:visible_prefix]}...[REDACTED]"
