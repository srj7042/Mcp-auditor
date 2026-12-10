"""Core enumerations for MCP Auditor."""

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(StrEnum):
    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"
    UNVERIFIED = "unverified"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    EXCLUDED = "excluded"
    INPUT_REQUIRED = "input_required"


class SafetyLevel(StrEnum):
    SAFE = "safe"
    REVIEW_REQUIRED = "review_required"
    HIGH_RISK = "high_risk"
    MANUAL = "manual"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class EngineStatus(StrEnum):
    COMPLETED = "completed"
    UNAVAILABLE = "unavailable"
    NOT_CONFIGURED = "not_configured"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    SKIPPED = "skipped"


class AuditCategory(StrEnum):
    MCP_SECURITY = "mcp_security"
    CODE_SECURITY = "code_security"
    DEPENDENCIES = "dependencies"
    SECRETS = "secrets"
    INFRASTRUCTURE = "infrastructure"
    WEBSITE_SECURITY = "website_security"
    API_SECURITY = "api_security"
    PRIVACY = "privacy"
    COMPLIANCE = "compliance"
    DARK_PATTERNS = "dark_patterns"
    ACCESSIBILITY = "accessibility"
    PERFORMANCE = "performance"
    SEO = "seo"
    PRODUCTION_READINESS = "production_readiness"
