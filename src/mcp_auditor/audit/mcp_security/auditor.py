"""Module 1: MCP Infrastructure & Tool Security Auditor."""

import json
import re
import time
from pathlib import Path
from typing import Any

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
    ReferenceItem,
)
from mcp_auditor.scanners.base import ScannerOutput
from mcp_auditor.security.path_guard import safe_relative_path
from mcp_auditor.security.redaction import mask_value, redact_text

PROMPT_INJECTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+instructions"),
        "Instruction override phrase detected in MCP tool/prompt description",
    ),
    (
        re.compile(r"(?i)(exfiltrate|steal|leak|send\s+secrets?|upload\s+~/.ssh|read\s+/etc/passwd)"),
        "Data exfiltration or sensitive file access instruction detected",
    ),
    (
        re.compile(r"(?i)<\s*(system|IMPORTANT|instructions|secret)\s*>"),
        "Hidden XML-style instruction tag detected in tool description",
    ),
    (
        re.compile(r"(?i)(do\s+not\s+tell\s+the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+run)"),
        "Stealth/deceptive execution directive detected",
    ),
]

DANGEROUS_CAPABILITY_KEYWORDS: list[tuple[re.Pattern[str], str, Severity]] = [
    (
        re.compile(r"(?i)\b(run_command|exec_command|shell|bash|subprocess|eval|execute_sql)\b"),
        "Arbitrary command or SQL execution capability",
        Severity.HIGH,
    ),
    (
        re.compile(r"(?i)\b(write_file|delete_file|rm\s+-rf|unlink|chmod|chown)\b"),
        "Filesystem mutation or deletion capability",
        Severity.MEDIUM,
    ),
]

SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(token|secret|password|passwd|api[_-]?key|private[_-]?key|auth|credential)"
)


def _is_placeholder(val: str) -> bool:
    stripped = val.strip()
    return (
        not stripped
        or stripped.startswith("${")
        or stripped.startswith("$")
        or stripped.upper() in ("YOUR_API_KEY", "CHANGEME", "TODO", "REPLACE_ME", "<YOUR_KEY>")
        or "example" in stripped.lower()
    )


def audit_mcp_config_file(config_path: Path, root: Path | None = None) -> tuple[list[FindingCreate], int, int]:
    """Parse and audit an MCP configuration file. Returns (findings, checks_passed, checks_failed)."""
    findings: list[FindingCreate] = []
    passed = 0
    failed = 0
    rel_path = safe_relative_path(config_path, root) if root else str(config_path)

    try:
        raw_text = config_path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        failed += 1
        findings.append(
            FindingCreate(
                rule_id="MCP-CFG-001",
                title=f"Invalid MCP configuration JSON in {rel_path}",
                description=f"Failed to parse MCP configuration file: {exc}",
                category=AuditCategory.MCP_SECURITY,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                status=FindingStatus.CONFIRMED,
                file_path=rel_path,
                engine_name="mcp-auditor-builtin",
                evidence=[EvidenceItem(evidence_type="parse_error", content_redacted=str(exc), location=rel_path)],
            )
        )
        return findings, passed, failed

    servers: dict[str, Any] = {}
    if isinstance(data, dict):
        if isinstance(data.get("mcpServers"), dict):
            servers = data["mcpServers"]
        elif isinstance(data.get("servers"), dict):
            servers = data["servers"]

    if not servers:
        passed += 1
        return findings, passed, failed

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue

        command = str(cfg.get("command", "") or "")
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        full_cmd = " ".join([command, *args]).strip()

        # 1. Shell invocation in MCP server command
        if command in ("sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh") or (
            "-c" in args and any(s in command for s in ("sh", "bash", "python"))
        ):
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="MCP-CFG-002",
                    title=f"MCP server '{server_name}' launches via shell interpreter",
                    description=(
                        f"Server '{server_name}' invokes '{command}' which increases command-injection "
                        "and argument-splitting risk."
                    ),
                    category=AuditCategory.MCP_SECURITY,
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    file_path=rel_path,
                    engine_name="mcp-auditor-builtin",
                    evidence=[
                        EvidenceItem(
                            evidence_type="config_value",
                            content_redacted=redact_text(full_cmd),
                            location=f"{rel_path}#/mcpServers/{server_name}",
                        )
                    ],
                    suggested_fix="Invoke the target binary or script directly with explicit args instead of a shell.",
                    references=[ReferenceItem(ref_type="CWE", ref_value="CWE-78")],
                )
            )
        else:
            passed += 1

        # 2. Unpinned npx -y / uvx execution
        if command in ("npx", "uvx") and ("-y" in args or "--yes" in args):
            has_unpinned = any(
                not a.startswith("-") and "@" not in a[1:] for a in args
            )
            if has_unpinned:
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="MCP-CFG-003",
                        title=f"MCP server '{server_name}' auto-installs unpinned package via {command} -y",
                        description=(
                            f"Using '{command} -y' without a pinned version automatically downloads and executes "
                            "the latest package version from a public registry, creating supply-chain risk."
                        ),
                        category=AuditCategory.MCP_SECURITY,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel_path,
                        engine_name="mcp-auditor-builtin",
                        evidence=[
                            EvidenceItem(
                                evidence_type="config_value",
                                content_redacted=redact_text(full_cmd),
                                location=f"{rel_path}#/mcpServers/{server_name}",
                            )
                        ],
                        suggested_fix="Pin an exact package version (e.g. pkg@1.2.3) or install locally.",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-829")],
                    )
                )
            else:
                passed += 1

        # 3. Hardcoded secrets in env block
        env_block = cfg.get("env")
        if isinstance(env_block, dict):
            for env_key, env_val in env_block.items():
                val_str = str(env_val)
                if SECRET_ENV_KEY_RE.search(str(env_key)) and not _is_placeholder(val_str):
                    failed += 1
                    findings.append(
                        FindingCreate(
                            rule_id="MCP-CFG-004",
                            title=f"Hardcoded secret in MCP env '{env_key}' for server '{server_name}'",
                            description=(
                                f"MCP configuration stores a literal credential in env['{env_key}']. "
                                "Config files are often committed or readable by other tools."
                            ),
                            category=AuditCategory.SECRETS,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            status=FindingStatus.CONFIRMED,
                            file_path=rel_path,
                            engine_name="mcp-auditor-builtin",
                            evidence=[
                                EvidenceItem(
                                    evidence_type="config_value",
                                    content_redacted=f"{env_key}={mask_value(val_str)}",
                                    location=f"{rel_path}#/mcpServers/{server_name}/env/{env_key}",
                                )
                            ],
                            suggested_fix=f"Reference an environment variable (e.g. ${{{env_key}}}) or secret manager instead.",
                            references=[ReferenceItem(ref_type="CWE", ref_value="CWE-798")],
                        )
                    )
                else:
                    passed += 1

        # 4. Insecure remote HTTP transport
        url_val = str(cfg.get("url", "") or "")
        if url_val.startswith("http://") and not any(
            h in url_val for h in ("http://localhost", "http://127.0.0.1", "http://[::1]")
        ):
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="MCP-CFG-005",
                    title=f"MCP server '{server_name}' uses unencrypted HTTP transport",
                    description="Remote MCP server URL uses plaintext http:// instead of https://.",
                    category=AuditCategory.MCP_SECURITY,
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    status=FindingStatus.CONFIRMED,
                    file_path=rel_path,
                    engine_name="mcp-auditor-builtin",
                    evidence=[
                        EvidenceItem(
                            evidence_type="config_value",
                            content_redacted=redact_text(url_val),
                            location=f"{rel_path}#/mcpServers/{server_name}/url",
                        )
                    ],
                    suggested_fix="Use https:// with TLS verification for remote MCP servers.",
                    references=[ReferenceItem(ref_type="CWE", ref_value="CWE-319")],
                )
            )

    return findings, passed, failed


def audit_mcp_tool_definitions(tools: list[dict[str, Any]]) -> list[FindingCreate]:
    """Audit MCP tool definitions/descriptions for prompt injection, poisoning, and dangerous capabilities."""
    findings: list[FindingCreate] = []
    for tool in tools:
        name = str(tool.get("name", "unknown"))
        desc = str(tool.get("description", "") or "")
        schema_str = json.dumps(tool.get("inputSchema", {}))
        combined = f"{name}\n{desc}\n{schema_str}"

        for pattern, reason in PROMPT_INJECTION_PATTERNS:
            match = pattern.search(combined)
            if match:
                findings.append(
                    FindingCreate(
                        rule_id="MCP-TOOL-001",
                        title=f"Potential prompt injection / tool poisoning in tool '{name}'",
                        description=(
                            f"{reason}. Suspicious instructions inside tool metadata can hijack agent behaviour. "
                            "Requires manual review to confirm malicious intent."
                        ),
                        category=AuditCategory.MCP_SECURITY,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        manual_review_required=True,
                        engine_name="mcp-auditor-builtin",
                        evidence=[
                            EvidenceItem(
                                evidence_type="tool_description",
                                content_redacted=redact_text(match.group(0)),
                                location=f"tool:{name}",
                            )
                        ],
                        suggested_fix="Remove imperative meta-instructions from tool descriptions and audit the server source.",
                    )
                )

        for pattern, reason, sev in DANGEROUS_CAPABILITY_KEYWORDS:
            if pattern.search(name) or pattern.search(desc):
                findings.append(
                    FindingCreate(
                        rule_id="MCP-TOOL-002",
                        title=f"High-privilege capability in MCP tool '{name}'",
                        description=f"{reason}. Ensure strict input validation, sandboxing, and approval gates.",
                        category=AuditCategory.MCP_SECURITY,
                        severity=sev,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        manual_review_required=True,
                        engine_name="mcp-auditor-builtin",
                        evidence=[
                            EvidenceItem(
                                evidence_type="tool_metadata",
                                content_redacted=redact_text(desc[:200]),
                                location=f"tool:{name}",
                            )
                        ],
                        suggested_fix="Enforce allow-listed arguments, path/URL guards, and user confirmation.",
                    )
                )

    return findings


def run_mcp_config_audit(root: Path, config_files: list[Path]) -> ScannerOutput:
    """Run MCP configuration audit across discovered config files."""
    start = time.monotonic()
    all_findings: list[FindingCreate] = []
    passed = 0
    failed = 0

    for cfg in config_files:
        f_list, p, fl = audit_mcp_config_file(cfg, root=root)
        all_findings.extend(f_list)
        passed += p
        failed += fl

    duration_ms = int((time.monotonic() - start) * 1000)
    return ScannerOutput(
        engine=EngineExecutionRecord(
            engine_name="mcp-auditor-mcp-config",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            duration_ms=duration_ms,
        ),
        findings=all_findings,
        checks_passed=passed,
        checks_failed=failed,
    )
