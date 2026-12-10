"""Built-in source code and secret security scanner (AST + regex)."""

import ast
import re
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
    ReferenceItem,
)
from mcp_auditor.scanners.base import ScannerAdapter, ScannerOutput
from mcp_auditor.security.path_guard import safe_relative_path
from mcp_auditor.security.redaction import redact_text

TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java", ".kt",
    ".rb", ".php", ".c", ".cpp", ".h", ".hpp", ".yml", ".yaml", ".json",
    ".env", ".sh", ".toml", ".ini", ".cfg",
}

SECRET_RULES: list[tuple[str, str, re.Pattern[str], Severity]] = [
    ("SEC-001", "AWS Access Key ID exposed", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL),
    ("SEC-002", "GitHub Personal Access Token exposed", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), Severity.CRITICAL),
    ("SEC-003", "Private key material committed in repository", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), Severity.CRITICAL),
    ("SEC-004", "Stripe/API live or test secret key exposed", re.compile(r"\b(sk|pk)_(live|test)_[A-Za-z0-9]{12,}\b"), Severity.CRITICAL),
    ("SEC-005", "Hardcoded secret or password assignment", re.compile(
        r"(?i)\b(secret_key|jwt_secret|api_key|password|db_password)\s*=\s*['\"](?!\s*['\"])([^'\"]{8,})['\"]"
    ), Severity.HIGH),
    ("SEC-006", "Hardcoded JWT token exposed", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    ), Severity.HIGH),
]

CODE_PATTERN_RULES: list[tuple[str, str, re.Pattern[str], Severity, Confidence, str, str]] = [
    (
        "CODE-CORS-001",
        "Wildcard CORS origin configured",
        re.compile(r"(?i)(Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*[\"']|origins\s*=\s*[\"']\*[\"']|allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\])"),
        Severity.MEDIUM,
        Confidence.HIGH,
        "CWE-942",
        "Restrict CORS origins to an explicit allow-list of trusted domains.",
    ),
    (
        "CODE-DBG-001",
        "Debug mode or 0.0.0.0 binding detected",
        re.compile(r"(?i)(^\s*DEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True)"),
        Severity.MEDIUM,
        Confidence.HIGH,
        "CWE-489",
        "Disable debug mode in production and bind to 127.0.0.1 or configure via environment.",
    ),
    (
        "CODE-XSS-001",
        "Unsafe DOM HTML injection sink (innerHTML / dangerouslySetInnerHTML)",
        re.compile(r"(\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()"),
        Severity.HIGH,
        Confidence.MEDIUM,
        "CWE-79",
        "Use textContent or framework-native escaping, or sanitize with DOMPurify.",
    ),
]


class BuiltinCodeScanner(ScannerAdapter):
    """Zero-dependency built-in static code and secret scanner."""

    name = "mcp-auditor-builtin-code"

    def is_available(self) -> bool:
        return True

    def get_version(self) -> str | None:
        return "0.1.0"

    def scan(self, target: Path, timeout_seconds: int = 120, max_file_size: int = 2 * 1024 * 1024) -> ScannerOutput:
        start = time.monotonic()
        findings: list[FindingCreate] = []
        checks_passed = 0
        checks_failed = 0

        for file_path in iter_project_files(target):
            if file_path.suffix.lower() not in TEXT_EXTENSIONS and not file_path.name.startswith(".env"):
                continue
            if is_binary_file(file_path):
                continue
            try:
                if file_path.stat().st_size > max_file_size:
                    continue
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            rel_path = safe_relative_path(file_path, target)
            lines = content.splitlines()

            # 1. Secret scanning
            for lineno, line in enumerate(lines, start=1):
                for rule_id, title, pattern, sev in SECRET_RULES:
                    if pattern.search(line):
                        checks_failed += 1
                        findings.append(
                            FindingCreate(
                                rule_id=rule_id,
                                title=title,
                                description=f"Potential secret detected in {rel_path} at line {lineno}.",
                                category=AuditCategory.SECRETS,
                                severity=sev,
                                confidence=Confidence.HIGH,
                                status=FindingStatus.CONFIRMED if sev == Severity.CRITICAL else FindingStatus.SUSPECTED,
                                file_path=rel_path,
                                line_start=lineno,
                                line_end=lineno,
                                engine_name=self.name,
                                evidence=[
                                    EvidenceItem(
                                        evidence_type="code_snippet",
                                        content_redacted=redact_text(line.strip())[:200],
                                        location=f"{rel_path}:{lineno}",
                                    )
                                ],
                                suggested_fix="Remove hardcoded secret, rotate the credential, and load it from environment variables or a secret manager.",
                                references=[ReferenceItem(ref_type="CWE", ref_value="CWE-798")],
                            )
                        )

            # 2. Generic code pattern scanning
            for lineno, line in enumerate(lines, start=1):
                for rule_id, title, pattern, sev, conf, cwe, fix in CODE_PATTERN_RULES:
                    if rule_id == "CODE-XSS-001" and file_path.suffix.lower() not in (
                        ".js", ".jsx", ".ts", ".tsx", ".html", ".htm", ".vue", ".svelte"
                    ):
                        continue
                    if pattern.search(line):
                        checks_failed += 1
                        findings.append(
                            FindingCreate(
                                rule_id=rule_id,
                                title=title,
                                description=f"{title} in {rel_path}:{lineno}.",
                                category=AuditCategory.CODE_SECURITY,
                                severity=sev,
                                confidence=conf,
                                status=FindingStatus.SUSPECTED,
                                file_path=rel_path,
                                line_start=lineno,
                                line_end=lineno,
                                engine_name=self.name,
                                evidence=[
                                    EvidenceItem(
                                        evidence_type="code_snippet",
                                        content_redacted=redact_text(line.strip())[:200],
                                        location=f"{rel_path}:{lineno}",
                                    )
                                ],
                                suggested_fix=fix,
                                references=[ReferenceItem(ref_type="CWE", ref_value=cwe)],
                            )
                        )

            # 3. Python AST security checks
            if file_path.suffix.lower() == ".py":
                py_findings = self._scan_python_ast(content, rel_path, lines)
                checks_failed += len(py_findings)
                findings.extend(py_findings)
                if not py_findings:
                    checks_passed += 1

        duration_ms = int((time.monotonic() - start) * 1000)
        return ScannerOutput(
            engine=EngineExecutionRecord(
                engine_name=self.name,
                engine_version=self.get_version(),
                status=EngineStatus.COMPLETED,
                duration_ms=duration_ms,
            ),
            findings=findings,
            checks_passed=checks_passed,
            checks_failed=checks_failed,
        )

    def _scan_python_ast(
        self, source: str, rel_path: str, lines: list[str]
    ) -> list[FindingCreate]:
        findings: list[FindingCreate] = []
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return findings

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            func_name = self._call_name(node.func)
            lineno = getattr(node, "lineno", 1)
            snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""

            # subprocess.*(..., shell=True)
            if func_name.startswith("subprocess.") and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                findings.append(
                    FindingCreate(
                        rule_id="PY-CMD-001",
                        title="Subprocess invoked with shell=True",
                        description="Using shell=True enables shell command injection if any argument is untrusted.",
                        category=AuditCategory.CODE_SECURITY,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=lineno,
                        engine_name=self.name,
                        evidence=[
                            EvidenceItem(
                                evidence_type="code_snippet",
                                content_redacted=redact_text(snippet)[:200],
                                location=f"{rel_path}:{lineno}",
                            )
                        ],
                        suggested_fix="Pass an argument list with shell=False.",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-78")],
                    )
                )

            # os.system / eval / exec
            elif func_name in ("os.system", "eval", "exec"):
                findings.append(
                    FindingCreate(
                        rule_id="PY-CMD-002",
                        title=f"Dangerous dynamic execution call '{func_name}'",
                        description=f"Calling '{func_name}' can lead to arbitrary code or command execution.",
                        category=AuditCategory.CODE_SECURITY,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.SUSPECTED,
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=lineno,
                        engine_name=self.name,
                        evidence=[
                            EvidenceItem(
                                evidence_type="code_snippet",
                                content_redacted=redact_text(snippet)[:200],
                                location=f"{rel_path}:{lineno}",
                            )
                        ],
                        suggested_fix="Replace with subprocess.run(..., shell=False) or safe parsing (ast.literal_eval / json.loads).",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-94")],
                    )
                )

            # pickle.loads / yaml.load without SafeLoader
            elif func_name in ("pickle.loads", "pickle.load"):
                findings.append(
                    FindingCreate(
                        rule_id="PY-DESER-001",
                        title=f"Insecure deserialization via '{func_name}'",
                        description="Pickle deserialization of untrusted data allows arbitrary code execution.",
                        category=AuditCategory.CODE_SECURITY,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.SUSPECTED,
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=lineno,
                        engine_name=self.name,
                        evidence=[
                            EvidenceItem(
                                evidence_type="code_snippet",
                                content_redacted=redact_text(snippet)[:200],
                                location=f"{rel_path}:{lineno}",
                            )
                        ],
                        suggested_fix="Use JSON or another safe data serialization format instead of pickle.",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-502")],
                    )
                )

            elif func_name == "yaml.load" and not any(kw.arg == "Loader" for kw in node.keywords):
                findings.append(
                    FindingCreate(
                        rule_id="PY-DESER-002",
                        title="Unsafe yaml.load() without SafeLoader",
                        description="Calling yaml.load() without Loader=yaml.SafeLoader can execute arbitrary Python objects.",
                        category=AuditCategory.CODE_SECURITY,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=lineno,
                        engine_name=self.name,
                        evidence=[
                            EvidenceItem(
                                evidence_type="code_snippet",
                                content_redacted=redact_text(snippet)[:200],
                                location=f"{rel_path}:{lineno}",
                            )
                        ],
                        suggested_fix="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-502")],
                    )
                )

            # SQL injection indicator: cursor.execute(f"...") or cursor.execute("..." + x)
            elif func_name.endswith(".execute") and node.args:
                first_arg = node.args[0]
                if isinstance(first_arg, ast.JoinedStr) or (
                    isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, (ast.Add, ast.Mod))
                ):
                    findings.append(
                        FindingCreate(
                            rule_id="PY-SQLI-001",
                            title="Potential SQL injection via dynamic string formatting in execute()",
                            description="SQL query appears to be constructed with f-string or string concatenation/formatting.",
                            category=AuditCategory.CODE_SECURITY,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            status=FindingStatus.SUSPECTED,
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=lineno,
                            engine_name=self.name,
                            evidence=[
                                EvidenceItem(
                                    evidence_type="code_snippet",
                                    content_redacted=redact_text(snippet)[:200],
                                    location=f"{rel_path}:{lineno}",
                                )
                            ],
                            suggested_fix="Use parameterized queries / bound parameters instead of string interpolation.",
                            references=[ReferenceItem(ref_type="CWE", ref_value="CWE-89")],
                        )
                    )

            elif func_name in ("hashlib.md5", "hashlib.sha1"):
                used_for_sec = any(
                    kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                    for kw in node.keywords
                )
                if not used_for_sec:
                    findings.append(
                        FindingCreate(
                            rule_id="PY-CRYPTO-001",
                            title=f"Weak cryptographic hash '{func_name}'",
                            description="MD5 and SHA-1 are collision-vulnerable and unsafe for security/integrity checks.",
                            category=AuditCategory.CODE_SECURITY,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            status=FindingStatus.SUSPECTED,
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=lineno,
                            engine_name=self.name,
                            evidence=[
                                EvidenceItem(
                                    evidence_type="code_snippet",
                                    content_redacted=redact_text(snippet)[:200],
                                    location=f"{rel_path}:{lineno}",
                                )
                            ],
                            suggested_fix="Use SHA-256/SHA-3 (or Argon2/bcrypt for passwords), or pass usedforsecurity=False if non-security.",
                            references=[ReferenceItem(ref_type="CWE", ref_value="CWE-328")],
                        )
                    )

            elif func_name == "tempfile.mktemp":
                findings.append(
                    FindingCreate(
                        rule_id="PY-TEMP-001",
                        title="Insecure temporary file creation via tempfile.mktemp()",
                        description="tempfile.mktemp() is vulnerable to TOCTOU race conditions.",
                        category=AuditCategory.CODE_SECURITY,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=lineno,
                        engine_name=self.name,
                        evidence=[
                            EvidenceItem(
                                evidence_type="code_snippet",
                                content_redacted=redact_text(snippet)[:200],
                                location=f"{rel_path}:{lineno}",
                            )
                        ],
                        suggested_fix="Use tempfile.mkstemp() or tempfile.NamedTemporaryFile() instead.",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-377")],
                    )
                )

        return findings

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = BuiltinCodeScanner._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""
