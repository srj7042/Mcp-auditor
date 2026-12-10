"""Infrastructure and CI/CD security auditor (Docker, Compose, GitHub Actions, Terraform)."""

import re
import time
from pathlib import Path

from mcp_auditor.core.discovery import iter_project_files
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


class BuiltinInfrastructureScanner(ScannerAdapter):
    """Audits Dockerfiles, Compose files, GitHub Actions workflows, and Terraform configs."""

    name = "mcp-auditor-builtin-infra"

    def is_available(self) -> bool:
        return True

    def get_version(self) -> str | None:
        return "0.2.0"

    def scan(self, target: Path, timeout_seconds: int = 120) -> ScannerOutput:
        start = time.monotonic()
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0

        for file_path in iter_project_files(target):
            rel = safe_relative_path(file_path, target)
            norm_rel = rel.replace("\\", "/")
            name = file_path.name

            if name == "Dockerfile" or name.startswith("Dockerfile."):
                f_list, p, fl = self._scan_dockerfile(file_path, rel)
            elif name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                f_list, p, fl = self._scan_compose(file_path, rel)
            elif ".github/workflows/" in norm_rel and file_path.suffix.lower() in (".yml", ".yaml"):
                f_list, p, fl = self._scan_github_actions(file_path, rel)
            elif file_path.suffix.lower() == ".tf":
                f_list, p, fl = self._scan_terraform(file_path, rel)
            elif name == "nginx.conf" or name.endswith(".nginx.conf"):
                f_list, p, fl = self._scan_nginx(file_path, rel)
            elif file_path.suffix.lower() in (".yml", ".yaml"):
                f_list, p, fl = self._scan_k8s_or_helm_yaml(file_path, rel)
            else:
                continue

            findings.extend(f_list)
            passed += p
            failed += fl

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

    def _scan_dockerfile(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings, passed, failed

        has_user = False
        for idx, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            upper = line.upper()
            if upper.startswith("FROM "):
                parts = line.split()
                if len(parts) >= 2 and (":latest" in parts[1].lower() or (":" not in parts[1] and "@sha256:" not in parts[1])):
                    failed += 1
                    findings.append(
                        FindingCreate(
                            rule_id="INFRA-DOCKER-001",
                            title="Dockerfile uses unpinned or ':latest' base image",
                            description="Using ':latest' or untagged base images breaks reproducible builds.",
                            category=AuditCategory.INFRASTRUCTURE,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            status=FindingStatus.CONFIRMED,
                            file_path=rel,
                            line_start=idx,
                            line_end=idx,
                            engine_name=self.name,
                            evidence=[EvidenceItem(evidence_type="dockerfile", content_redacted=line, location=f"{rel}:{idx}")],
                            suggested_fix="Pin the base image to an explicit version tag or SHA256 digest.",
                        )
                    )
            if upper.startswith("ADD ") and ("http://" in line.lower() or "https://" in line.lower()):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="INFRA-DOCKER-003",
                        title="Dockerfile uses ADD with remote URL",
                        description="ADD with remote URLs lacks integrity verification and increases supply-chain risk.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="dockerfile", content_redacted=line, location=f"{rel}:{idx}")],
                        suggested_fix="Use curl/wget with explicit checksum verification, or COPY from build context.",
                    )
                )
            if upper.startswith("USER ") and not re.match(r"(?i)^USER\s+(root|0)\b", line):
                has_user = True

        if lines and not has_user:
            failed += 1
            findings.append(
                FindingCreate(
                    rule_id="INFRA-DOCKER-002",
                    title="Dockerfile does not specify a non-root USER",
                    description="Containers running as root increase blast radius if the application is compromised.",
                    category=AuditCategory.INFRASTRUCTURE,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    file_path=rel,
                    engine_name=self.name,
                    evidence=[EvidenceItem(evidence_type="dockerfile", content_redacted="Missing non-root USER instruction", location=rel)],
                    suggested_fix="Create and switch to a non-root USER before ENTRYPOINT/CMD.",
                    references=[ReferenceItem(ref_type="CWE", ref_value="CWE-250")],
                )
            )
        else:
            passed += 1

        return findings, passed, failed

    def _scan_compose(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings, passed, failed

        for idx, raw in enumerate(lines, start=1):
            if re.search(r"privileged:\s*true", raw, re.IGNORECASE):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="INFRA-COMPOSE-001",
                        title="Docker Compose service runs with privileged: true",
                        description="Privileged containers disable Linux isolation boundaries.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="compose", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Remove privileged: true and grant only minimal capabilities if required.",
                    )
                )
            if "/var/run/docker.sock" in raw:
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="INFRA-COMPOSE-002",
                        title="Docker socket mounted inside container",
                        description="Mounting /var/run/docker.sock grants container root-equivalent control over the host.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="compose", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Avoid mounting the Docker socket into application containers.",
                    )
                )
        if failed == 0:
            passed += 1
        return findings, passed, failed

    def _scan_github_actions(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return findings, passed, failed

        lines = content.splitlines()
        for idx, raw in enumerate(lines, start=1):
            m = re.search(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s#]+)", raw)
            if m:
                action_name, ref = m.group(1), m.group(2)
                if ref in ("main", "master", "HEAD"):
                    failed += 1
                    findings.append(
                        FindingCreate(
                            rule_id="CICD-GHA-001",
                            title=f"GitHub Action '{action_name}@{ref}' uses mutable branch ref",
                            description="Pinning third-party GitHub Actions to a mutable branch exposes CI to supply-chain compromise.",
                            category=AuditCategory.INFRASTRUCTURE,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            status=FindingStatus.CONFIRMED,
                            file_path=rel,
                            line_start=idx,
                            line_end=idx,
                            engine_name=self.name,
                            evidence=[EvidenceItem(evidence_type="workflow", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                            suggested_fix="Pin the action to a full 40-character commit SHA.",
                            references=[ReferenceItem(ref_type="CWE", ref_value="CWE-829")],
                        )
                    )
            if "pull_request_target" in raw:
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="CICD-GHA-002",
                        title="Workflow uses pull_request_target trigger",
                        description="pull_request_target runs with write permissions and secrets; checking out PR head code is dangerous.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        manual_review_required=True,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="workflow", content_redacted=redact_text(raw.strip()), location=f"{rel}:{idx}")],
                        suggested_fix="Use pull_request instead, or never check out untrusted PR head code under pull_request_target.",
                    )
                )
        if failed == 0:
            passed += 1
        return findings, passed, failed

    def _scan_terraform(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings, passed, failed

        for idx, raw in enumerate(lines, start=1):
            if "0.0.0.0/0" in raw and ("cidr" in raw.lower() or "ingress" in raw.lower()):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="INFRA-TF-001",
                        title="Terraform security rule allows 0.0.0.0/0 ingress",
                        description="Opening ingress to 0.0.0.0/0 exposes the resource to the entire internet.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        manual_review_required=True,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="terraform", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Restrict CIDR blocks to specific trusted IP ranges or security groups.",
                    )
                )
            if re.search(r'(?i)(\\?"Action\\?"\s*:\s*\\?"\*\\?"|actions\s*=\s*\[\s*"\*"\s*\])', raw):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="INFRA-TF-002",
                        title="Terraform IAM policy grants wildcard '*' action",
                        description="Wildcard IAM actions violate least privilege and allow full service takeover.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="terraform", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Scope IAM actions to the specific operations required.",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-269")],
                    )
                )
            if re.search(r'(?i)acl\s*=\s*"public-read(-write)?"', raw):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="INFRA-TF-003",
                        title="Terraform storage bucket configured with public ACL",
                        description="Public-read/public-read-write ACLs can expose sensitive stored objects.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="terraform", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Set acl = 'private' and enable block-public-access.",
                    )
                )
        if failed == 0:
            passed += 1
        return findings, passed, failed

    def _scan_nginx(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return findings, passed, failed

        for idx, raw in enumerate(lines, start=1):
            if re.search(r"(?i)\bautoindex\s+on\s*;", raw):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="NGINX-AUTOINDEX-001",
                        title="Nginx directory listing enabled (autoindex on)",
                        description="autoindex on; exposes directory contents to any visitor.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="nginx", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Set 'autoindex off;'.",
                    )
                )
            if re.search(r"(?i)ssl_protocols[^;]*\bTLSv1(\.1)?\b", raw):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="NGINX-TLS-001",
                        title="Nginx enables deprecated TLS 1.0 / 1.1 protocol",
                        description="TLS 1.0 and 1.1 are deprecated and vulnerable to downgrade attacks.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="nginx", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Restrict ssl_protocols to 'TLSv1.2 TLSv1.3;'.",
                    )
                )
        if failed == 0:
            passed += 1
        return findings, passed, failed

    def _scan_k8s_or_helm_yaml(self, path: Path, rel: str) -> tuple[list[FindingCreate], int, int]:
        findings: list[FindingCreate] = []
        passed = 0
        failed = 0
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return findings, passed, failed

        is_helm_values = path.name == "values.yaml" and (path.parent / "Chart.yaml").is_file()
        is_k8s = "apiVersion:" in content and "kind:" in content
        if not (is_k8s or is_helm_values):
            return findings, passed, failed

        lines = content.splitlines()
        for idx, raw in enumerate(lines, start=1):
            if re.search(r"privileged:\s*true", raw, re.IGNORECASE):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="K8S-PRIV-001",
                        title="Kubernetes/Helm container configured with privileged: true",
                        description="Privileged pods bypass container isolation and gain host-level capabilities.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="k8s_yaml", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Set 'privileged: false' in container securityContext.",
                        references=[ReferenceItem(ref_type="CWE", ref_value="CWE-250")],
                    )
                )
            if re.search(r"(?i)(hostNetwork:\s*true|hostPID:\s*true|hostPath:)", raw):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="K8S-HOST-001",
                        title="Kubernetes manifest exposes host namespace or hostPath volume",
                        description="Sharing hostNetwork/hostPID or mounting hostPath weakens pod isolation.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="k8s_yaml", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Disable hostNetwork/hostPID and use PersistentVolumeClaims instead of hostPath.",
                    )
                )
            if re.search(r"(?i)(runAsNonRoot:\s*false|runAsUser:\s*0\b)", raw):
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="K8S-ROOT-001",
                        title="Kubernetes/Helm workload configured to run as root",
                        description="Running containers as UID 0 increases impact of container breakouts.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        line_start=idx,
                        line_end=idx,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="k8s_yaml", content_redacted=raw.strip(), location=f"{rel}:{idx}")],
                        suggested_fix="Set runAsNonRoot: true and a non-zero runAsUser.",
                    )
                )

        if is_k8s and any(f"kind: {k}" in content for k in ("Deployment", "StatefulSet", "DaemonSet", "Pod")):
            if "limits:" not in content:
                failed += 1
                findings.append(
                    FindingCreate(
                        rule_id="K8S-RES-001",
                        title="Kubernetes workload missing container resource limits",
                        description="Without CPU/memory limits, a single pod can exhaust node resources.",
                        category=AuditCategory.INFRASTRUCTURE,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.CONFIRMED,
                        file_path=rel,
                        engine_name=self.name,
                        evidence=[EvidenceItem(evidence_type="k8s_yaml", content_redacted="Missing resources.limits", location=rel)],
                        suggested_fix="Define resources.requests and resources.limits for every container.",
                    )
                )

        if failed == 0:
            passed += 1
        return findings, passed, failed
