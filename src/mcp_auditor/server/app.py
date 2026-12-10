"""MCP Auditor server entrypoint and tool definitions (official Python MCP SDK 2.x)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from mcp_auditor.audit.accessibility.auditor import run_accessibility_audit
from mcp_auditor.audit.code_security.builtin_scanner import BuiltinCodeScanner
from mcp_auditor.audit.code_security.git_history_scanner import GitHistorySecretScanner
from mcp_auditor.audit.compliance.india_auditor import run_india_compliance_audit
from mcp_auditor.audit.dark_patterns.auditor import run_dark_pattern_audit
from mcp_auditor.audit.dependencies.builtin_scanner import BuiltinDependencyAndInfraScanner
from mcp_auditor.audit.infrastructure.scanner import BuiltinInfrastructureScanner
from mcp_auditor.audit.mcp_security.auditor import (
    audit_mcp_tool_definitions,
    run_mcp_config_audit,
)
from mcp_auditor.audit.performance.auditor import run_performance_seo_audit
from mcp_auditor.audit.privacy.auditor import run_privacy_audit
from mcp_auditor.audit.production_readiness.auditor import run_production_readiness_audit
from mcp_auditor.audit.website_security.auditor import run_website_security_audit
from mcp_auditor.core.config import AuditorConfig
from mcp_auditor.core.discovery import discover_project
from mcp_auditor.core.enums import EngineStatus, ScanStatus
from mcp_auditor.core.models import EngineExecutionRecord, FindingCreate
from mcp_auditor.core.scoring import compute_domain_scores
from mcp_auditor.database.base import DatabaseManager
from mcp_auditor.database.models import Finding
from mcp_auditor.database.repository import AuditorRepository
from mcp_auditor.remediation.engine import (
    apply_approved_action,
    classify_safety,
    generate_patch_for_finding,
    rollback_action,
    sha256_file,
    sha256_text,
)
from mcp_auditor.reporting.generator import render_report
from mcp_auditor.scanners.external import (
    CiscoMcpScannerAdapter,
    GitleaksAdapter,
    SemgrepAdapter,
    SnykAgentScanAdapter,
    TrivyAdapter,
)
from mcp_auditor.scanners.zap_adapter import OwaspZapAdapter
from mcp_auditor.security.path_guard import validate_safe_path
from mcp_auditor.security.redaction import redact_text


def create_server(config: AuditorConfig | None = None) -> MCPServer:
    """Create and configure the MCP Auditor MCPServer instance."""
    cfg = config or AuditorConfig()
    db = DatabaseManager(cfg.resolved_database_url())
    db.init_db()

    mcp = MCPServer(
        name="mcp-auditor",
        title="MCP Auditor",
        description=(
            "AI-Powered MCP Security, Application Auditing, Website Compliance & "
            "Controlled Remediation Platform."
        ),
        version="0.1.0",
    )

    @mcp.tool(
        name="discover_project_targets",
        description=(
            "Discover languages, dependency manifests, MCP configuration files, "
            "infrastructure files, and available external scanners for a local project path."
        ),
    )
    def discover_project_targets(project_path: str) -> dict[str, Any]:
        root = validate_safe_path(project_path)
        if not root.is_dir():
            raise ValueError(f"Project path '{root}' is not a directory.")
        info = discover_project(root)
        external = [
            SemgrepAdapter(),
            GitleaksAdapter(),
            TrivyAdapter(),
            CiscoMcpScannerAdapter(),
            SnykAgentScanAdapter(),
        ]
        return {
            "root_path": str(info.root_path),
            "languages": info.languages,
            "manifests": info.manifests,
            "mcp_configs": info.mcp_configs,
            "infra_files": info.infra_files,
            "env_files": info.env_files,
            "source_files_count": info.source_files_count,
            "scanner_availability": {
                s.name: {"available": s.is_available(), "version": s.get_version()}
                for s in external
            },
        }

    @mcp.tool(
        name="audit_mcp_config",
        description=(
            "Audit an MCP client/server configuration JSON file (e.g. .mcp.json, "
            ".cursor/mcp.json, claude_desktop_config.json) for shell execution, unpinned "
            "packages, hardcoded secrets, and insecure transports."
        ),
    )
    def audit_mcp_config(config_path: str) -> dict[str, Any]:
        target = validate_safe_path(config_path)
        if not target.is_file():
            raise ValueError(f"Config file '{target}' does not exist.")
        root = target.parent
        output = run_mcp_config_audit(root, [target])
        scores = compute_domain_scores(output.findings, audited_domains={"mcp_infrastructure"})

        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=root.name, root_path=str(root), project_type="mcp_config")
            scan_run = repo.create_scan_run(proj.id, "mcp_config", {"config_path": str(target)})
            persisted = repo.complete_scan_run(
                scan_run,
                status=ScanStatus.COMPLETED,
                summary_scores=scores.model_dump(),
                checks_passed=output.checks_passed,
                checks_failed=output.checks_failed,
                checks_skipped=output.checks_skipped,
                engines=[output.engine],
                findings=output.findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "project_id": proj.id,
                "scores": scores.model_dump(),
                "checks_passed": output.checks_passed,
                "checks_failed": output.checks_failed,
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_mcp_tools",
        description=(
            "Audit a list of MCP tool definitions (name, description, inputSchema) for "
            "prompt injection, tool poisoning indicators, and high-privilege capabilities."
        ),
    )
    def audit_mcp_tools(tools: list[dict[str, Any]], project_name: str = "mcp-tools") -> dict[str, Any]:
        findings = audit_mcp_tool_definitions(tools)
        scores = compute_domain_scores(findings, audited_domains={"mcp_infrastructure"})
        engine = EngineExecutionRecord(
            engine_name="mcp-auditor-tool-inspector",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
        )
        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=project_name, project_type="mcp_tools")
            scan_run = repo.create_scan_run(proj.id, "mcp_tools", {"tools_count": len(tools)})
            persisted = repo.complete_scan_run(
                scan_run,
                status=ScanStatus.COMPLETED,
                summary_scores=scores.model_dump(),
                checks_passed=max(0, len(tools) - len(findings)),
                checks_failed=len(findings),
                checks_skipped=0,
                engines=[engine],
                findings=findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "tools_inspected": len(tools),
                "scores": scores.model_dump(),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_project",
        description=(
            "Run a comprehensive local project audit covering MCP configurations, source "
            "code security, hardcoded secrets, dependency manifests, and infrastructure files. "
            "Integrates external scanners (Semgrep, Gitleaks, Trivy, Cisco MCP, Snyk Agent) "
            "when installed and reports unavailable scanners honestly."
        ),
    )
    def audit_project(project_path: str, include_external: bool = True) -> dict[str, Any]:
        root = validate_safe_path(project_path)
        if not root.is_dir():
            raise ValueError(f"Project path '{root}' is not a directory.")

        info = discover_project(root)
        all_findings: list[FindingCreate] = []
        engines: list[EngineExecutionRecord] = []
        passed = 0
        failed = 0
        skipped = 0
        audited_domains: set[str] = {"application_code"}

        # 1. MCP configs
        if info.mcp_configs:
            audited_domains.add("mcp_infrastructure")
            mcp_out = run_mcp_config_audit(root, [root / p for p in info.mcp_configs])
            all_findings.extend(mcp_out.findings)
            engines.append(mcp_out.engine)
            passed += mcp_out.checks_passed
            failed += mcp_out.checks_failed
            skipped += mcp_out.checks_skipped

        # 2. Built-in code & secret scanner
        code_out = BuiltinCodeScanner().scan(
            root,
            timeout_seconds=cfg.subprocess_timeout_seconds,
            max_file_size=cfg.max_file_size_bytes,
        )
        all_findings.extend(code_out.findings)
        engines.append(code_out.engine)
        passed += code_out.checks_passed
        failed += code_out.checks_failed
        skipped += code_out.checks_skipped

        # 3. Built-in dependency & infra scanners
        deps_out = BuiltinDependencyAndInfraScanner().scan(
            root, timeout_seconds=cfg.subprocess_timeout_seconds
        )
        all_findings.extend(deps_out.findings)
        engines.append(deps_out.engine)
        passed += deps_out.checks_passed
        failed += deps_out.checks_failed
        skipped += deps_out.checks_skipped

        infra_out = BuiltinInfrastructureScanner().scan(
            root, timeout_seconds=cfg.subprocess_timeout_seconds
        )
        all_findings.extend(infra_out.findings)
        engines.append(infra_out.engine)
        passed += infra_out.checks_passed
        failed += infra_out.checks_failed
        skipped += infra_out.checks_skipped

        git_out = GitHistorySecretScanner().scan(
            root, timeout_seconds=cfg.subprocess_timeout_seconds
        )
        all_findings.extend(git_out.findings)
        engines.append(git_out.engine)
        passed += git_out.checks_passed
        failed += git_out.checks_failed
        skipped += git_out.checks_skipped

        # 4. External scanners (optional, never simulated)
        if include_external:
            for adapter in (
                SemgrepAdapter(),
                GitleaksAdapter(),
                TrivyAdapter(),
                CiscoMcpScannerAdapter(),
                SnykAgentScanAdapter(),
            ):
                ext_out = adapter.scan(root, timeout_seconds=cfg.subprocess_timeout_seconds)
                all_findings.extend(ext_out.findings)
                engines.append(ext_out.engine)
                passed += ext_out.checks_passed
                failed += ext_out.checks_failed
                skipped += ext_out.checks_skipped

        scores = compute_domain_scores(all_findings, audited_domains=audited_domains)
        has_unavailable = any(e.status != EngineStatus.COMPLETED for e in engines)
        scan_status = ScanStatus.PARTIAL if has_unavailable else ScanStatus.COMPLETED

        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=root.name, root_path=str(root), project_type="application")
            scan_run = repo.create_scan_run(proj.id, "full_project", {"include_external": include_external})
            persisted = repo.complete_scan_run(
                scan_run,
                status=scan_status,
                summary_scores=scores.model_dump(),
                checks_passed=passed,
                checks_failed=failed,
                checks_skipped=skipped,
                engines=engines,
                findings=all_findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "project_id": proj.id,
                "project_name": proj.name,
                "status": scan_status.value,
                "discovery": {
                    "languages": info.languages,
                    "manifests": info.manifests,
                    "mcp_configs": info.mcp_configs,
                    "infra_files": info.infra_files,
                    "source_files_count": info.source_files_count,
                },
                "checks": {"passed": passed, "failed": failed, "skipped": skipped},
                "engines": [e.model_dump() for e in engines],
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    def _run_scoped_adapters(
        root: Path,
        scan_type: str,
        adapters: list[Any],
    ) -> dict[str, Any]:
        all_findings: list[FindingCreate] = []
        engines: list[EngineExecutionRecord] = []
        passed = 0
        failed = 0
        skipped = 0
        for adapter in adapters:
            out = adapter.scan(root, timeout_seconds=cfg.subprocess_timeout_seconds)
            all_findings.extend(out.findings)
            engines.append(out.engine)
            passed += out.checks_passed
            failed += out.checks_failed
            skipped += out.checks_skipped

        scores = compute_domain_scores(all_findings, audited_domains={"application_code"})
        has_unavailable = any(e.status == EngineStatus.UNAVAILABLE for e in engines)
        scan_status = ScanStatus.PARTIAL if has_unavailable else ScanStatus.COMPLETED
        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=root.name, root_path=str(root), project_type="application")
            scan_run = repo.create_scan_run(proj.id, scan_type, {})
            persisted = repo.complete_scan_run(
                scan_run,
                status=scan_status,
                summary_scores=scores.model_dump(),
                checks_passed=passed,
                checks_failed=failed,
                checks_skipped=skipped,
                engines=engines,
                findings=all_findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "scan_type": scan_type,
                "status": scan_status.value,
                "engines": [e.model_dump() for e in engines],
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_code_security",
        description="Audit source code for vulnerabilities using built-in AST/pattern rules and optional Semgrep.",
    )
    def audit_code_security(project_path: str, include_semgrep: bool = True) -> dict[str, Any]:
        root = validate_safe_path(project_path)
        if not root.is_dir():
            raise ValueError(f"Project path '{root}' is not a directory.")
        adapters: list[Any] = [BuiltinCodeScanner()]
        if include_semgrep:
            adapters.append(SemgrepAdapter())
        return _run_scoped_adapters(root, "code_security", adapters)

    @mcp.tool(
        name="audit_dependencies",
        description="Audit dependency manifests and lockfiles for supply-chain risks and CVEs (built-in + optional Trivy).",
    )
    def audit_dependencies(project_path: str, include_trivy: bool = True) -> dict[str, Any]:
        root = validate_safe_path(project_path)
        if not root.is_dir():
            raise ValueError(f"Project path '{root}' is not a directory.")
        adapters: list[Any] = [BuiltinDependencyAndInfraScanner()]
        if include_trivy:
            adapters.append(TrivyAdapter())
        return _run_scoped_adapters(root, "dependencies", adapters)

    @mcp.tool(
        name="audit_secrets",
        description="Scan working tree and Git commit history for exposed secrets (built-in + optional Gitleaks).",
    )
    def audit_secrets(
        project_path: str,
        scan_git_history: bool = True,
        include_gitleaks: bool = True,
    ) -> dict[str, Any]:
        root = validate_safe_path(project_path)
        if not root.is_dir():
            raise ValueError(f"Project path '{root}' is not a directory.")
        adapters: list[Any] = [BuiltinCodeScanner()]
        if scan_git_history:
            adapters.append(GitHistorySecretScanner())
        if include_gitleaks:
            adapters.append(GitleaksAdapter())
        return _run_scoped_adapters(root, "secrets", adapters)

    @mcp.tool(
        name="audit_infrastructure",
        description="Audit Dockerfiles, Compose files, GitHub Actions workflows, and Terraform configs (built-in + optional Trivy).",
    )
    def audit_infrastructure(project_path: str, include_trivy: bool = True) -> dict[str, Any]:
        root = validate_safe_path(project_path)
        if not root.is_dir():
            raise ValueError(f"Project path '{root}' is not a directory.")
        adapters: list[Any] = [BuiltinInfrastructureScanner()]
        if include_trivy:
            adapters.append(TrivyAdapter())
        return _run_scoped_adapters(root, "infrastructure", adapters)

    @mcp.tool(
        name="audit_website_headers",
        description=(
            "Run passive HTTP security header, cookie, and CORS checks on an authorized URL. "
            "Requires authorized=True; localhost/loopback requires allow_local=True."
        ),
    )
    def audit_website_headers(
        url: str,
        authorized: bool = False,
        allow_local: bool = False,
    ) -> dict[str, Any]:
        return audit_website(
            url=url,
            authorized=authorized,
            allow_local=allow_local,
            check_exposed_paths=False,
            include_zap=False,
        )

    @mcp.tool(
        name="audit_website",
        description=(
            "Run authorized passive website security audit (security headers, cookies, CORS, "
            "exposed .env/.git, mixed content, and optional OWASP ZAP). Blocks unauthorized or SSRF targets."
        ),
    )
    def audit_website(
        url: str,
        authorized: bool = False,
        allow_local: bool = False,
        check_exposed_paths: bool = True,
        include_zap: bool = True,
    ) -> dict[str, Any]:
        web_out, meta = run_website_security_audit(
            url,
            authorized=authorized,
            allow_local=allow_local,
            check_exposed_paths=check_exposed_paths,
            timeout_seconds=cfg.http_timeout_seconds,
        )
        all_findings = list(web_out.findings)
        engines = [web_out.engine]
        passed = web_out.checks_passed
        failed = web_out.checks_failed
        skipped = web_out.checks_skipped

        if include_zap:
            zap_out = OwaspZapAdapter().scan_target(url, authorized=authorized, active=False)
            all_findings.extend(zap_out.findings)
            engines.append(zap_out.engine)
            passed += zap_out.checks_passed
            failed += zap_out.checks_failed
            skipped += zap_out.checks_skipped

        scores = compute_domain_scores(all_findings, audited_domains={"website_security"})
        has_unavailable = any(e.status != EngineStatus.COMPLETED for e in engines)
        scan_status = ScanStatus.PARTIAL if has_unavailable else ScanStatus.COMPLETED

        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=meta["final_url"], project_type="website")
            scan_run = repo.create_scan_run(proj.id, "website", {"url": url, "allow_local": allow_local})
            persisted = repo.complete_scan_run(
                scan_run,
                status=scan_status,
                summary_scores=scores.model_dump(),
                checks_passed=passed,
                checks_failed=failed,
                checks_skipped=skipped,
                engines=engines,
                findings=all_findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "url": meta["final_url"],
                "status_code": meta["status_code"],
                "status": scan_status.value,
                "limitations": meta["limitations"],
                "engines": [e.model_dump() for e in engines],
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_website_privacy",
        description=(
            "Audit an authorized website for Privacy Policy links, pre-selected consent boxes, "
            "un-gated third-party trackers, and form data-use notices."
        ),
    )
    def audit_website_privacy(
        url: str,
        authorized: bool = False,
        allow_local: bool = False,
        jurisdiction: str = "india_dpdp",
    ) -> dict[str, Any]:
        out = run_privacy_audit(
            url,
            authorized=authorized,
            allow_local=allow_local,
            jurisdiction=jurisdiction,
            timeout_seconds=cfg.http_timeout_seconds,
        )
        scores = compute_domain_scores(out.findings, audited_domains={"privacy_compliance"})
        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=url, project_type="website")
            scan_run = repo.create_scan_run(proj.id, "privacy", {"url": url, "jurisdiction": jurisdiction})
            persisted = repo.complete_scan_run(
                scan_run,
                status=ScanStatus.COMPLETED,
                summary_scores=scores.model_dump(),
                checks_passed=out.checks_passed,
                checks_failed=out.checks_failed,
                checks_skipped=out.checks_skipped,
                engines=[out.engine],
                findings=out.findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "jurisdiction": jurisdiction,
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_website_compliance",
        description=(
            "Run preliminary Indian legal & business website checks (DPDP Act 2023, IT Act 2000, "
            "E-Commerce Rules 2020, and optional Razorpay readiness checklist) on an authorized URL. "
            "Missing details produce INPUT_REQUIRED findings and are never fabricated."
        ),
    )
    def audit_website_compliance(
        url: str,
        authorized: bool = False,
        allow_local: bool = False,
        entity_type: str = "ecommerce",
        check_razorpay_readiness: bool = True,
    ) -> dict[str, Any]:
        out, meta = run_india_compliance_audit(
            url,
            authorized=authorized,
            allow_local=allow_local,
            entity_type=entity_type,
            check_razorpay_readiness=check_razorpay_readiness,
            timeout_seconds=cfg.http_timeout_seconds,
        )
        scores = compute_domain_scores(out.findings, audited_domains={"privacy_compliance"})
        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=url, project_type="website")
            scan_run = repo.create_scan_run(proj.id, "india_compliance", {"url": url, "entity_type": entity_type})
            persisted = repo.complete_scan_run(
                scan_run,
                status=ScanStatus.COMPLETED,
                summary_scores=scores.model_dump(),
                checks_passed=out.checks_passed,
                checks_failed=out.checks_failed,
                checks_skipped=out.checks_skipped,
                engines=[out.engine],
                findings=out.findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "disclaimer": meta["disclaimer"],
                "razorpay_readiness_checklist": meta["razorpay_readiness_checklist"],
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_dark_patterns",
        description=(
            "Inspect an authorized website for potential deceptive interface patterns "
            "(confirm shaming, false urgency, drip pricing, preselected add-ons)."
        ),
    )
    def audit_dark_patterns(
        url: str,
        authorized: bool = False,
        allow_local: bool = False,
    ) -> dict[str, Any]:
        out = run_dark_pattern_audit(
            url,
            authorized=authorized,
            allow_local=allow_local,
            timeout_seconds=cfg.http_timeout_seconds,
        )
        scores = compute_domain_scores(out.findings, audited_domains={"privacy_compliance"})
        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=url, project_type="website")
            scan_run = repo.create_scan_run(proj.id, "dark_patterns", {"url": url})
            persisted = repo.complete_scan_run(
                scan_run,
                status=ScanStatus.COMPLETED,
                summary_scores=scores.model_dump(),
                checks_passed=out.checks_passed,
                checks_failed=out.checks_failed,
                checks_skipped=out.checks_skipped,
                engines=[out.engine],
                findings=out.findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_accessibility",
        description=(
            "Run WCAG 2.2 AA baseline accessibility checks on an authorized URL. "
            "Lists issues requiring manual assistive-technology testing."
        ),
    )
    def audit_accessibility(
        url: str,
        authorized: bool = False,
        allow_local: bool = False,
    ) -> dict[str, Any]:
        out, meta = run_accessibility_audit(
            url,
            authorized=authorized,
            allow_local=allow_local,
            timeout_seconds=cfg.http_timeout_seconds,
        )
        scores = compute_domain_scores(out.findings, audited_domains={"accessibility"})
        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=url, project_type="website")
            scan_run = repo.create_scan_run(proj.id, "accessibility", {"url": url})
            persisted = repo.complete_scan_run(
                scan_run,
                status=ScanStatus.COMPLETED,
                summary_scores=scores.model_dump(),
                checks_passed=out.checks_passed,
                checks_failed=out.checks_failed,
                checks_skipped=out.checks_skipped,
                engines=[out.engine],
                findings=out.findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "wcag_target": meta["wcag_target"],
                "manual_testing_required": meta["manual_testing_required"],
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_performance_seo",
        description=(
            "Audit an authorized URL for SEO metadata, robots.txt, sitemap.xml, "
            "render-blocking scripts, and optional Lighthouse CLI."
        ),
    )
    def audit_performance_seo(
        url: str,
        authorized: bool = False,
        allow_local: bool = False,
        include_lighthouse: bool = True,
    ) -> dict[str, Any]:
        out, engines, meta = run_performance_seo_audit(
            url,
            authorized=authorized,
            allow_local=allow_local,
            include_lighthouse=include_lighthouse,
            timeout_seconds=cfg.http_timeout_seconds,
        )
        scores = compute_domain_scores(out.findings, audited_domains={"performance"})
        has_unavail = any(e.status != EngineStatus.COMPLETED for e in engines)
        status = ScanStatus.PARTIAL if has_unavail else ScanStatus.COMPLETED
        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=url, project_type="website")
            scan_run = repo.create_scan_run(proj.id, "performance_seo", {"url": url})
            persisted = repo.complete_scan_run(
                scan_run,
                status=status,
                summary_scores=scores.model_dump(),
                checks_passed=out.checks_passed,
                checks_failed=out.checks_failed,
                checks_skipped=out.checks_skipped,
                engines=engines,
                findings=out.findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "status": status.value,
                "metrics": meta,
                "engines": [e.model_dump() for e in engines],
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="audit_production_readiness",
        description="Inspect a local project for production-readiness indicators and generate a release checklist.",
    )
    def audit_production_readiness(project_path: str) -> dict[str, Any]:
        root = validate_safe_path(project_path)
        if not root.is_dir():
            raise ValueError(f"Project path '{root}' is not a directory.")
        out, meta = run_production_readiness_audit(root)
        scores = compute_domain_scores(out.findings, audited_domains={"production_readiness"})
        with db.session() as sess:
            repo = AuditorRepository(sess)
            proj = repo.get_or_create_project(name=root.name, root_path=str(root), project_type="application")
            scan_run = repo.create_scan_run(proj.id, "production_readiness", {})
            persisted = repo.complete_scan_run(
                scan_run,
                status=ScanStatus.COMPLETED,
                summary_scores=scores.model_dump(),
                checks_passed=out.checks_passed,
                checks_failed=out.checks_failed,
                checks_skipped=out.checks_skipped,
                engines=[out.engine],
                findings=out.findings,
            )
            return {
                "scan_run_id": scan_run.id,
                "checklist": meta["checklist"],
                "disclaimer": meta["disclaimer"],
                "scores": scores.model_dump(),
                "findings_count": len(persisted),
                "findings": [_finding_summary(f) for f in persisted],
            }

    @mcp.tool(
        name="get_audit_status",
        description="Get status, scores, and engine execution summary for a scan run.",
    )
    def get_audit_status(scan_run_id: str) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            scan_run = repo.get_scan_run(scan_run_id)
            if not scan_run:
                raise ValueError(f"ScanRun '{scan_run_id}' not found.")
            return {
                "scan_run_id": scan_run.id,
                "scan_type": scan_run.scan_type,
                "status": scan_run.status,
                "checks_passed": scan_run.checks_passed,
                "checks_failed": scan_run.checks_failed,
                "checks_skipped": scan_run.checks_skipped,
                "scores": scan_run.summary_scores,
                "findings_count": len(scan_run.findings),
                "engines": [
                    {
                        "engine_name": e.engine_name,
                        "status": e.status,
                        "duration_ms": e.duration_ms,
                        "error_message": e.error_message,
                    }
                    for e in scan_run.engines
                ],
            }

    @mcp.tool(
        name="compare_audit_runs",
        description="Compare two scan runs to show resolved findings, new findings, and remaining findings.",
    )
    def compare_audit_runs(baseline_run_id: str, current_run_id: str) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            base = repo.get_scan_run(baseline_run_id)
            curr = repo.get_scan_run(current_run_id)
            if not base or not curr:
                raise ValueError("Both baseline_run_id and current_run_id must exist.")
            base_fps = {f.fingerprint: f for f in base.findings}
            curr_fps = {f.fingerprint: f for f in curr.findings}
            resolved = [
                {"rule_id": f.rule_id, "title": f.title, "file_path": f.file_path}
                for fp, f in base_fps.items()
                if fp not in curr_fps
            ]
            new_findings = [
                {"rule_id": f.rule_id, "title": f.title, "file_path": f.file_path}
                for fp, f in curr_fps.items()
                if fp not in base_fps
            ]
            unchanged = [
                {"rule_id": f.rule_id, "title": f.title, "file_path": f.file_path}
                for fp, f in curr_fps.items()
                if fp in base_fps
            ]
            return {
                "baseline_run_id": baseline_run_id,
                "current_run_id": current_run_id,
                "resolved_count": len(resolved),
                "new_count": len(new_findings),
                "unchanged_count": len(unchanged),
                "resolved": resolved,
                "new": new_findings,
            }

    @mcp.tool(
        name="preview_fix",
        description="Preview the exact unified diff patch, safety level, and side effects for a remediation action.",
    )
    def preview_fix(action_id: str) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            action = repo.get_remediation_action(action_id)
            if not action:
                raise ValueError(f"RemediationAction '{action_id}' not found.")
            return {
                "action_id": action.id,
                "finding_id": action.finding_id,
                "safety_level": action.safety_level,
                "status": action.status,
                "target_file": action.target_file,
                "proposed_patch": action.proposed_patch,
                "side_effects": action.side_effects,
                "tests_required": action.tests_required,
                "verification_procedure": action.verification_procedure,
            }

    @mcp.tool(
        name="get_audit_findings",
        description="Retrieve persisted audit findings filtered by scan_run_id, severity, or category.",
    )
    def get_audit_findings(
        scan_run_id: str | None = None,
        severity: str | None = None,
        category: str | None = None,
    ) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            findings = repo.get_findings(
                scan_run_id=scan_run_id,
                severity=severity,
                category=category,
            )
            return {
                "count": len(findings),
                "findings": [_finding_summary(f) for f in findings],
            }

    @mcp.tool(
        name="generate_audit_report",
        description="Generate an evidence-backed audit report in json, markdown, html, or sarif format.",
    )
    def generate_audit_report(
        scan_run_id: str,
        report_format: str = "markdown",
        save_to_file: bool = False,
    ) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            scan_run = repo.get_scan_run(scan_run_id)
            if not scan_run:
                raise ValueError(f"ScanRun '{scan_run_id}' not found.")
            content = render_report(scan_run, report_format)
            output_path: str | None = None
            if save_to_file:
                ext = "sarif.json" if report_format.lower() == "sarif" else (
                    "md" if report_format.lower() == "markdown" else report_format.lower()
                )
                out_file = cfg.reports_dir() / f"report_{scan_run_id}.{ext}"
                out_file.write_text(content, encoding="utf-8")
                output_path = str(out_file)
            repo.record_report(scan_run_id, report_format.lower(), output_path)
            return {
                "scan_run_id": scan_run_id,
                "format": report_format.lower(),
                "output_path": output_path,
                "content": content,
            }

    @mcp.tool(
        name="generate_fix_plan",
        description=(
            "Generate a remediation plan for a scan run with safety levels, root causes, "
            "and exact unified diff patch previews where supported. Never modifies files."
        ),
    )
    def generate_fix_plan(scan_run_id: str) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            scan_run = repo.get_scan_run(scan_run_id)
            if not scan_run or not scan_run.project:
                raise ValueError(f"ScanRun '{scan_run_id}' not found.")
            if not scan_run.project.root_path:
                raise ValueError("Project has no local root_path for remediation.")

            root = validate_safe_path(scan_run.project.root_path)
            plan = repo.create_remediation_plan(scan_run.id, scan_run.project_id)
            actions_out: list[dict[str, Any]] = []

            for f in scan_run.findings:
                safety = classify_safety(f)
                patch, note = generate_patch_for_finding(f, root)
                action = repo.add_remediation_action(
                    plan.id,
                    f.id,
                    safety_level=safety.value,
                    root_cause=redact_text(f.description),
                    suggested_fix=redact_text(f.suggested_fix or note),
                    target_file=f.file_path,
                    proposed_patch=patch,
                    side_effects="Requires review and regression test execution before merging.",
                    tests_required=["Rescan target file", "Run project test suite"],
                    verification_procedure="Re-run MCP Auditor scan and verify finding is no longer reported.",
                )
                actions_out.append(
                    {
                        "action_id": action.id,
                        "finding_id": f.id,
                        "rule_id": f.rule_id,
                        "safety_level": action.safety_level,
                        "target_file": action.target_file,
                        "has_patch": patch is not None,
                        "proposed_patch": patch,
                        "suggested_fix": action.suggested_fix,
                    }
                )

            return {
                "plan_id": plan.id,
                "scan_run_id": scan_run.id,
                "actions_count": len(actions_out),
                "actions": actions_out,
            }

    @mcp.tool(
        name="approve_fix",
        description="Record explicit user approval or rejection for a remediation action.",
    )
    def approve_fix(
        action_id: str,
        decision: str = "approved",
        approver: str = "user",
        notes: str | None = None,
    ) -> dict[str, Any]:
        if decision not in ("approved", "rejected"):
            raise ValueError("decision must be 'approved' or 'rejected'.")
        with db.session() as sess:
            repo = AuditorRepository(sess)
            action = repo.get_remediation_action(action_id)
            if not action:
                raise ValueError(f"RemediationAction '{action_id}' not found.")
            finding = repo.get_finding(action.finding_id)
            patch_hash = sha256_text(action.proposed_patch or "")
            file_hash: str | None = None
            resolved_path: str | None = None
            if finding and action.target_file:
                scan_run = repo.get_scan_run(finding.scan_run_id)
                if scan_run and scan_run.project and scan_run.project.root_path:
                    root = validate_safe_path(scan_run.project.root_path)
                    target = validate_safe_path(root / action.target_file, allowed_root=root)
                    if target.is_file():
                        file_hash = sha256_file(target)
                        resolved_path = str(target)
            approval = repo.record_approval(
                action_id,
                decision,
                approver=approver,
                notes=notes,
                patch_sha256=patch_hash,
                file_sha256=file_hash,
                resolved_path=resolved_path,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
            return {
                "approval_id": approval.id,
                "action_id": action_id,
                "decision": decision,
                "approver": approver,
            }

    @mcp.tool(
        name="apply_approved_fix",
        description=(
            "Apply a remediation action ONLY if it has an explicit 'approved' record. "
            "Automatically creates a backup before modifying the target file."
        ),
    )
    def apply_approved_fix(action_id: str) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            action = repo.get_remediation_action(action_id)
            if not action:
                raise ValueError(f"RemediationAction '{action_id}' not found.")
            finding = repo.get_finding(action.finding_id)
            if not finding:
                raise ValueError("Associated finding not found.")
            scan_run = repo.get_scan_run(finding.scan_run_id)
            if not scan_run or not scan_run.project or not scan_run.project.root_path:
                raise ValueError("Project root_path not found.")
            root = validate_safe_path(scan_run.project.root_path)
            return apply_approved_action(repo, action, root, cfg.backups_dir())

    @mcp.tool(
        name="verify_fix",
        description="Re-scan the project to verify whether an applied remediation resolved the finding.",
    )
    def verify_fix(action_id: str) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            action = repo.get_remediation_action(action_id)
            if not action:
                raise ValueError(f"RemediationAction '{action_id}' not found.")
            finding = repo.get_finding(action.finding_id)
            if not finding:
                raise ValueError("Associated finding not found.")
            scan_run = repo.get_scan_run(finding.scan_run_id)
            if not scan_run or not scan_run.project or not scan_run.project.root_path:
                raise ValueError("Project root_path not found.")

            root = validate_safe_path(scan_run.project.root_path)
            rescan_findings = (
                BuiltinCodeScanner().scan(root, timeout_seconds=cfg.subprocess_timeout_seconds).findings
                + BuiltinInfrastructureScanner().scan(root, timeout_seconds=cfg.subprocess_timeout_seconds).findings
            )
            still_present = any(
                nf.rule_id == finding.rule_id and nf.file_path == finding.file_path
                for nf in rescan_findings
            )
            status = "failed" if still_present else "verified"
            if not still_present:
                finding.status = "resolved"
                action.status = "verified"

            ver = repo.record_verification(
                action_id,
                status=status,
                tests_output=f"Rescan completed: finding_still_present={still_present}",
            )
            return {
                "verification_id": ver.id,
                "action_id": action_id,
                "status": status,
                "finding_resolved": not still_present,
            }

    @mcp.tool(
        name="rollback_fix",
        description="Rollback an applied remediation action using its pre-edit backup.",
    )
    def rollback_fix(action_id: str) -> dict[str, Any]:
        with db.session() as sess:
            repo = AuditorRepository(sess)
            action = repo.get_remediation_action(action_id)
            if not action:
                raise ValueError(f"RemediationAction '{action_id}' not found.")
            finding = repo.get_finding(action.finding_id)
            if not finding:
                raise ValueError("Associated finding not found.")
            scan_run = repo.get_scan_run(finding.scan_run_id)
            if not scan_run or not scan_run.project or not scan_run.project.root_path:
                raise ValueError("Project root_path not found.")
            root = validate_safe_path(scan_run.project.root_path)
            return rollback_action(repo, action, root)

    return mcp


def _finding_summary(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "rule_id": f.rule_id,
        "title": f.title,
        "category": f.category,
        "severity": f.severity,
        "confidence": f.confidence,
        "status": f.status,
        "file_path": f.file_path,
        "line_start": f.line_start,
        "engine_name": f.engine_name,
        "manual_review_required": f.manual_review_required,
        "evidence": [
            {
                "type": ev.evidence_type,
                "content_redacted": ev.content_redacted,
                "location": ev.location,
            }
            for ev in f.evidence_items
        ],
    }


def main() -> None:
    """Run MCP Auditor over stdio transport."""
    server = create_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
