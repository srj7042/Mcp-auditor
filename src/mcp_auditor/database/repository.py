"""Repository layer for persisting and querying MCP Auditor entities."""

import hashlib
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from mcp_auditor.core.enums import ScanStatus
from mcp_auditor.core.models import EngineExecutionRecord, FindingCreate
from mcp_auditor.database.models import (
    AuditHistory,
    AuditReport,
    ComplianceRule,
    ComplianceRuleVersion,
    ConfigurationProfile,
    Finding,
    FindingEvidence,
    FindingReference,
    FixApproval,
    Project,
    RemediationAction,
    RemediationPlan,
    ScanExclusion,
    ScannerEngine,
    ScanRun,
    TestExecutionApproval,
    VerificationRun,
)
from mcp_auditor.security.redaction import redact_text


def compute_fingerprint(f: FindingCreate) -> str:
    """Compute a deterministic fingerprint from rule_id, normalized path, and redacted snippet.

    Note: Fingerprints changed from v0.1.0 (which used line_start + title) so line shifts
    don't break deduplication and raw secrets are never hashed.
    """
    norm_path = (f.file_path or "").replace("\\", "/").strip()
    snippet = f.evidence[0].content_redacted if f.evidence else f.title
    redacted_snippet = redact_text(snippet).strip()
    raw = f"{f.rule_id}|{norm_path}|{redacted_snippet}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


class AuditorRepository:
    """Data access layer operating on an active SQLAlchemy Session."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get_or_create_project(
        self, name: str, root_path: str | None = None, project_type: str = "application"
    ) -> Project:
        if root_path:
            existing = self.session.scalar(select(Project).where(Project.root_path == root_path))
            if existing:
                return existing
        project = Project(name=name, root_path=root_path, project_type=project_type)
        self.session.add(project)
        self.session.flush()
        return project

    def create_scan_run(
        self,
        project_id: str,
        scan_type: str,
        config_snapshot: dict | None = None,
    ) -> ScanRun:
        scan_run = ScanRun(
            project_id=project_id,
            scan_type=scan_type,
            status=ScanStatus.RUNNING.value,
            config_snapshot=config_snapshot or {},
        )
        self.session.add(scan_run)
        self.session.flush()
        return scan_run

    def complete_scan_run(
        self,
        scan_run: ScanRun,
        *,
        status: ScanStatus,
        summary_scores: dict,
        checks_passed: int,
        checks_failed: int,
        checks_skipped: int,
        engines: list[EngineExecutionRecord],
        findings: list[FindingCreate],
    ) -> list[Finding]:
        scan_run.status = status.value
        scan_run.completed_at = datetime.now(UTC)
        scan_run.summary_scores = summary_scores
        scan_run.checks_passed = checks_passed
        scan_run.checks_failed = checks_failed
        scan_run.checks_skipped = checks_skipped

        for eng in engines:
            self.session.add(
                ScannerEngine(
                    scan_run_id=scan_run.id,
                    engine_name=eng.engine_name,
                    engine_version=eng.engine_version,
                    status=eng.status.value,
                    duration_ms=eng.duration_ms,
                    error_message=redact_text(eng.error_message) if eng.error_message else None,
                )
            )

        persisted_findings: list[Finding] = []
        for f in findings:
            db_finding = Finding(
                scan_run_id=scan_run.id,
                project_id=scan_run.project_id,
                rule_id=f.rule_id,
                title=redact_text(f.title),
                description=redact_text(f.description),
                category=f.category.value,
                severity=f.severity.value,
                confidence=f.confidence.value,
                status=f.status.value,
                exploitability=f.exploitability,
                impact=f.impact,
                evidence_quality=f.evidence_quality,
                remediation_difficulty=f.remediation_difficulty,
                standard=f.standard,
                file_path=f.file_path,
                line_start=f.line_start,
                line_end=f.line_end,
                manual_review_required=f.manual_review_required,
                engine_name=f.engine_name,
                suggested_fix=redact_text(f.suggested_fix) if f.suggested_fix else None,
                fingerprint=compute_fingerprint(f),
            )
            self.session.add(db_finding)
            self.session.flush()

            for ev in f.evidence:
                self.session.add(
                    FindingEvidence(
                        finding_id=db_finding.id,
                        evidence_type=ev.evidence_type,
                        content_redacted=redact_text(ev.content_redacted),
                        location=ev.location,
                        metadata_json=ev.metadata,
                    )
                )

            for ref in f.references:
                self.session.add(
                    FindingReference(
                        finding_id=db_finding.id,
                        ref_type=ref.ref_type,
                        ref_value=ref.ref_value,
                        url=ref.url,
                    )
                )

            persisted_findings.append(db_finding)

        self.log_history("scan_run", scan_run.id, "completed", {"findings_count": len(findings)})
        self.session.flush()
        return persisted_findings

    def get_scan_run(self, scan_run_id: str) -> ScanRun | None:
        stmt = (
            select(ScanRun)
            .where(ScanRun.id == scan_run_id)
            .options(
                selectinload(ScanRun.project),
                selectinload(ScanRun.engines),
                selectinload(ScanRun.findings).selectinload(Finding.evidence_items),
                selectinload(ScanRun.findings).selectinload(Finding.references),
            )
        )
        return self.session.scalar(stmt)

    def get_findings(
        self,
        *,
        scan_run_id: str | None = None,
        project_id: str | None = None,
        severity: str | None = None,
        category: str | None = None,
    ) -> list[Finding]:
        stmt = select(Finding).options(
            selectinload(Finding.evidence_items),
            selectinload(Finding.references),
        )
        if scan_run_id:
            stmt = stmt.where(Finding.scan_run_id == scan_run_id)
        if project_id:
            stmt = stmt.where(Finding.project_id == project_id)
        if severity:
            stmt = stmt.where(Finding.severity == severity)
        if category:
            stmt = stmt.where(Finding.category == category)
        stmt = stmt.order_by(Finding.created_at.desc())
        return list(self.session.scalars(stmt).all())

    def get_finding(self, finding_id: str) -> Finding | None:
        stmt = (
            select(Finding)
            .where(Finding.id == finding_id)
            .options(
                selectinload(Finding.evidence_items),
                selectinload(Finding.references),
            )
        )
        return self.session.scalar(stmt)

    def create_remediation_plan(self, scan_run_id: str, project_id: str) -> RemediationPlan:
        plan = RemediationPlan(scan_run_id=scan_run_id, project_id=project_id, status="draft")
        self.session.add(plan)
        self.session.flush()
        return plan

    def add_remediation_action(
        self,
        plan_id: str,
        finding_id: str,
        *,
        safety_level: str,
        root_cause: str,
        suggested_fix: str,
        target_file: str | None = None,
        proposed_patch: str | None = None,
        side_effects: str = "",
        tests_required: list[str] | None = None,
        verification_procedure: str = "",
    ) -> RemediationAction:
        action = RemediationAction(
            plan_id=plan_id,
            finding_id=finding_id,
            safety_level=safety_level,
            root_cause=root_cause,
            suggested_fix=suggested_fix,
            target_file=target_file,
            proposed_patch=proposed_patch,
            side_effects=side_effects,
            tests_required=tests_required or [],
            verification_procedure=verification_procedure,
            status="proposed",
        )
        self.session.add(action)
        self.session.flush()
        return action

    def get_remediation_action(self, action_id: str) -> RemediationAction | None:
        stmt = (
            select(RemediationAction)
            .where(RemediationAction.id == action_id)
            .options(
                selectinload(RemediationAction.approvals),
                selectinload(RemediationAction.verifications),
            )
        )
        return self.session.scalar(stmt)

    def record_approval(
        self,
        action_id: str,
        decision: str,
        approver: str = "user",
        notes: str | None = None,
        *,
        patch_sha256: str | None = None,
        file_sha256: str | None = None,
        resolved_path: str | None = None,
        expires_at: datetime | None = None,
        pending_code: str | None = None,
    ) -> FixApproval:
        approval = FixApproval(
            action_id=action_id,
            decision=decision,
            approver=approver,
            notes=notes,
            patch_sha256=patch_sha256,
            file_sha256=file_sha256,
            resolved_path=resolved_path,
            expires_at=expires_at,
            pending_code=pending_code,
        )
        self.session.add(approval)
        self.log_history("remediation_action", action_id, f"approval_{decision}", {"approver": approver})
        self.session.flush()
        return approval

    def record_test_approval(
        self,
        action_id: str,
        decision: str,
        *,
        approver: str,
        command_json: list[str],
        command_sha256: str,
        resolved_root: str,
        expires_at: datetime | None = None,
    ) -> TestExecutionApproval:
        approval = TestExecutionApproval(
            action_id=action_id,
            decision=decision,
            approver=approver,
            command_json=command_json,
            command_sha256=command_sha256,
            resolved_root=resolved_root,
            expires_at=expires_at,
        )
        self.session.add(approval)
        self.log_history(
            "remediation_action",
            action_id,
            f"test_approval_{decision}",
            {"approver": approver, "command_sha256": command_sha256},
        )
        self.session.flush()
        return approval

    def get_latest_test_approval(self, action_id: str) -> TestExecutionApproval | None:
        stmt = (
            select(TestExecutionApproval)
            .where(
                TestExecutionApproval.action_id == action_id,
                TestExecutionApproval.decision == "approved",
            )
            .order_by(TestExecutionApproval.decided_at.desc())
            .limit(1)
        )
        return self.session.scalar(stmt)

    def record_verification(
        self,
        action_id: str,
        status: str,
        tests_output: str | None = None,
        rescan_run_id: str | None = None,
    ) -> VerificationRun:
        ver = VerificationRun(
            action_id=action_id,
            status=status,
            tests_output=redact_text(tests_output) if tests_output else None,
            rescan_run_id=rescan_run_id,
        )
        self.session.add(ver)
        self.log_history("remediation_action", action_id, f"verified_{status}", None)
        self.session.flush()
        return ver

    def record_report(
        self, scan_run_id: str, report_format: str, output_path: str | None = None
    ) -> AuditReport:
        report = AuditReport(
            scan_run_id=scan_run_id,
            report_format=report_format,
            output_path=output_path,
        )
        self.session.add(report)
        self.session.flush()
        return report

    def log_history(
        self,
        entity_type: str,
        entity_id: str,
        action: str,
        details: dict | None = None,
        actor: str = "mcp-auditor",
    ) -> AuditHistory:
        entry = AuditHistory(
            entity_type=entity_type,
            entity_id=entity_id,
            action=action,
            actor=actor,
            details_json=details,
        )
        self.session.add(entry)
        return entry

    def add_scan_exclusion(
        self,
        project_id: str,
        *,
        rule_id: str | None = None,
        path_pattern: str | None = None,
        reason: str,
    ) -> ScanExclusion:
        excl = ScanExclusion(
            project_id=project_id,
            rule_id=rule_id,
            path_pattern=path_pattern,
            reason=reason,
        )
        self.session.add(excl)
        self.log_history("project", project_id, "exclusion_added", {"rule_id": rule_id, "path_pattern": path_pattern})
        self.session.flush()
        return excl

    def list_scan_exclusions(self, project_id: str) -> list[ScanExclusion]:
        stmt = select(ScanExclusion).where(ScanExclusion.project_id == project_id)
        return list(self.session.scalars(stmt).all())

    def upsert_configuration_profile(self, name: str, config_json: dict) -> ConfigurationProfile:
        existing = self.session.scalar(
            select(ConfigurationProfile).where(ConfigurationProfile.name == name)
        )
        if existing:
            existing.config_json = config_json
            self.session.flush()
            return existing
        prof = ConfigurationProfile(name=name, config_json=config_json)
        self.session.add(prof)
        self.session.flush()
        return prof

    def get_configuration_profile(self, name: str) -> ConfigurationProfile | None:
        return self.session.scalar(
            select(ConfigurationProfile).where(ConfigurationProfile.name == name)
        )

    def sync_compliance_rules(self) -> int:
        """Seed or update India compliance rules and versions in SQLite."""
        from mcp_auditor.audit.compliance.india_auditor import INDIA_COMPLIANCE_RULES

        count = 0
        for rule in INDIA_COMPLIANCE_RULES:
            existing = self.session.get(ComplianceRule, rule.rule_id)
            if not existing:
                self.session.add(
                    ComplianceRule(
                        id=rule.rule_id,
                        jurisdiction=rule.jurisdiction,
                        entity_type=rule.applicable_entity_type,
                        title=rule.title,
                        source_url=rule.source_url,
                        manual_review_required=True,
                    )
                )
                self.session.add(
                    ComplianceRuleVersion(
                        rule_id=rule.rule_id,
                        version="1.0",
                        last_reviewed_date=rule.last_reviewed_date,
                        effective_date=rule.effective_date,
                        applicability_conditions=rule.applicability_conditions,
                    )
                )
                count += 1
        self.session.flush()
        return count
