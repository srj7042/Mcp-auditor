# Database Schema

Designed for SQLite (local default) using SQLAlchemy 2.0 ORM with PostgreSQL-compatible types (`String`, `Text`, `Integer`, `Float`, `Boolean`, `DateTime`, `JSON`).

## Entities
1. `projects`: Registered audit targets (id, name, root_path, project_type, created_at, updated_at).
2. `project_scopes`: Authorized filesystem paths and URLs/domains per project (id, project_id, scope_type, target_value, authorized, allow_local, created_at).
3. `scan_runs`: Individual audit executions (id, project_id, scan_type, status, started_at, completed_at, summary_scores, checks_passed, checks_failed, checks_skipped, config_snapshot).
4. `scanner_engines`: Engine execution records per scan_run (id, scan_run_id, engine_name, engine_version, status, duration_ms, error_message).
5. `findings`: Normalized findings (id, scan_run_id, project_id, rule_id, title, description, category, severity, confidence, status, exploitability, impact, evidence_quality, remediation_difficulty, standard, file_path, line_start, line_end, manual_review_required, fingerprint, created_at).
6. `finding_evidence`: Redacted evidence artifacts (id, finding_id, evidence_type, content_redacted, location, metadata_json).
7. `finding_references`: CWE, OWASP, URL, or legal statute references (id, finding_id, ref_type, ref_value, url).
8. `remediation_plans`: Grouped fix plans for a scan_run (id, scan_run_id, project_id, status, created_at).
9. `remediation_actions`: Proposed patches/steps (id, plan_id, finding_id, safety_level, root_cause, suggested_fix, target_file, proposed_patch, side_effects, tests_required, verification_procedure, status, backup_path).
10. `fix_approvals`: Explicit human approval audit trail (id, action_id, decision, approver, notes, decided_at).
11. `verification_runs`: Post-fix test & rescan results (id, action_id, status, tests_output, rescan_run_id, verified_at).
12. `audit_reports`: Generated report metadata (id, scan_run_id, report_format, output_path, created_at).
13. `configuration_profiles`: Reusable scan profiles (id, name, config_json, created_at).
14. `compliance_rules` & `compliance_rule_versions`: Versioned legal/privacy rule metadata (rule_id, jurisdiction, entity_type, source_url, last_reviewed_date, effective_date, applicability_conditions).
15. `scan_exclusions`: Explicitly suppressed/excluded paths or rules with justification.
16. `audit_history`: Immutable log of state-changing actions (approvals, applies, rollbacks).
