# MCP Tools Reference

## MCP Infrastructure
- `discover_project_targets(project_path)`
- `audit_mcp_config(config_path)`
- `audit_mcp_tools(tools, project_name)`

## Project & Code Security
- `discover_project_targets(project_path, exclude_patterns=None)`
- `audit_project(project_path, include_external=True)`
- `audit_code_security(project_path, include_semgrep=True)`
- `audit_dependencies(project_path, include_trivy=True, include_sbom=False)`
- `audit_secrets(project_path, scan_git_history=True, include_gitleaks=True)`
- `audit_infrastructure(project_path, include_trivy=True)`
- `audit_api_specs(project_path)`
- `audit_production_readiness(project_path)`

## Website, Privacy, Legal & Quality
- `audit_website(url, authorized=False, allow_local=False, check_exposed_paths=True, include_zap=True)`
- `audit_website_headers(url, authorized=False, allow_local=False)`
- `audit_website_privacy(url, authorized=False, allow_local=False, jurisdiction="india_dpdp")`
- `audit_website_compliance(url, authorized=False, allow_local=False, entity_type="ecommerce", check_razorpay_readiness=True)`
- `audit_dark_patterns(url, authorized=False, allow_local=False)`
- `audit_accessibility(url, authorized=False, allow_local=False)`
- `audit_performance_seo(url, authorized=False, allow_local=False, include_lighthouse=True)`

## Remediation & Reporting
- `generate_fix_plan(scan_run_id)`
- `preview_fix(action_id)`
- `approve_fix(action_id, decision="approved", approver="user", notes=None)`
- `apply_approved_fix(action_id)`
- `verify_fix(action_id)`
- `rollback_fix(action_id)`
- `get_audit_status(scan_run_id)`
- `get_audit_findings(scan_run_id=None, severity=None, category=None)`
- `compare_audit_runs(baseline_run_id, current_run_id)`
- `generate_audit_report(scan_run_id, report_format="markdown", save_to_file=False)`
