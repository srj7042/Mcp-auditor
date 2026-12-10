# Changelog

## 0.1.0 (2026-12-10)
- **Milestone 1**: Core MCPServer (`mcp==2.3.0`), SQLite 17-table schema, project discovery, MCP config & tool poisoning auditor, built-in AST/regex code & secret scanner, deterministic scoring, SARIF/HTML/JSON/Markdown reporting, controlled remediation foundation.
- **Milestone 2**: Git history secret scanner, CI/CD & Terraform infrastructure auditor, JS lockfile checks, Semgrep/Gitleaks/Trivy JSON parsers, dedicated `audit_code_security`, `audit_dependencies`, `audit_secrets`, `audit_infrastructure` tools.
- **Milestone 3**: Authorized passive website security auditor (`audit_website`, `audit_website_headers`), SSRF/authorization guards, OWASP ZAP adapter.
- **Milestone 4**: Privacy & consent auditor (`audit_website_privacy`), Indian legal & Razorpay readiness auditor (`audit_website_compliance`), dark pattern auditor (`audit_dark_patterns`).
- **Milestone 5**: WCAG 2.2 AA accessibility auditor (`audit_accessibility`), SEO/performance auditor + Lighthouse adapter (`audit_performance_seo`), production readiness auditor (`audit_production_readiness`).
- **Milestone 6 & 7**: Expanded remediation (`INFRA-DOCKER-002`, `preview_fix`), `get_audit_status`, `compare_audit_runs`, `docker/Dockerfile`, and full documentation suite.
