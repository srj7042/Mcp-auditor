# Development Roadmap & Feature Status Matrix

Status legend: `IMPLEMENTED` | `PARTIALLY IMPLEMENTED` | `NOT IMPLEMENTED` | `BLOCKED`

| Milestone | Scope | Status |
|---|---|---|
| **Milestone 1** | Core MCP Foundation (MCPServer, config, SQLite DB, project discovery, MCP config/tool security auditor, built-in code/secret/deps scanner, deterministic scoring, reporting, remediation foundation, tests) | `IMPLEMENTED` |
| **Milestone 2** | Security Engines (Git history secret scanner, supply-chain/lockfile auditor, CI/CD & Terraform infra auditor, Semgrep/Gitleaks/Trivy/Cisco MCP/Snyk Agent adapters, dedicated MCP tools) | `IMPLEMENTED` |
| **Milestone 3** | Website Auditing (Authorized passive HTTP security checks, CSP/HSTS/cookies/CORS/mixed-content/exposed-files, OWASP ZAP adapter, URL scope/SSRF guard) | `IMPLEMENTED` |
| **Milestone 4** | Privacy & Compliance (Privacy/consent/tracker/form auditor, Indian legal rule pack with INPUT_REQUIRED & metadata, Razorpay readiness checklist, dark pattern auditor) | `IMPLEMENTED` |
| **Milestone 5** | Quality & Production (WCAG 2.2 AA accessibility auditor, SEO & performance auditor + Lighthouse adapter, production readiness checklist) | `IMPLEMENTED` |
| **Milestone 6** | Automated Remediation (Fix plans, `preview_fix`, approval gate, backup & rollback, `verify_fix` rescan, `compare_audit_runs`) | `IMPLEMENTED` |
| **Milestone 7** | Reporting & Release (HTML/SARIF/Markdown/JSON reports, full docs suite, `docker/Dockerfile`, full pytest + ruff validation) | `IMPLEMENTED` |
