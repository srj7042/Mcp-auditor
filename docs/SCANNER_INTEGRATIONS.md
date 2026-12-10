# Scanner Integrations

MCP Auditor ships with zero-dependency built-in scanners and modular adapters for external tools:
- **Semgrep** (`semgrep`) — SAST across multiple languages (Apache-2.0 / LGPL-2.1).
- **Bandit** (`bandit`) — Python AST security scanner (Apache-2.0).
- **Gitleaks** (`gitleaks`) — Git & filesystem secret detection (MIT).
- **Trivy** (`trivy`) — Dependency CVE & IaC misconfiguration scanning (Apache-2.0).
- **OSV-Scanner** (`osv-scanner`) — Open Source Vulnerability dependency scanner (Apache-2.0).
- **Checkov** (`checkov`) — IaC static security scanner for Terraform, K8s, Helm, Dockerfile (Apache-2.0).
- **Cisco MCP Scanner** (`mcp-scanner`) — External MCP server/tool scanner.
- **Snyk Agent Scan** (`snyk-agent-scan` / `mcp-scan`) — Agent & MCP security scanner.
- **OWASP ZAP** (`zap-cli` / `zaproxy`) — Passive web baseline scanning (Apache-2.0).
- **Lighthouse** (`lighthouse`) — Performance, accessibility, and SEO audits (Apache-2.0).

When an external scanner is not installed, MCP Auditor records its status as `unavailable` and skips it honestly without simulating results.
