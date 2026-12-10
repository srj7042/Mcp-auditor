# Changelog

All notable changes to **MCP Auditor** will be documented in this file.

## [0.1.0] - 2026-12-11

### Added
- **26 MCP Tools** covering MCP infrastructure auditing, repository discovery, AST/pattern code security, secrets & Git history scanning, dependency & SBOM auditing, IaC/Docker/K8s/Helm/Nginx/Terraform/GHA checks, OpenAPI/GraphQL/DB checks, passive website security/privacy/India-compliance/accessibility/dark-pattern/performance audits, reporting (JSON, Markdown, HTML, SARIF), and controlled remediation.
- **Modular External Scanner Adapters** for Semgrep, Bandit, Gitleaks, Trivy, OSV-Scanner, Checkov, Cisco MCP Scanner, Snyk Agent Scan, OWASP ZAP, and Lighthouse (reporting `unavailable` honestly when absent).
- **SQLite Persistence** (`~/.mcp-auditor/`, `0700` directory, `0600` database, WAL mode, `foreign_keys=ON`, `busy_timeout=5000`).

### Security Model
- **Human-approved fixes**: `approve_fix` requires out-of-band human confirmation via MCP elicitation or the interactive terminal command `mcp-auditor approve <action_id>` (TTY + `/dev/tty` + one-time random challenge, no `--yes` or env-var bypass).
- **Hash-bound single-use approvals**: Fix approvals bind to `patch_sha256`, `file_sha256`, resolved target path, and expiry; `apply_approved_fix` consumes the approval atomically and writes via temp-file + `fsync` + `os.replace` with `0600` backups. `rollback_fix` verifies both backup and current file hashes before restoring.
- **Human-gated URL scans & test execution**: Passive website scans require human authorization via MCP elicitation or `mcp-auditor allow-url <origin>`. Running repository tests in `verify_fix(run_tests=True)` requires human approval via MCP elicitation or `mcp-auditor approve-tests <action_id>`, bound to the detected command hash and project root, with a stripped environment and `untrusted_evidence` output wrapping.
- **SSRF & untrusted-input hardening**: `url_guard` resolves all A/AAAA records, blocks non-global/loopback/link-local/CGNAT/IPv4-mapped-IPv6 ranges (`allow_local=True` required for localhost), re-validates every redirect hop manually, and pins DNS resolution. Scanner and test outputs are redacted (`redact_text`) and wrapped as `untrusted_evidence`.
- **Known limitation**: The TTY boundary blocks piped input and non-TTY scripts, not a determined agent with full shell access under the same OS user that spawns a PTY or modifies `~/.mcp-auditor/` directly. For high-risk use, run under a separate OS user or isolated container.
