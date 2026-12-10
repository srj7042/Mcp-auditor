# System & Component Architecture

## 1. High-Level Architecture

```
+-------------------------------------------------------------------+
|                     MCP Clients (stdio / HTTP)                    |
|   Antigravity | Claude Code | Cursor | Codex | VS Code | Others   |
+---------------------------------+---------------------------------+
                                  | MCP Protocol (JSON-RPC 2.0)
                                  v
+-------------------------------------------------------------------+
|                   MCP Auditor Server (FastMCP / MCPServer)        |
|  - Input Validation (Pydantic)   - Secret Redaction               |
|  - Path & URL Scope Guard        - Progress & Timeout Control     |
+--------+-----------------+-----------------+---------------+------+
         |                 |                 |               |
         v                 v                 v               v
+----------------+ +---------------+ +--------------+ +-------------+
| Audit Engines  | | Scanner       | | Remediation  | | Reporting   |
| - MCP Security | | Adapters      | | & Verify     | | - JSON      |
| - Code Security| | - Built-in    | | - Plan       | | - Markdown  |
| - Dependencies | | - Semgrep     | | - Preview    | | - HTML      |
| - Website/API  | | - Gitleaks    | | - Approval   | | - SARIF 2.1 |
| - Privacy/Legal| | - Trivy       | | - Backup     | |             |
| - A11y/Perf/SEO| | - Cisco MCP   | | - Apply/Test | |             |
| - Prod Ready   | | - Snyk Agent  | | - Rollback   | |             |
|                | | - ZAP/LH/axe  | |              | |             |
+--------+-------+ +-------+-------+ +------+-------+ +------+------+
         |                 |                |                |
         +-----------------+----------------+----------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|               Persistence Layer (SQLAlchemy + SQLite)             |
|  Projects, Scopes, ScanRuns, Engines, Findings, Evidence,         |
|  RemediationPlans, Actions, Approvals, Verifications, Reports     |
+-------------------------------------------------------------------+
```

## 2. Permission & Execution Model
- **Read-Only by Default**: Audit tools only read target files/configs or perform passive/authorized HTTP checks.
- **Path Boundary Enforcement**: All filesystem operations canonicalize paths (`Path.resolve()`) and verify containment within explicitly authorized project/config roots.
- **URL Scope Guard**: Live URL scans require `authorized=True` and block private/loopback/link-local IPs (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `::1`, etc.) unless `allow_local=True` is explicitly passed for local dev servers.
- **Subprocess Sandboxing**: External scanner binaries run via `subprocess.run(..., shell=False)` with hard timeouts, stripped environment variables (no inherited sensitive tokens unless required), and output size caps.
- **Write Gate for Remediation**: `apply_approved_fix` refuses execution unless a matching `fix_approvals` record exists with `decision == "approved"`, creates a backup snapshot before touching any file, and supports `rollback_fix`.

## 3. Modular Scanner Integration Plan
Each external scanner implements a common `ScannerAdapter` interface:
- `name`: stable engine identifier (e.g., `semgrep`, `gitleaks`, `trivy`, `cisco-mcp-scanner`, `snyk-agent-scan`, `owasp-zap`, `lighthouse`).
- `is_available()`: checks binary/package availability and version without failing the server.
- `run(target, config, timeout)`: executes in a controlled subprocess, parses structured JSON/SARIF output, redacts secrets, and returns normalized `FindingCreate` objects plus `EngineExecutionStatus` (`completed`, `unavailable`, `failed`, `timed_out`).
- **Built-in Engines**: Always available out-of-the-box with zero external binary dependencies (MCP config/tool/prompt-injection auditor, AST/regex secret & code pattern scanner, lockfile/manifest parser, HTTP header & privacy/compliance rule engines).
