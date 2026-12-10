# MCP Auditor

AI-Powered MCP Security, Application Auditing, Website Compliance & Automated Remediation Platform (Apache-2.0).

## Implemented Capabilities (27 MCP Tools)

- **MCP Infrastructure Auditing**:
  - `audit_mcp_config`: Parses `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, etc., flagging shell execution (`bash`/`sh`), unpinned `npx -y`/`uvx` packages, hardcoded secrets in `env`, and unencrypted remote `http://` transports.
  - `audit_mcp_tools`: Inspects tool definitions/descriptions for prompt injection, tool poisoning indicators, and high-privilege capabilities (`SUSPECTED` + `manual_review_required`).
- **Repository Intelligence, Code, Secrets, Supply-Chain, IaC & API/DB**:
  - `discover_project_targets`: Multi-language, monorepo, framework, database, API spec, K8s/Helm/Nginx/Terraform, and Git revision discovery with `.mcp-auditor-ignore` / `exclude_patterns`.
  - `audit_project`, `audit_code_security` (AST SQLi, cmd, deser, weak crypto, `tempfile.mktemp`), `audit_dependencies` (lockfiles, npm lifecycle scripts, optional CycloneDX SBOM), `audit_secrets` (working tree + Git history), `audit_infrastructure` (Dockerfile, Compose, Kubernetes, Helm, Nginx, GitHub Actions, Terraform IAM/S3), `audit_api_specs` (OpenAPI, GraphQL, DB connection strings/TLS), static AST performance risks (`PERF-STATIC-*`), and `audit_production_readiness`.
  - Modular external scanner adapters (`Semgrep`, `Bandit`, `Gitleaks`, `Trivy`, `OSV-Scanner`, `Checkov`, `Cisco MCP Scanner`, `Snyk Agent Scan`, `OWASP ZAP`, `Lighthouse`) that run when installed and report `unavailable` honestly when absent.
- **Website Security, Privacy, Legal Compliance & Quality**:
  - `audit_website` & `audit_website_headers` (HTTPS/HSTS, CSP, cookies, CORS, exposed `.env`/`.git`, mixed content).
  - `audit_website_privacy` (Privacy Policy links, pre-selected consent boxes, un-gated trackers, form data-use notices).
  - `audit_website_compliance` (Indian DPDP Act 2023, IT Act 2000, Consumer Protection E-Commerce Rules 2020, and Razorpay readiness checklist — produces `INPUT_REQUIRED` findings without fabricating details).
  - `audit_dark_patterns`, `audit_accessibility` (WCAG 2.2 AA), and `audit_performance_seo`.
- **Controlled Remediation & Reporting**:
  - `generate_fix_plan` → `preview_fix` → `approve_fix` → `apply_approved_fix` → `verify_fix` → `rollback_fix`.
  - `generate_audit_report` (`json`, `markdown`, `html`, `sarif`), `get_audit_status`, `get_audit_findings`, and `compare_audit_runs`.

---

## Quick Start & Installation

### Connect to Your MCP Client

Add this to your MCP client config (Antigravity `~/.gemini/antigravity/mcp_config.json`, Claude Code `~/.claude.json`, Cursor `.cursor/mcp.json`, or VS Code):

**Option A — Run directly from GitHub via `uvx` (no manual clone needed, works on any machine):**
```json
{
  "mcpServers": {
    "mcp-auditor": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/srj7042/Mcp-auditor.git@v0.1.0", "mcp-auditor"]
    }
  }
}
```
*(Replace `@v0.1.0` with the latest release tag.)*

**Option B — From a local clone or `uv tool install`:**
```json
{
  "mcpServers": {
    "mcp-auditor": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/Mcp-auditor", "mcp-auditor"]
    }
  }
}
```

*(If you ran `uv tool install --editable .` and `~/.local/bin` is in your `PATH`, you can simply set `"command": "mcp-auditor"` with `"args": []`.)*

### Local Development Setup

```bash
# 1. Install dependencies locally
uv sync

# 2. (Optional) Install the `mcp-auditor` CLI globally
uv tool install --editable .

# 3. Verify tests
.venv/bin/pytest -v
```

---

## How to Use

Once connected to your AI coding agent, you can ask it in natural language or invoke tools directly:

### 1. Audit a Local Project
Ask your agent:
> *"Run `audit_project` on `/path/to/my-app` and summarize the Critical and High findings."*

Tool call:
```json
{ "project_path": "/path/to/my-app", "include_external": true }
```

### 2. Audit Your MCP Configurations
Ask your agent:
> *"Audit my MCP config at `/path/to/.mcp.json` using `audit_mcp_config`."*

Tool call:
```json
{ "config_path": "/path/to/.mcp.json" }
```

### 3. Audit a Local Dev Server or Authorized Website
Website tools require `authorized: true` **plus** human authorization (interactive MCP elicitation or a one-time `mcp-auditor allow-url <origin>` in your terminal). Localhost/loopback URLs additionally require `allow_local: true` (SSRF protection):
> *"Audit `http://127.0.0.1:3000` for security headers, privacy, India compliance/Razorpay readiness, and accessibility."*

Tool calls:
```json
// Security headers, cookies, CORS, exposed .env/.git
{ "url": "http://127.0.0.1:3000", "authorized": true, "allow_local": true }

// India legal & Razorpay readiness checklist (readiness checklist, not legal advice)
{ "url": "http://127.0.0.1:3000", "authorized": true, "allow_local": true, "check_razorpay_readiness": true }
```

### 4. Audit API Specs, Dependencies & Generate CycloneDX SBOM
```json
// OpenAPI, GraphQL, and DB connection/TLS checks
{ "project_path": "/path/to/my-app" } // tool: audit_api_specs

// Dependencies + CycloneDX 1.5 SBOM
{ "project_path": "/path/to/my-app", "include_sbom": true } // tool: audit_dependencies
```

### 5. Generate a Report (SARIF / HTML / Markdown / JSON)
```json
{ "scan_run_id": "<scan_run_id>", "report_format": "sarif", "save_to_file": true }
```
Saved reports (with Git revision metadata) and SQLite history are stored in `~/.mcp-auditor/` (`0700` dir, `0600` DB).

### 6. Fix Findings Safely (Approval + Backup + Verification)
Deterministic auto-patches are supported for `PY-DESER-002` (`yaml.safe_load`), `CODE-DBG-001` (`DEBUG = False`), `INFRA-DOCKER-002` (`USER nobody`), `K8S-PRIV-001` (`privileged: false`), and `NGINX-AUTOINDEX-001` (`autoindex off;`):
1. **Plan**: `generate_fix_plan` with `{"scan_run_id": "<scan_run_id>"}`
2. **Preview**: `preview_fix` with `{"action_id": "<action_id>"}`
3. **Approve**: `approve_fix` with `{"action_id": "<action_id>", "decision": "approved"}` *(uses MCP elicitation, or creates a `pending` row requiring `mcp-auditor approve <action_id>` in your terminal)*
4. **Apply**: `apply_approved_fix` with `{"action_id": "<action_id>"}` *(creates a `0600` backup in `~/.mcp-auditor/backups/` and writes atomically)*
5. **Verify**: `verify_fix` with `{"action_id": "<action_id>"}` validates syntax and re-scans. Passing `{"action_id": "<action_id>", "run_tests": true}` also runs the detected project test suite, which requires human approval via MCP elicitation or in your terminal with `mcp-auditor approve-tests <action_id>`.
6. **Rollback (if needed)**: `rollback_fix` with `{"action_id": "<action_id>"}`

### Docker (Isolated Execution)
```bash
docker build -f docker/Dockerfile -t mcp-auditor .
docker run -i --rm -v /path/to/target:/workspace:ro mcp-auditor
```
- Mount `:ro` for **audits only**. To apply fixes, mount read-write (without `:ro`).
- For terminal approval commands inside a running container, execute: `docker exec -it <container> mcp-auditor approve <action_id>` (or `approve-tests <action_id>` / `allow-url <origin>`).

---

## Threat Model

- **The AI agent is untrusted**: Scanned repositories, web pages, and MCP tool descriptions can contain prompt injections attempting to trick the agent into approving fixes or scanning internal URLs.
- **The human terminal is the trust boundary**: When an MCP client does not support interactive elicitation, `approve_fix` only creates a `pending` record and `audit_website*` refuses un-allowlisted origins. The human must explicitly run `mcp-auditor approve <action_id>` or `mcp-auditor allow-url <origin>` in a real interactive TTY (`/dev/tty`) and complete the one-time random terminal challenge or origin-echo check.
- **Shell-access caveat**: The TTY check blocks piped input (`yes |`) and non-TTY scripts, **not** a determined agent with shell access that spawns a PTY (`script`/`pty`) or directly edits `~/.mcp-auditor/` files under the same OS user. For high-risk environments, run `mcp-auditor` under a separate OS user or an isolated container/sandbox.
- **Test execution runs with your OS permissions**: Approved test runs in `verify_fix(run_tests=True)` execute the repository's test suite as the server's OS user; only approve test execution on code you trust.
- **Scope & review caveat**: Automated findings are not exhaustive and do not constitute legal or security certification; every proposed or applied fix must be reviewed by a human before merging.
- **Fingerprints**: Finding fingerprints are computed from `rule_id | normalized_relative_path | redacted_snippet` (never raw secrets). Fingerprints from pre-hardening builds (which used `line_start + title`) will differ when comparing against older scan runs.
