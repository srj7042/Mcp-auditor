# Security Threat Model: MCP Auditor

## 1. Assets to Protect
1. Host filesystem outside authorized project/config scopes.
2. Secrets in target repositories (`.env`, API keys, tokens) — must never leak into logs, SQLite DB, or reports.
3. User's codebase — must never be modified without explicit approval and backup.
4. Network / internal services — must not be SSRF-probed via URL audit tools.
5. AI Agent / LLM context — must not be hijacked by prompt injection inside scanned repos or MCP tool descriptions.

## 2. Threat Scenarios & Mitigations

| Threat | Vector | Mitigation |
|---|---|---|
| **Path Traversal** | Malicious `path` argument (`../../etc/passwd`) or symlinks escaping project root | Canonicalize with `Path.resolve()`, check `is_relative_to(allowed_root)`, reject null bytes. |
| **Command Injection** | Repo filenames or MCP server args passed to shell | Always use `subprocess.run(argv_list, shell=False)`. Never interpolate untrusted strings into shell commands. |
| **Prompt Injection via Scanned Data** | Malicious `README.md`, code comments, or MCP `tool.description` telling the LLM to ignore rules or exfiltrate data | Wrap untrusted excerpts in structured fields, sanitize control characters, and instruct clients that finding evidence is untrusted data. |
| **Secret Leakage** | Secret scanner captures raw API key in `snippet` and saves to DB/report | Mandatory `redact_secret()` pass before persisting `finding_evidence` or returning tool output. |
| **SSRF / Internal Port Scan** | `audit_website` given `http://169.254.169.254/latest/meta-data/` or `http://127.0.0.1:8080` | Resolve DNS, reject private/loopback/link-local/multicast IPs by default; require explicit `authorized=True` and `allow_local=True` for localhost. |
| **Silent/Destructive Code Edit** | Automated fix deletes files or breaks auth | Approval gate (`fix_approvals`), safety classification (`SAFE`, `REVIEW_REQUIRED`, `HIGH_RISK`, `MANUAL`), mandatory pre-edit backup, and rollback. |
| **Untrusted Repo Code Execution** | Running `pytest` or `npm test` on an untrusted repo during verification | Only run verification commands on explicitly approved remediation targets; never execute repo setup scripts automatically during passive scanning. |
