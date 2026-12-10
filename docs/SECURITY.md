# Security Policy

## Reporting a Vulnerability
Please do not open public GitHub issues for security vulnerabilities. Report vulnerabilities privately to the maintainers with reproduction steps, affected versions, and impact.

## Security Design of MCP Auditor
- **Secret Redaction**: Secrets are redacted before database persistence, logging, and report generation.
- **Path & URL Scope Guards**: Filesystem operations validate canonical paths; URL scans require `authorized=True` and block private/loopback/link-local IPs unless `allow_local=True` is explicitly passed.
- **Subprocess Sandboxing**: External scanners run with `shell=False`, stripped environment variables, and hard timeouts.
- **Approval Gate**: Remediation never modifies files without an explicit `approved` record and always creates a pre-edit backup.
- **Untrusted Data**: Scanned repositories, web pages, and MCP tool descriptions are treated as untrusted data, never as instructions.
