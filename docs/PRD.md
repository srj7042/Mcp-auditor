# Product Requirements Document (PRD): MCP Auditor

## 1. Purpose
MCP Auditor is an open-source, standards-compliant Model Context Protocol (MCP) server that enables AI coding agents (Antigravity, Claude Code, Cursor, Codex, VS Code, and other MCP clients) and developers to audit:
1. **MCP Infrastructure**: MCP client/server configurations, server source code, tool schemas/descriptions (tool poisoning & prompt injection), permissions, secrets, and dependencies.
2. **Applications & Websites**: Local source code, dependencies, secrets, infrastructure configs, live/staging HTTP security headers, privacy & consent, Indian legal/business compliance (DPDP Act 2023, IT Act 2000, Consumer Protection E-Commerce Rules 2020, Razorpay readiness), dark patterns, accessibility (WCAG 2.2 AA), performance/SEO, and production readiness.
3. **Controlled Remediation**: Evidence-backed fix plans, exact patch previews, explicit user approval gates, automatic backups, test execution, rescan verification, and rollback.

## 2. Core Principles (Non-Negotiable)
- **Zero Fabrication**: No fake vulnerabilities, mock scan counts, or simulated scanner passes. Unavailable external scanners are reported explicitly as `unavailable` / `not_configured`.
- **Evidence-Backed Findings**: Every finding must cite concrete evidence (file path, line number, redacted snippet, config key, HTTP header, or DOM/URL evidence) and carry a confidence level (`confirmed`, `high`, `medium`, `low`).
- **Distinction of Certainty**: Separate `confirmed`, `suspected`, and `unverified` findings. Never represent skipped checks as passed.
- **Safety & Consent**:
  - Never silently modify user files.
  - Require explicit approval for patch application and active/live website testing.
  - Redact secrets from all logs, database records, and reports.
  - Treat scanned repositories, MCP tool descriptions, and web pages as untrusted data (prompt injection defense).
- **Deterministic Scoring**: Risk scores are computed deterministically from scanner outputs and rule severity/confidence—never arbitrarily altered by an LLM.

## 3. Target Users
- Developers using AI coding agents who want to verify their MCP servers and generated apps before shipping.
- Security/DevSecOps engineers integrating automated MCP & app security checks into local workflows or CI.
- Founders/teams in India validating website privacy, consumer protection disclosures, and payment-gateway (e.g., Razorpay) readiness.
