# Installation & Client Setup

## Requirements
- Python 3.11+ (`uv` recommended)
- Optional external scanners: `semgrep`, `gitleaks`, `trivy`, `mcp-scanner`, `snyk-agent-scan`, `zap-cli`, `lighthouse`

## Local Setup (macOS / Linux / Windows)
```bash
uv sync
.venv/bin/pytest -v
```

## MCP Client Configuration
Add to your MCP client config (Antigravity, Claude Code, Cursor, VS Code, Codex):
```json
{
  "mcpServers": {
    "mcp-auditor": {
      "command": "/absolute/path/to/MCP Auditor/.venv/bin/mcp-auditor",
      "args": []
    }
  }
}
```
