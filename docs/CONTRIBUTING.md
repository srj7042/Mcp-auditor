# Contributing to MCP Auditor

1. Clone the repository and set up the environment with `uv sync`.
2. Run linting and tests before submitting changes:
   ```bash
   .venv/bin/ruff check src tests
   .venv/bin/pytest -v
   ```
3. Follow all non-negotiable rules in the project specification:
   - Never fabricate findings, scores, or scanner results.
   - Never persist raw secrets.
   - Every new rule or scanner adapter must include real unit/integration tests.
