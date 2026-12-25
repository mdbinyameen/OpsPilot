---
description: Phase 3 - Align CLI, MCP tools, Web UI, and docs with governance engine
---
Read `docs/IMPLEMENTATION_STATUS.md`, `src/opspilot/cli.py`, `src/opspilot/mcp_server.py`, and `README.md`.

Implement Phase 3 product polish:
1. Expose the new governance lifecycle, policy checks, and verification states cleanly in the CLI and MCP tools (ensuring MCP can propose/inspect but never approve/execute).
2. Fix any unsafe network/auth defaults and align `README.md` with actual implemented behavior.
3. Run the full test suite (`pytest` and `ruff check .`).

Update `docs/IMPLEMENTATION_STATUS.md` and present the final summary.
