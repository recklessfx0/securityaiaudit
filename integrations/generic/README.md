# Generic adapter

Any agent that can read Markdown and run commands (or talk to stdio MCP servers) can use the pack:

1. Read root `AGENTS.md`.
2. Read `security-audit/00-methodology.md`, `security-audit/SKILL.md`, and `security-audit/DELEGATION.md`.
3. Use `python3 security-audit/tooling/audit.py` (Windows: `security-audit\tooling\audit.cmd`), or connect
   `integrations/mcp/audit_mcp.py` for typed MCP tools.

The workflow, anti-bias verification (`coverage`, `reject`, `spotcheck`), consent rules (`scan --plan`,
`deps --online`, `probe --authorized-url`), learning loop, and report format (`REPORT.md`, `findings.sarif`)
are identical across harnesses. No framework integration is required.
