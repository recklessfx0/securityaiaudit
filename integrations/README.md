# Harness adapters

`security-audit/SKILL.md` is the canonical runbook. These adapters make the same workflow available in
different coding agents without duplicating (and drifting) the audit logic.

| Harness | What to install / read | Notes |
|---|---|---|
| **Claude Code** | `./INSTALL.sh <project>` or `./INSTALL.ps1 <project>` | Installs `.claude/skills/security-audit` and `/security-audit`; the skill points to the canonical runbook. |
| **OpenAI Codex** | Read root `AGENTS.md`, then `security-audit/SKILL.md` | Codex already uses `AGENTS.md`; no extra file is needed. `integrations/codex/README.md` explains the entry point. |
| **Cursor** | Copy `integrations/cursor/security-audit.mdc` to `<project>/.cursor/rules/security-audit.mdc` | Cursor project rules are Markdown/MDC. |
| **Gemini CLI** | Copy `integrations/gemini/GEMINI.md` to `<project>/GEMINI.md` (or append) | Gemini CLI reads project context from `GEMINI.md`. |
| **GitHub Copilot** | Copy `integrations/copilot/copilot-instructions.md` to `<project>/.github/copilot-instructions.md` | Repository custom instructions. |
| **Any MCP client** | `integrations/mcp/audit_mcp.py` (stdlib-only MCP server) | Typed tools for `audit.py`; consent for `scan_run`/`deps_online` is asked of the human via MCP elicitation. Config snippets in `integrations/mcp/README.md`. |
| **OpenCode / Kilo / generic** | Use root `AGENTS.md` or `integrations/generic/README.md` | Any agent that can read `AGENTS.md` and `security-audit/SKILL.md` can use the pack. |

## Common rules for every adapter

1. Read `security-audit/00-methodology.md`.
2. Use `audit.py modules` for dispatch.
3. Ask before external tools; default to built-in sweeps.
4. Record findings incrementally; finish with `audit.py validate` and `audit.py finish`.
5. Ask before reporting learning proposals upstream; never modify the pack automatically.

Official repository: <https://github.com/recklessfx0/securityaiaudit>
