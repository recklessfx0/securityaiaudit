# Harness adapters

`security-audit/SKILL.md` is the canonical runbook. These adapters make the same workflow available in
different coding agents without duplicating (and drifting) the audit logic.

| Harness | What to install / read | Notes |
|---|---|---|
| **Any skills-capable agent** | `npx skills add recklessfx0/securityaiaudit` | Installs the self-contained `security-audit/` pack as one skill (`.claude/skills/` or `.agents/skills/`). No slash command or `AGENTS.md` block; use the installers for those. |
| **Claude Code** | `./INSTALL.sh <project>` or `./INSTALL.ps1 <project>` | Installs `.claude/skills/security-audit` and `/security-audit`; supports subagent separation via `DELEGATION.md` and optional `.mcp.json`. |
| **OpenAI Codex** | Read root `AGENTS.md`, then `security-audit/SKILL.md` | Codex already uses `AGENTS.md`; no extra file is needed. `integrations/codex/README.md` explains the entry point. |
| **Cursor** | Copy `integrations/cursor/security-audit.mdc` to `<project>/.cursor/rules/security-audit.mdc` | Cursor project rules are Markdown/MDC; can also connect `audit_mcp.py` via `.cursor/mcp.json`. |
| **Gemini CLI** | Copy `integrations/gemini/GEMINI.md` to `<project>/GEMINI.md` (or append) | Gemini CLI reads project context from `GEMINI.md`. |
| **GitHub Copilot** | Copy `integrations/copilot/copilot-instructions.md` to `<project>/.github/copilot-instructions.md` | Repository custom instructions; supports `.vscode/mcp.json`. |
| **Any MCP client** | `integrations/mcp/audit_mcp.py` (stdlib-only MCP server) | Typed tools for `audit.py`; consent for `scan_run`/`deps_online` is asked of the human via MCP elicitation. Config snippets in `integrations/mcp/README.md`. |
| **GitHub Actions (CI)** | Copy `integrations/github-actions/security-audit.yml` to `.github/workflows/` | Composite action (`action.yml`): native sweeps, offline deps, `validate`, `render`, SARIF upload. Deterministic part only; no agent, network or external scanners. |
| **OpenCode / Kilo / generic** | Use root `AGENTS.md` or `integrations/generic/README.md` | Any agent that can read `AGENTS.md` and `security-audit/SKILL.md` can use the pack. |

## Common rules for every adapter

1. Read `security-audit/00-methodology.md`, `security-audit/SKILL.md`, and `security-audit/DELEGATION.md`.
2. Use `audit.py modules` for dispatch, `audit.py scan --plan` for tools + `playbook.json` hints, and `deps` / `db` as applicable.
3. Ask before external tools (`scan --run`), online CVE lookups (`deps --online`), or live header/TLS probes (`probe --authorized-url`); default to local built-in sweeps.
4. Track coverage in `coverage.json` (`audit.py coverage`), record survivors (`new-finding` + `--validation-plan`) and disproved Pass B hits (`reject`), run `spotcheck`, then `validate [--strict]` and `finish`.
5. Ask before reporting learning proposals upstream (`learn --report --dry-run`); never self-modify the pack.

Official repository: <https://github.com/recklessfx0/securityaiaudit>
