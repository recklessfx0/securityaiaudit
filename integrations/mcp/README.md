# MCP server (stdlib only)

`audit_mcp.py` exposes `security-audit/tooling/audit.py` as typed MCP tools over stdio. It is a single
Python 3.8+ file with no dependencies: no `pip install` and no MCP SDK. Each tool call runs `audit.py` in
a subprocess and returns its output. Where `audit.py` prints JSON, the result is also returned as
`structuredContent`.

The agent still follows `security-audit/SKILL.md`. MCP replaces shell commands; it does not replace the
methodology.

## Tools

| Tool | audit.py | Notes |
|---|---|---|
| `doctor` | `doctor <t> --json` | read only: environment and pack health |
| `detect` | `detect <t> --json` | read only: stack, entry points and ranked hotspots; writes nothing |
| `modules` | `modules <t> --json` | read only |
| `tools_catalog` | `tools --json [--installed]` | read only, nothing runs |
| `init` | `init <t> --mode …` | idempotent, keeps findings |
| `scan_native` | `scan <t> --native-only` | built-in sweeps, no network |
| `scan_plan` | `scan <t> --plan --json` | shows what `scan_run` would run |
| `deps` | `deps <t> --json` | offline lockfile inventory |
| `db` | `db <t> --json` | static database candidates |
| `new_finding` | `new-finding <t> …` | evidence fields are required by the schema; optional `validation_plan`, `patch` |
| `validate` | `validate <t> --json [--strict]` | evidence gate |
| `finish` | `finish <t> --json [--html]` | never posts upstream; `html: true` adds `REPORT.html` |
| `status` | `status <t> --json` | resume point |
| `scan_run` | `scan <t> --run --tools …` | **owner approval required** (see below) |
| `deps_online` | `deps <t> --online` | **owner approval required**: sends package names+versions |
| `probe` | `probe <t> --authorized-url … --yes` | **owner approval of the exact URL required**; link-local / metadata hosts are never allowed over MCP |
| `diff` | `diff <t> --json [--base …]` | local git only; `base` must be a ref, never an option |
| `coverage`, `reject`, `compare`, `patch`, `spotcheck` | same names | only offered when the installed `audit.py` has them; `compare`'s `baseline` and `patch`'s diff `file` must also be inside a `--root` |

## Safety model

- **Root confinement.** Every `target` must resolve inside a `--root` (default: the server's working
  directory). The report directory is always `<target>/security-audit-report/`; there is no `--out`.
- **Consent goes through the human, not the model.** `scan_run`, `deps_online` and `probe` send an MCP
  `elicitation/create` request. The client shows it to the person, who approves that exact action once. If
  the client does not support elicitation, the call is refused, and the refusal tells the agent which CLI
  command the owner can run themselves. A tool argument never counts as approval.
- `--no-external` removes `scan_run`, `deps_online` and `probe` from the tool list entirely.
- `serverInfo.version` equals `audit.py --version`; `check-pack.py` fails if they drift apart.
- Protocol messages go only to stdout; diagnostics go to stderr. Calls time out after `--timeout`
  seconds (default 900).

## Setup

Use absolute paths. On Windows, use `py` with `"args": ["-3", "C:\\path\\to\\audit_mcp.py", …]`, or the
full path to `python.exe`.

`audit.py` is found in this order: `--audit`, `$SECURITY_AUDIT_PY`, `<root>/security-audit/tooling/`,
`<root>/.claude/security-audit/tooling/`, the clone this file lives in, then `~/.claude/security-audit/tooling/`.

### Claude Code

```bash
claude mcp add security-audit -- python3 /abs/path/securityaiaudit/integrations/mcp/audit_mcp.py --root "$PWD"
```

Or commit a project-scoped `.mcp.json`:

```json
{
  "mcpServers": {
    "security-audit": {
      "command": "python3",
      "args": ["/abs/path/securityaiaudit/integrations/mcp/audit_mcp.py", "--root", "/abs/path/project"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "security-audit": {
      "command": "python3",
      "args": ["/abs/path/securityaiaudit/integrations/mcp/audit_mcp.py", "--root", "/abs/path/project"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json` or `~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "security-audit": {
      "command": "python3",
      "args": ["/abs/path/securityaiaudit/integrations/mcp/audit_mcp.py", "--root", "${workspaceFolder}"]
    }
  }
}
```

### VS Code / GitHub Copilot agent mode (`.vscode/mcp.json`)

```json
{
  "servers": {
    "security-audit": {
      "type": "stdio",
      "command": "python3",
      "args": ["/abs/path/securityaiaudit/integrations/mcp/audit_mcp.py", "--root", "${workspaceFolder}"]
    }
  }
}
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "security-audit": {
      "command": "python3",
      "args": ["/abs/path/securityaiaudit/integrations/mcp/audit_mcp.py", "--root", "/abs/path/project"]
    }
  }
}
```

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "security-audit": {
      "type": "local",
      "command": ["python3", "/abs/path/securityaiaudit/integrations/mcp/audit_mcp.py", "--root", "/abs/path/project"],
      "enabled": true
    }
  }
}
```

Config formats change between client versions. If a snippet stops working, check the client's MCP docs;
only the `command` and `args` matter.

## Try it by hand

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"modules","arguments":{"target":"."}}}' \
  | python3 integrations/mcp/audit_mcp.py --root .
```

Tests: `python3 security-audit/tooling/test_audit.py McpServerTest`.
