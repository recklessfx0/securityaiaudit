# Codex adapter

Codex reads the repository's `AGENTS.md`. The root file is already the universal entry point:

1. `AGENTS.md` → read `security-audit/00-methodology.md`.
2. Follow `security-audit/SKILL.md` (canonical runbook).
3. Use `audit.py modules`, ask before external tools, record findings, and finish with `audit.py finish`.

No extra copy is needed. If your Codex setup only reads a nested `AGENTS.md`, add a one-line pointer:

```markdown
For security audits read `security-audit/00-methodology.md` and `security-audit/SKILL.md`.
```
