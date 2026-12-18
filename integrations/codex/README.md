# Codex adapter

Codex reads the repository's `AGENTS.md`. The root file is already the universal entry point:

1. `AGENTS.md` → read `security-audit/00-methodology.md`, `security-audit/SKILL.md`, and `security-audit/DELEGATION.md`.
2. Use `audit.py modules`, `init`, `scan --plan` (+ `playbook.json` hints), `deps`, `db`, and ask before external tools, `deps --online`, or `probe --authorized-url`.
3. Track coverage in `coverage.json` (`audit.py coverage`), record survivors (`new-finding` + `--validation-plan`) and disproved Pass B hits (`reject`), run `spotcheck`, `validate [--strict]`, and `finish`.

No extra copy is needed. If your Codex setup only reads a nested `AGENTS.md`, add a one-line pointer:

```markdown
For security audits read `security-audit/00-methodology.md`, `security-audit/SKILL.md`, and `security-audit/DELEGATION.md`.
```
