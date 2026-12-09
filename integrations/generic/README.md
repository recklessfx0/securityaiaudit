# Generic adapter

Any agent that can read Markdown and run commands can use the pack:

1. Read root `AGENTS.md`.
2. Read `security-audit/00-methodology.md`.
3. Follow `security-audit/SKILL.md`.
4. Use `python3 security-audit/tooling/audit.py` (Windows: `security-audit\tooling\audit.cmd`).

The workflow, consent rules, learning loop, and report format are identical across harnesses. No framework
integration is required.
