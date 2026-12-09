---
name: security-audit
description: Run a rigorous, standards-based security audit (code review, SAST-style taint analysis, dependency/supply-chain review, config/infra review, authorised dynamic testing, LLM/AI-feature red-teaming) on any codebase in any language. Use this whenever the user mentions security audit, pentest, penetration test, vulnerability, CVE, OWASP, ASVS, bug hunting, hardening, "is this safe", threat model, secrets leak, injection, XSS, SQLi, auth bypass, SSRF, prompt injection, or asks to review a repo/PR/diff/server config for security, even if they do not say "audit".
---

# Security Audit — Claude Code adapter

The canonical, harness-neutral runbook is `security-audit/SKILL.md` (project install) or
`~/.claude/security-audit/SKILL.md` (global install). Read it first; it overrides this adapter.

- Project install: `security-audit/SKILL.md`
- Global install: `~/.claude/security-audit/SKILL.md`
- Command: `/security-audit [triage|standard|deep|diff|llm|config] [target]`

Non-negotiables for every harness:

1. Read `security-audit/00-methodology.md` before doing anything.
2. Run `audit.py modules <target>` and load only the listed modules.
3. Ask the owner before running any external tool; the default scan is native-only.
4. Record findings with `audit.py new-finding`, then `audit.py finish`.
5. Ask before reporting learning proposals upstream; never self-modify the pack.
