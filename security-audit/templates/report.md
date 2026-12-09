# Security Audit Report — <project>

> This is the human-readable output. `audit.py render` generates it from `findings.json`; edit the JSON,
> not this file. Put narrative in `meta.executive_summary`, `meta.positive_observations`,
> `meta.compliance`, `meta.residual_risk` rather than in free-form sections.

- **Date**: <YYYY-MM-DD> · **Mode**: triage|standard|deep|diff|llm|config · **Commit/version**: <sha>
- **Scope**: <paths, URLs, environments> · **Out of scope**: …
- **Auditor**: LLM-assisted (model: <name>) — human review recommended before acting on P0/P1.
- **Standards used**: OWASP Top 10:2025, ASVS 5.0 (L2), API Top 10:2023, LLM Top 10 2025, Agentic Top 10 2026, CWE, CVSS v4.0.
- **Dynamic testing performed**: yes/no (targets, window, rate limits)
- **Tools run**: name+version (see `coverage.md` and `raw/_tools.tsv`) · **Not available**: …

## 1. Executive summary
3–6 sentences, plain language, in the owner's language. Overall posture (Critical/High/Medium/Low), top 3 risks, what to do first this week.

| Priority | Count |
|---|---|
| P0 Critical | n |
| P1 High | n |
| P2 Medium | n |
| P3 Low | n |
| Info | n |

## 2. Top risks & recommended order of fixes
Numbered list; each item links to `findings/F-###.md`; group quick wins (<1 h) separately.

## 3. Attack surface & architecture notes
Stack, entry points, trust boundaries, assets (from `inventory.md`). Link `threat-model.md`.

## 4. Findings (summary table)
| ID | Title | Priority | Status | CWE | Top10:2025 | Component | Fix effort |
|---|---|---|---|---|---|---|---|

## 5. Positive observations
Controls verified as working (with evidence). At least one if the audit was substantive.

## 6. Standards coverage
- OWASP Top 10:2025 A01–A10: pass / fail / not verified (+ finding ids)
- ASVS 5.0 chapters V1–V17: pass / fail / n.a. / not verified (see `coverage.md`)
- API Top 10 / LLM Top 10 / ASI (if applicable)

## 7. Compliance observations (non-vulnerability)
GDPR/PCI/CRA/NIS2/age-gating/health-claims flags for the owner — not legal advice.

## 8. Coverage & residual risk
What was reviewed fully / partially / not at all (see `coverage.md`). Required statement:
> No further issues were identified **within the reviewed coverage**; residual risk: …

## 9. Remediation roadmap
0–48 h (rotate secrets, patch P0) · 7 days (P1) · 30 days (P2) · backlog (P3) · systemic improvements (CI scanners, central authz, CSP, tests).

## Appendix A — Methodology and tools
DISCOVER → TRACE → REFUTE → RATE → FIX; scanner output is a hypothesis, never a finding by itself.

## Appendix B — Retest checklist
Every P0/P1 needs a retest step and a regression test.
