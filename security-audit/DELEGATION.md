# Delegation — separating discovery from judgement (anti-bias protocol)

The agent that finds a candidate is the worst judge of whether it survives: it has already built a story
around it. This file splits the audit loop of `SKILL.md` into three roles so a **different context** runs
Pass B. It changes who does each step, not the rules: `00-methodology.md` still overrides everything, and
every role follows `SKILL.md`, the consent gates and the evidence gate (`audit.py validate`).

Use it in `standard` and `deep` mode whenever the harness can start subagents or fresh sessions. `triage`
and `diff` may use the single-agent fallback below.

## Roles

| Role | Sees | Never sees | Produces | Writes with |
|---|---|---|---|---|
| **Hunter** (Pass A — DISCOVER, TRACE) | its assigned components from `coverage.json` / `inventory.json`, the modules `audit.py modules` lists, `raw/` | other hunters' candidates | candidate briefs (below) | `audit.py coverage --set <path> --status full\|skimmed --reviewer hunter --pass A` |
| **Independent Verifier** (Pass B — REFUTE, RATE) | one candidate brief + the cited code and its callers | the hunter's reasoning, opinions or severity guess | a verdict: *refuted* (with the reason) or *survives* (with trace, refutation and rating) | `audit.py new-finding … --refutation "…"` for survivors only |
| **Coverage Critic** | `coverage.json`, `inventory.md`, `findings.json`, `raw/_tools.tsv`, `audit.py status --json` | — | blind spots: unreviewed high-risk components, entry points with no row, skipped tools reported as clean, gaps without a reason | `audit.py coverage --set … --reviewer critic` (new rows / statuses), a note to the orchestrator |

The **orchestrator** (the session the user talks to) owns scope, consent, `init`, `scan`, task assignment,
and `finish`. It is the only role that asks the owner anything, and the only one that may run external
tools or `--online` lookups (after consent, as in `SKILL.md` step 2).

## Candidate brief (Hunter → Verifier)

Facts only. The hunter's conviction is exactly the bias the verifier must not inherit.

```text
candidate: <one-line class, e.g. "string-built SQL in account lookup">
cwe: CWE-89
source: src/AccountController.php:38  ($_GET['email'])
sink:   src/AccountController.php:42  (query string concatenation)
path:   38 -> 40 (passed to lookup()) -> 42
question: is this reachable by an unauthenticated or low-privilege user, and does anything neutralise it?
```

Do **not** include: "this is clearly exploitable", a proposed priority, a PoC narrative, or the hunter's
refutation attempt. The verifier rebuilds those independently.

## Verifier protocol (Pass B in a fresh context)

1. Read the cited lines and **every caller** up to the entry point. Read the middleware/guards that are
   actually bound to that route, not the ones that exist somewhere in the codebase.
2. Work through the class row of `00-methodology.md` §4.1 (CWE-specific refutation checklist). Try to prove
   the candidate is **not** exploitable: parameterisation, auto-escaping, casts, allowlists, auth middleware,
   dead code, test-only path, config that disables it. A WAF is not a mitigation.
3. Verdict:
   - **Refuted** → do not record a finding. Record the refutation instead, with the concrete reason:
     `audit.py reject <target> --candidate "…" --file src/A.php --line 42 --rule sql-string-build
     --reason "$email is validated by FILTER_VALIDATE_EMAIL at :39 and bound at :42" --reviewer verifier`.
     It lands in `findings.json` `rejected[]`, so a resumed session does not re-discover it.
   - **Survives** → record it with `audit.py new-finding`, with your own `--trace`, `--refutation` (what you
     tried and why it failed), impact and status (`Possible` / `Probable` / `Confirmed` as defined in `SKILL.md`).
     Unless it is `Confirmed`, add `--validation-plan`: the check that would settle it (it goes to
     `NEEDS-VALIDATION.md`).
4. Never upgrade a status because the hunter was confident. Unverified chain ⇒ `Possible`.

## Resuming

A new session starts with `audit.py status --json` and `audit.py reject --list`. Hunters skip candidates
already listed there unless `validate` reports that their code changed since the refutation.

## Coverage Critic protocol

Run once after the hunters finish and again before `finish`:

- every `critical`/`high` component in `coverage.json` is `full` or `skimmed`, or has a reason;
- every entry point in `inventory.md` maps to a ledger row (add missing ones with `audit.py coverage --set
  <path> --status not-reviewed --reason "…" --reviewer critic`);
- every tool in `raw/_tools.tsv` that did not run is listed as skipped, not clean;
- detected databases have a ledger row and `audit.py db` output;
- `audit.py validate` shows no `without a reason` coverage warning.

The critic reports gaps; the orchestrator decides whether to assign more hunting or record the gap as
residual risk.

## Pre-final semantic spot-check

`validate` checks evidence mechanically (file exists, line matches, fields present). Before setting
`meta.status = "final"`, a fresh context (the verifier or critic role) checks a sample of the findings —
every P0/P1 plus the next three by priority (`audit.py spotcheck` picks it and writes `SPOT-CHECK.md`) — for
what a parser cannot see:

- the cited guard/middleware really applies to the route in the trace (not just exists in the codebase);
- the trace's source is attacker-controlled under the stated preconditions;
- the proposed fix closes the **root cause** for every listed location, not only the first one;
- the priority matches the impact and preconditions written in the finding.

```bash
$AUDIT spotcheck <target>                                    # sample + SPOT-CHECK.md checklist
$AUDIT spotcheck <target> --record F-001 --record F-004 --result pass --reviewer verifier \
  --note "guards traced to routes/api.php:12; fix covers both callers"
$AUDIT spotcheck <target> --record F-003 --result fail --reviewer verifier \
  --note "fix only patches export(); import() builds the same query"
```

A `fail` means: fix the finding (or downgrade it), then record it again. Each result stores a fingerprint of
the finding; if the finding changes afterwards, `validate` asks for a re-check. With `meta.status = "final"`,
`validate` warns about a missing, incomplete, failed or stale spot-check, so `validate --strict` blocks the
final report until it is done (`triage` mode is exempt).

## Harness mapping

| Harness | Hunter / Verifier / Critic run as |
|---|---|
| Claude Code | subagents (Task/Agent tool) with a prompt that contains only the role section above and its inputs |
| Codex, Gemini CLI, OpenCode, Kilo | a new session / subagent per role, started from the same repository and report directory |
| Cursor, Copilot, IDE chats | separate chats; paste the candidate brief, not the previous conversation |
| No subagents at all | single-agent fallback (below) |

All roles share state only through files: `coverage.json`, `findings.json`, `raw/`, and the candidate
briefs. Never pass a transcript between roles.

## Single-agent fallback

When the harness cannot isolate contexts, run the same steps in one session with these rules:

1. Finish Pass A for a component and write the candidate briefs **before** refuting any of them.
2. For each brief, re-read the code from the source line forward as if it were someone else's claim; write
   the refutation attempt first, the verdict second.
3. Before `finish`, run the Coverage Critic checklist and the spot-check explicitly and record them with
   `audit.py coverage … --reviewer self --pass critic` and `audit.py spotcheck … --reviewer self`, so the
   report shows that independence was **not** available.
4. State in `meta.residual_risk` that discovery and verification were done by the same agent.

`SKILL.md` stays canonical: if anything here seems to conflict with it or with `00-methodology.md`, they win.
