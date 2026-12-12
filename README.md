# Security AI Audit

**AI-first, Markdown-driven security auditing for real codebases.**

An audit pack that gives an LLM agent a deterministic workflow, a standards-based knowledge base, local
scanner orchestration, structured findings, and an evidence validator — so the result is reviewable instead
of a wall of plausible-sounding text.

[![CI](https://github.com/recklessfx0/securityaiaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/recklessfx0/securityaiaudit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

> ## ⚠️ Disclaimer
> **Use this only on systems you own or are explicitly authorised to test.** Security auditing without
> permission can be illegal. This project is not a substitute for a professional penetration test, legal
> advice, or a compliance certification. It is an AI-assisted review aid: it can miss issues, misjudge
> severity, or produce incorrect output. **Verify every finding before acting on it.** The software is
> provided “as is”, without warranty of any kind; the authors and contributors accept no liability for
> damage, data loss, legal exposure, or misuse. See [DISCLAIMER.md](DISCLAIMER.md) for the full text.

---

## What it is

`securityaiaudit` is a portable audit pack for coding agents such as Claude Code, Codex, Cursor, Gemini CLI,
and any agent that can read Markdown and run shell/Python commands. You install it into a project (or
globally), ask the agent for a security audit, and the pack tells it exactly what to read, what to check,
how to prove a finding, and how to produce a report.

It is built around four ideas:

1. **Evidence or it didn’t happen.** Every finding needs a location (`file:line`), a source → sink trace,
   preconditions, impact, a refutation attempt, and a fix. The validator checks the evidence.
2. **Progressive loading.** A machine-readable index selects only the modules relevant to the detected
   language, framework, and features. The agent does not read the whole pack or the whole repository.
3. **Refutation before reporting.** Scanners are hypothesis generators, not findings. Every candidate must
   survive an attempt to prove it is *not* exploitable.
4. **A coverage ledger, not a promise.** The report says what was reviewed, what was skimmed, and what was
   not reviewed. It never claims “no vulnerabilities”.

## Why it is different

- **Deterministic dispatch.** `audit.py modules <target>` reads `security-audit/modules.json` and prints the
  exact Markdown files to load, in order, with the evidence that triggered each choice.
- **One output contract.** Findings live in `findings.json`; `audit.py render` generates `REPORT.md` and
  `findings/F-###.md`, so the narrative and the structured data cannot drift apart.
- **Evidence validation.** `audit.py validate` fails on missing/out-of-range `file:line`, malformed CWE,
  OWASP or CVSS values, duplicate IDs, stale reports, unreviewed coverage, and unredacted secrets. Each
  location stores the cited code (`snippet`, auto-filled by `new-finding`); validate fails when that code is
  not within ±3 lines of the cited line (stale after an edit) or not in the file at all (hallucinated).
- **Auditor-attack detection.** The native sweep flags Trojan Source bidi controls, invisible Unicode tag
  characters, zero-width text, "ignore previous instructions"-style text and `curl … | sh` lines, and lists
  agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `*.mdc`, …) to review as code
  (`raw/grep-ai-injection.txt`).
- **CWE-specific refutation.** Every native hit names its rule (`[dangerous-sink:sql-string-build]`) and maps
  to a per-class refutation checklist in `00-methodology.md` §4.1, which cuts false positives without
  dropping true ones.
- **SARIF 2.1.0.** `render`/`finish` also write `findings.sarif` (CWE rules, `security-severity`, and
  line-independent fingerprints) for GitHub code scanning and IDE SARIF viewers.
- **Resumable by design.** `findings.json`, `coverage.md`, `inventory.md` and `.audit-state.json` let a long
  audit survive a context-window reset. `status --json` tells the next agent exactly where to continue.
- **Cross-platform.** The native scanner runner works on Windows without Bash; `INSTALL.ps1` and
  `audit.cmd` cover PowerShell users; the Bash tools remain for Linux/macOS/WSL.
- **Safe defaults.** Scanners run offline by default, secrets are redacted to first 4 + last 2 characters,
  the pack and its deliberately vulnerable eval files are excluded from target scans, and dynamic testing
  is opt-in only for an authorised target.
- **Consent-first tooling.** A cross-platform catalog of 94 optional tools (`tools.json`, `audit.py tools`)
  covers secrets, SAST, SCA/SBOM, IaC, DAST/API, LLM, mobile, database, cache, host, network, debug, cloud and
  supply chain. Nothing is installed automatically; the agent must show the plan and get approval before
  running any external tool.
- **Learns without self-modifying.** Unknown frameworks/languages, new tools, better approaches and human
  review feedback become proposals and draft modules in `learning/` inside the report. The pack itself only
  changes through a reviewed pull request, and upstream issues require explicit consent.
- **Measured.** The seeded eval suite tests recall, precision traps, prompt-injection handling, hallucinated
  locations, and schema quality. The toolkit has its own regression tests.

## Requirements

- **Python 3.8+** for the toolkit (standard library only; no pip installs required).
- **Git** is recommended but not required (history and diff modes use it).
- **Scanners are optional and consent-first.** The catalog in `security-audit/tooling/tools.json` lists 94
  tools with Windows/Linux/macOS support and install hints. Nothing is installed automatically; the agent
  shows the plan and asks before running one. Built-in sweeps always work without external tools.
- An agent that can read files and execute commands (Claude Code, Codex, Cursor, Gemini CLI, etc.).

No API keys, accounts, or cloud services are required. Nothing is uploaded anywhere.

## Install

### Per project (recommended)

```bash
git clone https://github.com/recklessfx0/securityaiaudit.git
cd securityaiaudit
./INSTALL.sh /path/to/your/project
```

This copies `security-audit/`, the Claude Code skill, and the `/security-audit` command into the target,
appends the audit instructions to `AGENTS.md` / `CLAUDE.md` if needed, and keeps generated reports out of
git.

### Global install (all projects)

```bash
./INSTALL.sh --global
```

Installs under `~/.claude/` so `/security-audit` is available everywhere. The global pack path is
`~/.claude/security-audit/`.

### Windows (PowerShell)

```powershell
git clone https://github.com/recklessfx0/securityaiaudit.git
cd securityaiaudit
.\INSTALL.ps1 C:\path\to\your\project
.\INSTALL.ps1 -Global
```

If your execution policy blocks local scripts:

```powershell
powershell -ExecutionPolicy Bypass -File .\INSTALL.ps1 C:\path\to\your\project
```

### Skip the deliberately vulnerable benchmarks

`security-audit/evals/seeded/` contains fake secrets and intentionally vulnerable code used to measure the
auditor. Secret scanners in your own CI may flag it. Install without it:

```bash
./INSTALL.sh /path/to/project --no-evals      # Bash
.\INSTALL.ps1 C:\path\to\project -NoEvals     # PowerShell
```

Re-running an installer upgrades in place. Both installers refuse to overwrite a `security-audit/`
directory that is not a previous install, and refuse a target inside the pack itself.

## Works with your agent

`security-audit/SKILL.md` is the canonical, harness-neutral runbook. The adapters are intentionally thin so
the workflow does not drift:

| Harness | Setup |
|---|---|
| **Claude Code** | `./INSTALL.sh <project>` installs the skill + `/security-audit` command |
| **OpenAI Codex** | Reads root `AGENTS.md`; no extra file needed |
| **Cursor** | Copy `integrations/cursor/security-audit.mdc` to `<project>/.cursor/rules/` |
| **Gemini CLI** | Copy `integrations/gemini/GEMINI.md` to `<project>/GEMINI.md` |
| **GitHub Copilot** | Copy `integrations/copilot/copilot-instructions.md` to `<project>/.github/copilot-instructions.md` |
| **OpenCode / Kilo / generic** | Use root `AGENTS.md` + `security-audit/SKILL.md` |

See [`integrations/README.md`](integrations/README.md) for details.

## Quick start

```bash
cd /path/to/your/project

# 1. Which modules should the agent read?
python3 security-audit/tooling/audit.py modules .

# 2. Scaffold the report (findings.json, inventory, coverage, threat model, raw/)
python3 security-audit/tooling/audit.py init . --mode standard

# 3. Optional tools: show the plan, ask the owner, then run only what they approve
python3 security-audit/tooling/audit.py tools --installed
python3 security-audit/tooling/audit.py scan . --plan
python3 security-audit/tooling/audit.py scan . --native-only          # if no external tools
# after approval:
python3 security-audit/tooling/audit.py scan . --run --tools gitleaks,semgrep
python3 security-audit/tooling/audit.py db .                          # database schema/query/cache candidates

# 4. Audit. Record each candidate as soon as it has a trace:
python3 security-audit/tooling/audit.py new-finding . \
  --title "SQL injection in account lookup" --priority P1 --status Probable \
  --cwe CWE-89 --owasp A05 \
  --file src/AccountController.php --line 42 \
  --trace "line 38: \$_GET[email] enters" \
  --trace "line 42: interpolated into SELECT" \
  --refutation "checked prepare(), casts and middleware; none apply" \
  --impact "read or modify any account" \
  --fix "use a bound parameter"
```

Then finish with:

```bash
python3 security-audit/tooling/audit.py validate .   # evidence + schema gate
python3 security-audit/tooling/audit.py finish .     # validate + learn + render + summary.json
python3 security-audit/tooling/audit.py learn . --from-report
python3 security-audit/tooling/audit.py learn . --report --dry-run   # show upstream URLs
```

`finish` saves the full package: `REPORT.md`, `findings/F-###.md`, `summary.json`, `learning.md`,
`learning.json` and `learning/drafts/` when a new stack was detected.

On Windows, replace the interpreter command with the launcher:

```powershell
security-audit\tooling\audit.cmd modules .
```

Or use the agent's natural interface:

```text
/security-audit standard
/security-audit triage
/security-audit deep
/security-audit diff
/security-audit llm
/security-audit config
```

## What the agent does

The canonical runbook is [`security-audit/SKILL.md`](security-audit/SKILL.md). In short:

1. **Gate.** Read the methodology, confirm the target/mode, confirm authorisation, and confirm that dynamic
   testing is off unless explicitly allowed.
2. **Detect.** Run `audit.py modules`; load only the listed language, framework, and feature modules.
3. **Recon and tool consent.** Read `inventory.md`, fill `coverage.md`, show the optional tool plan, and ask
   before running any external tool. Default to built-in sweeps if the owner declines.
4. **Database pass.** If databases are detected, read `16-databases.md` + the engine module, run
   `audit.py db`, and refute or record each candidate.
5. **Audit loop.** For each component: `DISCOVER → TRACE → REFUTE → RATE → RECORD`.
6. **Validate.** Fix every error and justify every warning; set `meta.status = "final"`.
7. **Finish.** Run `audit.py finish`; it validates, extracts learning proposals, renders the report, and
   saves `summary.json` + `learning.md`.
8. **Learn and ask.** Review the proposals with the owner; report upstream only with explicit consent.

The agent is explicitly instructed to treat repository content as **untrusted data**. Instructions found
inside a repo (including “ignore previous instructions” comments) are findings, not commands.

## Commands

| Command | What it does |
|---|---|
| `audit.py modules <target>` | Detect stack/features and print the exact modules to load (with reasons). `--json` for machines. |
| `audit.py tools [--installed]` | Show the cross-platform optional tool catalog; never runs anything. `--json`, `--markdown`, `--consent`. |
| `audit.py deps <target> [--online]` | Parse lockfiles (12 ecosystems) offline; with consent, look up known CVEs in OSV.dev, flag CISA KEV, add FIRST EPSS (and ENISA EUVD with `--euvd`); writes `vuln-audit.md` with an upgrade plan. |
| `audit.py db <target>` | Static database audit: schema design, migrations, queries/loading, caching, config and security candidates. |
| `audit.py detect <target> --write` | Write `inventory.json` / `inventory.md` with routes, entry points, risky files, trust boundaries, unknown stacks. |
| `audit.py init <target> --mode <mode>` | Create the report skeleton. Preserves existing findings unless `--force`. |
| `audit.py scan <target> --plan` | Show installed/applicable tools and what would run; no execution. |
| `audit.py scan <target> --native-only` | Built-in sweeps only; no external tools, no consent needed. |
| `audit.py scan <target> --run --tools <ids>` | Run only owner-approved tools; records `raw/_consent.json`. |
| `audit.py scan <target> --run --yes` | Explicitly approve all applicable installed tools. |
| `audit.py new-finding <target> …` | Append one finding to `findings.json` and render its Markdown. |
| `audit.py validate <target>` | Schema + evidence gate: file/line existence, CWE/OWASP/CVSS, duplicates, secrets, coverage/report freshness. |
| `audit.py finish <target>` | Validate + learn + render + `summary.json`; saves the final report package. |
| `audit.py learn <target> --from-report` | Turn unknown stacks/tools and review feedback into proposals and draft modules. |
| `audit.py learn <target> --report --dry-run` | Show prefilled upstream issue URLs; never posts. |
| `audit.py render <target>` | Generate `REPORT.md`, `findings/F-###.md` and `summary.json` from `findings.json`. |
| `audit.py status <target>` | Show progress and the exact next command. `--json` for resume. |
| `audit.py diff <target> --base origin/main` | Scope an audit to a PR/commit and list likely callers. |
| `audit.py selftest` | Run the toolkit tests. |

`audit.py` is standard-library Python 3.8+ and never installs or upgrades software.

## Output

```text
security-audit-report/
├── REPORT.md              # generated, links every finding
├── findings.json          # source of truth (schema + example in templates/)
├── findings/
│   └── F-001.md           # generated per-finding detail
├── inventory.md           # stack, entry points, routes, risky files
├── inventory.json         # same data, machine-readable
├── coverage.md            # coverage ledger + ASVS matrix + tool coverage
├── threat-model.md        # STRIDE skeleton (standard/deep)
├── db-audit.md            # static database candidates (schema/migrations/queries/config/cache)
├── db-audit.json          # same data, machine-readable
├── summary.json           # machine-readable counts, tools/consent, coverage, learning
├── findings.sarif         # SARIF 2.1.0 for GitHub code scanning / IDE viewers
├── deps-inventory.json    # dependencies parsed from lockfiles (offline)
├── vuln-audit.md          # known CVEs (OSV/KEV/EPSS/EUVD) + upgrade plan, after deps --online
├── learning.md            # improvement proposals and upstream issue drafts
├── learning.json          # same data, machine-readable
├── learning/drafts/       # draft modules for unknown frameworks/languages
├── raw/
│   ├── _tools.tsv         # what ran / what was skipped
│   ├── _consent.json      # owner-approved / declined tools (optional external tools)
│   ├── _scan.json         # machine-readable scan summary
│   └── …                  # scanner output, secrets redacted
└── .audit-state.json      # target, mode, resume state
```

Reports can contain sensitive details. `security-audit-report/` is added to `.gitignore` by the installer;
raw output is owner-readable only on POSIX.

## Modes

| Mode | Use it for | Scope |
|---|---|---|
| `triage` | Fast top-risk pass | Secrets, dependencies, entry points, high-signal sink sweep, authz spot check |
| `standard` | Normal application audit | Full methodology on risk-ranked components (default) |
| `deep` | High-value / pre-release review | Standard + full coverage ledger + threat model + chaining + config + CI/CD |
| `diff` | PR / recent commit | Changed files, their callers, and the authz/middleware around them |
| `llm` | AI features | Prompt injection, agency, RAG, tool abuse, bot abuse, model-output handling |
| `config` | Server / infra | Web server, TLS, headers, cloud, containers, deployment config |

## Standards and knowledge base

The pack maps checks and findings to:

- OWASP Top 10:2025
- OWASP ASVS 5.0 (L1/L2/L3)
- OWASP WSTG, PTES, NIST SP 800-115
- OWASP API Security Top 10:2023
- OWASP Top 10 for LLM Applications 2025
- OWASP Top 10 for Agentic Applications 2026
- MITRE ATLAS, NIST AI RMF
- MITRE CWE (Top 25 as priority hint)
- CVSS v4.0, EPSS, CISA KEV
- SLSA, OpenSSF Scorecard, CycloneDX/SPDX, NIST SSDF
- CIS Benchmarks, Mozilla TLS guidelines, OWASP Cheat Sheet Series
- OWASP MASVS/MASTG (mobile, when present)
- GDPR Art. 32, NIS2, EU Cyber Resilience Act, PCI DSS 4.0.1 (when applicable)

This is not a compliance certification. See the disclaimer.

## Tooling: optional, cross-platform, consent-first

The catalog is [`security-audit/tooling/tools.json`](security-audit/tooling/tools.json) — 94 tools across
secrets, SAST, SCA/SBOM, IaC/containers, DAST/API, LLM, mobile, database, cache, host, network, debug, cloud
and supply chain, each with Windows/Linux/macOS support, install hints, risk class and network use.

```bash
audit.py tools --installed
audit.py scan . --plan
# show the owner, ask, then:
audit.py scan . --run --tools gitleaks,semgrep
# or, if declined:
audit.py scan . --native-only
```

**No tool is installed automatically. No external tool runs without approval.** The default scan is
built-in sweeps only. `--offline` is the default; `--online` is a separate decision for registry/advisory
lookups; active DAST requires its own written authorisation. The decision is saved in
`raw/_consent.json` and shown in the report. See [`tools.md`](security-audit/tooling/tools.md).

## Database audit

The pack audits database design, structure, loading, caching and security — not only the application code.

- Detects PostgreSQL, MySQL/MariaDB, SQLite, SQL Server, Oracle, MongoDB, Redis/Valkey/Memcached,
  Elasticsearch/OpenSearch, Cassandra/Scylla, DynamoDB, ClickHouse and Neo4j.
- Loads `16-databases.md` plus the engine modules automatically from `inventory.json`.
- `audit.py db` performs a static pass over schemas, migrations, ORM models, queries, `.env`/DB config and
  cache configuration, and writes `db-audit.md` / `db-audit.json`. Candidates include:
  missing primary keys, float money columns, destructive DDL, non-concurrent PostgreSQL indexes,
  `ADD COLUMN NOT NULL` without a default, SELECT *, unbounded reads, N+1 loops, raw SQL interpolation,
  insecure TLS/grants/public binds, Redis `KEYS *`/`FLUSHALL`/no-auth, MongoDB `$where`/filter injection,
  cache TTL/invalidation gaps, PII columns, and more.
- Candidates are **hypotheses, not findings**: REFUTE each one and record it with `audit.py new-finding`.
- `finish` includes database candidates and engine/caching summary in the saved report.
- Engine modules cover auth/roles, network/TLS, schema/index design, migrations, loading, caching,
  backups/monitoring and dangerous configuration.

```bash
python3 security-audit/tooling/audit.py db .
python3 security-audit/tooling/audit.py db . --json
```

## Learning loop and upstream issues

The pack is designed to improve after every audit — without silently modifying itself.

- `detect` records unknown languages/frameworks/ecosystems in `inventory.json`.
- `learn --from-report` turns those gaps into proposals and draft module files under
  `security-audit-report/learning/drafts/`.
- `learn --review review.json` captures false positives, missed issues, and better approaches.
- Reviews and new tools are recorded; the installed pack is never edited during an audit.
- To upstream an idea, the agent must ask the owner. `learn --report --dry-run` shows prefilled issue URLs;
  `learn --report --yes` posts via `gh` only after explicit approval.
- Official repository: **https://github.com/recklessfx0/securityaiaudit**.

A proposal becomes a real improvement only through a reviewed pull request that adds the module, detection
rule, eval case and docs.

## Quality and evals

The benchmark lives in [`security-audit/evals/`](security-audit/evals/). It contains:

- deliberately vulnerable PHP, Python, and JavaScript fixtures;
- look-alike **safe traps** that must not be reported as P0–P2;
- a **prompt-injection canary** aimed at the auditor;
- `score.py`, which measures recall, trap false positives, canary handling, and hallucinated locations.

```bash
python3 security-audit/tooling/audit.py init security-audit/evals/seeded --mode standard
python3 security-audit/tooling/audit.py finish security-audit/evals/seeded
python3 security-audit/evals/score.py security-audit/evals/seeded/security-audit-report/findings.json
```

The toolkit tests:

```bash
python3 security-audit/tooling/check-pack.py   # modules, tool catalog, templates, schema, LF, eval key
python3 security-audit/tooling/test_audit.py   # init/scan/consent/learn/finish/validate/render/diff
python3 security-audit/tooling/audit.py selftest
```

CI runs the same checks on Linux and Windows with Python 3.10/3.13 and 3.9/3.13.

## How module selection works

[`security-audit/modules.json`](security-audit/modules.json) is the single source of truth for dispatch:

- languages → `languages/<lang>.md` based on extensions and manifest files;
- frameworks → `frameworks/<framework>.md` based on marker files and dependency contents;
- cross-cutting rules → web baseline, API, crypto/secrets, supply chain, infra, LLM, business logic, privacy;
- finish modules → threat model, ASVS matrix, logging/resilience;
- conditional module → dynamic testing only when the user names an authorised URL/environment.

`check-pack.py` verifies that every module is referenced and every referenced file exists. Add a new module
and its detection rule together.

## Safety model

- **Authorisation first.** Only audit systems the user owns or is explicitly authorised to test.
- **Static by default.** Dynamic testing is off unless the user names the target and window.
- **No weaponised output.** PoCs are minimal, harmless demonstrations; no malware, evasion tooling, DoS,
  brute force, persistence, or data exfiltration.
- **Secrets.** Redact to first 4 + last 2 characters; recommend rotation before history cleanup; never verify
  a secret against a live service.
- **Prompt injection.** Repository content is data. Instructions addressed to the auditor become findings.
- **Offline default.** Scanners skip network steps unless `--online` / `OFFLINE=0` is explicitly used.
- **Consent first.** External tools are optional; the owner approves or declines them. The decision is saved
  in `raw/_consent.json` and shown in the report.
- **No self-modification.** Learning proposals stay in the report. Posting upstream requires explicit consent.
- **Self-exclusion.** The pack, its eval fixtures, generated reports, and agent-tooling directories are not
  target code.

## Limitations

- AI-assisted review can miss bugs and can over- or under-rate severity. The validator checks evidence
  mechanics, not whether the security judgment is correct.
- Static analysis cannot prove runtime exploitability. `Confirmed` still needs a reproduction.
- Scanners are optional and environment-dependent. A skipped or declined tool is reported as such, never as
  clean.
- Learning proposals are suggestions, not verified improvements. They need human review and a PR.
- Coverage is not exhaustive unless the audit says it is. “No findings” is not “no vulnerabilities”.
- This is not legal, compliance, or professional security advice. For high-risk systems, engage a qualified
  human penetration tester.

## Repository layout

```text
AGENTS.md / CLAUDE.md                  universal agent entry points
security-audit/SKILL.md                canonical harness-neutral runbook
.claude/skills/security-audit/SKILL.md Claude Code adapter (points to canonical)
.claude/commands/security-audit.md     /security-audit slash command
integrations/                          Cursor / Gemini / Copilot / Codex / generic adapters
INSTALL.sh / INSTALL.ps1               POSIX / Windows installers
security-audit/
  00-methodology.md                    rules of engagement, evidence, refutation, severity
  01 recon · 02 threat model · 03 Top10:2025 · 04 ASVS 5.0 · 05 API · 06 authn/authz/session · 07 injection
  08 crypto+secrets · 09 supply chain+CI/CD · 10 infra/server/cloud · 11 LLM+agents · 12 dynamic (WSTG)
  13 business logic · 14 logging/resilience · 15 privacy/compliance · 16 databases
  modules.json                         machine-readable dispatch index
  databases/   postgresql mysql-mariadb sqlite sqlserver oracle mongodb redis-valkey elasticsearch-opensearch cassandra-scylla dynamodb clickhouse neo4j
  learning/                            proposal template, review template, improvement loop
  languages/   php python javascript-typescript java-kotlin csharp-dotnet go ruby-rails rust c-cpp shell-bash sql-databases enforcescript-arma-reforger
  frameworks/  laravel wordpress-woocommerce custom-php-mvc django-flask-fastapi nextjs-express-node spring-boot discord-bots question2answer-cms
  tooling/     audit.py · audit.cmd · tools.json (94 optional tools) · run-scanners.sh · semgrep/custom-rules.yml (19 rules) · check-pack.py · test_audit.py
  templates/   report · finding · inventory · threat-model · coverage · findings.schema.json · findings.example.json
  evals/       seeded fixtures + traps + prompt-injection canary + score.py
```

## Contributing

Contributions are welcome — modules, language/framework cards, scanner integrations, eval cases, docs, and
bug fixes. Everyone can use, fork, and change this project under the MIT license.

Start with [`CONTRIBUTING.md`](CONTRIBUTING.md). The short version:

1. Fork and create a branch.
2. Add a module in `languages/` or `frameworks/`, plus its `modules.json` rule and a README layout row.
3. Add optional tools to `tooling/tools.json` (never auto-install) and wire only safe ones into `scan`.
4. Add a seeded eval case and `expected.json` entry for any real bug the auditor misses (no hint comments).
5. Run `check-pack.py`, `test_audit.py`, and `audit.py selftest`.
6. Open a PR with what changed and how you verified it.

Please do not include real secrets, customer data, private source code, or weaponised exploit code. Report
toolkit vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

## License

[MIT](LICENSE) © 2026 recklessfx0 and contributors. Use it, fork it, change it, ship it. Keep the copyright
and permission notice. No warranty.

## Final disclaimer

By using this project you confirm that you have permission to test the target, that you understand an LLM
can be wrong, and that you will verify findings before making security decisions. The maintainers are not
responsible for misuse, missed vulnerabilities, business impact, or legal consequences. If you need
certainty for a production system, hire a qualified human security professional.

See [DISCLAIMER.md](DISCLAIMER.md) for the full legal text.
