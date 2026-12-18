# Security AI Audit Skill — AI Security Audit Pack for Claude Code, Cursor, Codex & Gemini CLI

**Turn your AI coding agent into a disciplined application security reviewer.** Security AI Audit is an
open-source, evidence-first security audit pack for LLM coding agents. It covers OWASP Top 10:2025, ASVS 5.0,
CWE, CVSS v4, dependency CVE lookup (OSV, CISA KEV, EPSS) and SARIF output. It runs locally with no API key
and no code upload.
<img width="1920" height="1080" alt="owl-wallpaper" src="https://github.com/user-attachments/assets/d6e0ac5a-8a6d-427d-b133-44d28eb363b8" />

[![CI](https://github.com/recklessfx0/securityaiaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/recklessfx0/securityaiaudit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![OWASP Top 10:2025](https://img.shields.io/badge/OWASP-Top%2010%3A2025-black.svg)](https://owasp.org/Top10/)
[![OWASP ASVS 5.0](https://img.shields.io/badge/OWASP-ASVS%205.0-black.svg)](https://owasp.org/www-project-application-security-verification-standard/)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-informational.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

```text
You:    /security-audit standard
Agent:  detects your stack → loads only the relevant checklists → runs safe local sweeps
        → asks before any external tool → traces source → sink → tries to refute each candidate
        → records evidence → validates it → writes REPORT.md, findings.json, findings.sarif
```

![Security AI Audit demo: audit.py validate catching a hallucinated finding and generating REPORT.md](docs/media/demo.gif)

<details>
<summary><b>Screenshots: evidence gate failure (<code>validate</code>) &amp; generated <code>REPORT.md</code></b></summary>

| Evidence gate catches an LLM hallucination (`audit.py validate`) | Generated `REPORT.md` &amp; `findings/F-001.md` |
|---|---|
| ![audit.py validate catching hallucinated line and snippet](docs/media/validate-fail.png) | ![Generated REPORT.md and F-001.md evidence preview](docs/media/report-preview.png) |

High-resolution MP4 recording (22s, 1280×720): [`docs/media/demo.mp4`](docs/media/demo.mp4).

</details>

### Plain prompt vs. Security AI Audit (what actually changes)

Why not just ask your agent *"Check my code for security issues"*? Because an unguided prompt has no deterministic guardrails. Here is the concrete difference on the same codebase (including our [`security-audit/evals/seeded/`](security-audit/evals/) benchmark — 30 planted vulns across 8 stacks, 10 safe look-alike "traps", and a prompt-injection canary):

| What happens | Plain *"Check my code for security issues"* | **Security AI Audit (`audit.py` + pack)** |
|---|---|---|
| **Hallucinated lines & stale snippets** | Frequently cites non-existent lines or misquotes code | **`audit.py validate` exits `1`** if a cited `file:line` snippet does not match the actual file on disk |
| **Safe look-alikes (false positives)** | Often flags parameterised queries or allowlisted proxies as vulnerable | Mandatory **Pass B refutation**; native sweep hits **25 / 30** seeded vulns + canary with **0 / 10** trap false positives (`score.py`) |
| **Silent gaps in coverage** | Stops early or skips directories without telling you | **`coverage.json`** tracks every component as `full`, `skimmed`, `not-reviewed`, or `out-of-scope` |
| **Known CVEs in dependencies** | Guesses from stale training data; misses transitive lockfile versions | **`audit.py deps`** parses 12 lockfile ecosystems offline; with consent queries **OSV, CISA KEV, EPSS** |
| **Broken or conflicting fix suggestions** | Inline prose or diffs that don't apply cleanly | **`audit.py patch`** tests unified diffs in memory against the repo and flags overlapping hunks |
| **Context bloat ("god skill")** | Dumping generic checklists crowds out real code | **`audit.py modules`** detects your stack and loads only the 3–5 matching checklists |
| **Deliverables & CI** | Chat text you have to copy-paste | **`REPORT.md`**, offline zero-JS **`REPORT.html`**, **`findings.sarif`** (GitHub Code Scanning), and **`action.yml`** |

> [!WARNING]
> **Only audit systems you own or are explicitly authorised to test.** This is an AI-assisted review aid,
> not a penetration test, a compliance certification or legal advice. It can miss issues and misjudge
> severity, so verify every finding before acting on it. Full text: [DISCLAIMER.md](DISCLAIMER.md).

---

## Table of contents

- [Why Security AI Audit](#why-security-ai-audit)
- [Key features](#key-features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start (5 minutes)](#quick-start-5-minutes)
- [How-to guides](#how-to-guides)
- [Real-world scenarios](#real-world-scenarios)
- [Command reference](#command-reference)
- [Audit modes](#audit-modes)
- [Report output](#report-output)
- [Supported languages, frameworks and databases](#supported-languages-frameworks-and-databases)
- [Standards coverage](#standards-coverage)
- [Privacy: what leaves your machine](#privacy-what-leaves-your-machine)
- [Safety model](#safety-model)
- [Accuracy, evals and testing](#accuracy-evals-and-testing)
- [Limitations](#limitations)
- [FAQ](#faq)
- [Repository layout](#repository-layout)
- [Contributing](#contributing) · [Security](#reporting-a-vulnerability-in-this-project) · [License](#license)

---

## Why Security AI Audit

Ask an LLM to "find security bugs" and you usually get a confident list in which some issues are real, some
are invented, and the line numbers may not exist. Classic SAST scanners are precise but noisy, and they don't
reason about authorisation, business logic or AI features. Security AI Audit gives the agent a **workflow,
a knowledge base and an evidence gate**, so the result is a report a human can review and trust.

| | Ad-hoc "review my code" prompt | Traditional SAST scanner | **Security AI Audit** |
|---|---|---|---|
| Reasons about authz, business logic, LLM agency | Sometimes | Rarely | **Yes, with per-class checklists** |
| Every finding has `file:line`, source → sink trace, fix | No | Partly | **Enforced by `audit.py validate`** |
| Detects invented or stale evidence | No | n/a | **Yes: the cited code must exist at the cited line** |
| Tries to refute each candidate before reporting | No | No | **Mandatory refutation pass** |
| Says what was *not* reviewed | No | No | **Coverage ledger, never "no vulnerabilities"** |
| Known CVEs in dependencies, prioritised by KEV/EPSS | No | Separate tool | **Built in (`deps`), consent-gated** |
| Resists prompt injection hidden in the repo | No | n/a | **Treats repo text as data; flags hidden Unicode** |
| Output for GitHub code scanning | No | Usually | **SARIF 2.1.0** |

Security AI Audit **complements** tools like Semgrep, CodeQL, Gitleaks, Trivy or OSV-Scanner. It can
orchestrate them (with your approval) and treats their output as hypotheses to verify.

## Key features

**Evidence and accuracy**
- **Evidence or it didn't happen.** Every finding needs a location, a source → sink trace, preconditions,
  impact, a refutation attempt and a fix. `audit.py validate` fails on missing or out-of-range lines,
  malformed CWE/OWASP/CVSS values, duplicate IDs and unredacted secrets.
- **Hallucination and drift check.** `new-finding` stores the cited code with each location. `validate` fails
  if that code is no longer near the cited line (stale after an edit) or isn't in the file at all (invented).
- **Anti-bias role separation & semantic spot-check.** [`DELEGATION.md`](security-audit/DELEGATION.md)
  separates **Hunter**, **Independent Verifier** and **Coverage Critic** roles (with a clean single-agent
  fallback), and `audit.py spotcheck` runs a pre-final semantic review before `meta.status = "final"`.
- **CWE-specific refutation & rejected trail.** Each candidate class (SQLi, SSRF, XSS, IDOR, deserialisation,
  prompt injection…) has a checklist of what really disproves it. `audit.py reject` records disproved Pass B
  candidates so resumed audits don't re-raise the same false positives, while non-`Confirmed` findings carry a
  `validation_plan` rendered to `NEEDS-VALIDATION.md`.
- **Verified fix patches & regression tests.** Attach unified diffs (`new-finding --patch` or `audit.py patch`)
  stored under `patches/F-###.patch`; pure-stdlib hunk verification in `validate` fails if a patch is stale,
  hallucinated, escapes the target, or leaks an unredacted secret.
- **Cross-audit baseline & memory.** `audit.py compare --baseline <prev> --carry-over` classifies findings as
  `NEW`, `PERSISTENT`, `REGRESSED`, `FIXED` (only when cited code changed), `MISSING`, or `REFUTED`, and carries
  over unchanged `rejected[]` false positives while re-opening drifted ones.
- **Machine-readable coverage ledger.** `coverage.json` is the validated source of truth rendered to
  `coverage.md`; `validate --strict` blocks unexplained gaps so the report never says "no vulnerabilities".

**Detection**
- **Built-in sweeps, no installs:** 40+ dangerous-sink rules for the major web and backend languages,
  20+ secret patterns (always redacted), authorisation and config hints, PHP taint hints, risky files.
- **Known CVEs in dependencies:** lockfiles for 12 ecosystems → OSV.dev (GitHub Advisory Database, PyPI,
  npm, Packagist, Go, RustSec, RubyGems, NuGet…) + **CISA KEV** + **FIRST EPSS** (+ **ENISA EUVD**), with
  one upgrade target per package.
- **Database audit lane:** schema, migrations, queries, caching and configuration for 12 engines.
- **Opt-in read-only TLS & HTTP header probe:** `audit.py probe --authorized-url` checks TLS version/cert,
  legacy TLS 1.0/1.1, HSTS, CSP, framing, nosniff, CORS reflection and cookie flags on an owner-authorised
  staging URL — zero payloads, zero redirects, zero external binaries, cookie values never stored.
  Link-local and cloud metadata hosts (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`, …,
  also in decimal/hex spellings or via DNS) are refused unless `--allow-link-local` is passed.
- **AI/LLM security:** OWASP LLM Top 10 2025 and Agentic Top 10 2026 checks, plus detection of
  auditor-targeted prompt injection, Trojan Source bidi characters and invisible Unicode in agent rule files
  (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `*.mdc`).

**Workflow**
- **Deterministic dispatch, hotspot ranking & playbook hints:** `audit.py modules` selects exact checklists
  from the stack, `audit.py detect` ranks the highest-risk code files first (`hotspots` in `inventory.md`,
  `coverage.json`, and `status --json`; test files that score 0 are left out), and `security-audit/playbook.json`
  surfaces concrete next-step checks. The native dangerous-sink sweep skips pure `//`, `#` and `--` comment
  lines (secrets in comments are still reported).
- **Structured owner intake (`questions.md`):** `audit.py init` scaffolds 5–8 stack-aware questions for
  `standard`/`deep` audits (auth, tenancy, scope, deployment, compliance) so agents record owner context instead
  of guessing from code.
- **One-command install & native stdlib-only MCP server:** install in one line via
  `npx skills add recklessfx0/securityaiaudit` (or `INSTALL.sh` / `INSTALL.ps1`), or connect
  [`integrations/mcp/audit_mcp.py`](integrations/mcp/README.md) over `stdio` for Claude Desktop/Code, Cursor,
  VS Code Copilot, Windsurf and OpenCode — zero `pip install`, root-confined, with human consent via MCP elicitation.
- **Consent first & resilient scanner execution:** 94 optional, cross-platform tools with per-tool timeouts
  (`--tool-timeout`), process-tree cleanup, failure classification (`timeout`, `missing-config`,
  `nonzero-exit` logged as coverage gaps) and 24 h content-hash caching (`raw/_cache.json`).
- **Resumable:** `findings.json`, `coverage.json` and `status --json` let a long audit survive a
  context-window reset or a hand-off to another agent.
- **Works everywhere:** Windows (PowerShell, no Bash needed), Linux, macOS; Python standard library only.
- **Learns safely:** unknown stacks and reviewer feedback become proposals and draft modules. The pack never
  edits itself, and nothing is posted upstream without consent.

## How it works

```mermaid
flowchart LR
    A[Gate:<br/>authorisation, mode] --> B[Detect:<br/>stack → modules]
    B --> C[Recon + sweeps:<br/>native, consented tools,<br/>deps, db]
    C --> D[Discover]
    D --> E[Trace<br/>source → sink]
    E --> F{Refute}
    F -- refuted --> D
    F -- survives --> G[Rate:<br/>CVSS v4 + context]
    G --> H[Record:<br/>new-finding]
    H --> D
    H --> I[Validate:<br/>evidence gate]
    I --> J[Finish:<br/>REPORT.md, SARIF,<br/>summary.json]
```

The full runbook every agent follows is [`security-audit/SKILL.md`](security-audit/SKILL.md). The rules of
engagement are in [`security-audit/00-methodology.md`](security-audit/00-methodology.md).

## Requirements

- **Python 3.8+** (standard library only; no `pip install`).
- **An AI coding agent** that can read files and run commands: Claude Code, OpenAI Codex, Cursor,
  Gemini CLI, GitHub Copilot, OpenCode, Kilo or similar.
- **Git** (recommended; needed for `diff` mode).
- **Optional:** any of the 94 catalogued scanners (Semgrep, Gitleaks, Trivy, OSV-Scanner, …). None are
  required.

No account, API key or cloud service is needed.

## Installation

### Into one project (recommended)

```bash
git clone https://github.com/recklessfx0/securityaiaudit.git
cd securityaiaudit
./INSTALL.sh /path/to/your/project
```

This copies `security-audit/`, the Claude Code skill and the `/security-audit` command into your project,
adds the audit instructions to `AGENTS.md` / `CLAUDE.md`, and adds `security-audit-report/` to `.gitignore`.

### One command with the `skills` CLI

```bash
npx skills add recklessfx0/securityaiaudit                    # into this project; asks which agents
npx skills add recklessfx0/securityaiaudit -g -a claude-code   # for all projects, Claude Code only
```

The third-party [`skills`](https://github.com/vercel-labs/skills) CLI (Node.js) installs the self-contained
`security-audit/` pack (runbook, modules and `tooling/audit.py`) as one skill: `.claude/skills/security-audit/`
for Claude Code, `.agents/skills/security-audit/` for Codex, Cursor, Gemini CLI and others. It does not add the
`/security-audit` command, the `AGENTS.md` / `CLAUDE.md` block, the `.gitignore` entry or the `--no-evals`
option: use the installers below for those.

### Windows (PowerShell)

```powershell
git clone https://github.com/recklessfx0/securityaiaudit.git
cd securityaiaudit
.\INSTALL.ps1 C:\path\to\your\project
```

If the execution policy blocks local scripts:
`powershell -ExecutionPolicy Bypass -File .\INSTALL.ps1 C:\path\to\your\project`

### For all projects (global, Claude Code)

```bash
./INSTALL.sh --global          # PowerShell: .\INSTALL.ps1 -Global
```

This installs into `~/.claude/` so `/security-audit` works in every project.

### Without the benchmark fixtures

`security-audit/evals/seeded/` contains deliberately vulnerable code and fake secrets for measuring the
auditor, and your CI secret scanner may flag it. To leave it out:

```bash
./INSTALL.sh /path/to/project --no-evals      # PowerShell: .\INSTALL.ps1 C:\path\to\project -NoEvals
```

Re-running the installer upgrades in place. It refuses to overwrite a `security-audit/` folder that isn't
a previous install.

### Connect your agent

| Agent | Setup |
|---|---|
| **Claude Code** | Done by the installer: skill + `/security-audit` command |
| **OpenAI Codex** | Reads the root `AGENTS.md`; nothing else needed |
| **Cursor** | Copy `integrations/cursor/security-audit.mdc` → `<project>/.cursor/rules/` |
| **Gemini CLI** | Copy `integrations/gemini/GEMINI.md` → `<project>/GEMINI.md` |
| **GitHub Copilot** | Copy `integrations/copilot/copilot-instructions.md` → `<project>/.github/copilot-instructions.md` |
| **OpenCode / Kilo / any agent** | Point it at `AGENTS.md` and `security-audit/SKILL.md` |
| **Any MCP client** (Claude Desktop/Code, Cursor, VS Code Copilot, Windsurf, OpenCode) | Add the stdlib-only MCP server `integrations/mcp/audit_mcp.py`; external scanners and online CVE lookups ask the owner through the client first ([setup](integrations/mcp/README.md)) |

Details: [`integrations/README.md`](integrations/README.md).

## Quick start (5 minutes)

**With Claude Code**, open your project and type:

```text
/security-audit triage
```

**With any other agent**, paste:

```text
Run a triage security audit of this repository. Follow AGENTS.md and security-audit/SKILL.md.
Ask me before running any external tool or making network requests.
```

The agent will:

1. read the methodology and run `audit.py modules .` to choose checklists;
2. scaffold `security-audit-report/`;
3. run the built-in sweeps and show you which optional tools are available;
4. **ask** before running any of them, and before any dependency CVE lookup;
5. trace, refute and record findings, then validate and write `REPORT.md`.

Open `security-audit-report/REPORT.md` when it finishes. Prefer to drive it yourself? See
[How to run an audit manually](#how-to-guides).

## How-to guides

<details open>
<summary><b>How to run your first full audit with an AI agent</b></summary>

1. Install the pack into the project (see [Installation](#installation)).
2. Start your agent in the project folder and ask for a `standard` audit:
   - Claude Code: `/security-audit standard`
   - Others: *"Run a standard security audit following AGENTS.md and security-audit/SKILL.md."*
3. Confirm the scope when asked: which folders, whether dynamic testing is allowed (default: **no**), and
   which optional tools may run.
4. Review `security-audit-report/REPORT.md`. Each finding links to `findings/F-###.md` with the trace,
   refutation, CVSS v4 vector and fix.
5. Fix in priority order (P0 → P3), then ask the agent to re-run `validate` so evidence still matches the code.

</details>

<details>
<summary><b>How to run an audit manually (without an agent driving)</b></summary>

```bash
AUDIT="python3 security-audit/tooling/audit.py"      # Windows: security-audit\tooling\audit.cmd

$AUDIT doctor .                      # 1-second health check: Python, git, pack, scanners, MCP
$AUDIT modules .                     # which checklists apply, and why
$AUDIT init . --mode standard        # findings.json, inventory, coverage, threat model, raw/
$AUDIT scan . --native-only          # built-in sweeps, no external tools
# after the owner approves: --run --tools semgrep,gitleaks [--tool-timeout semgrep=900] [--no-cache]
$AUDIT deps .                        # dependency inventory (offline)
$AUDIT db .                          # database candidates (if databases are detected)
$AUDIT scan . --plan                 # optional tools + playbook hints: what to check next, and why
# only for a URL the owner authorised: read-only TLS/HSTS/CSP/CORS/cookie check, no payloads
$AUDIT probe . --authorized-url https://staging.example.com/ --yes --authorized-by "owner"
$AUDIT coverage . --set app/ --status full   # coverage ledger: coverage.json -> coverage.md

# Read raw/*.txt: these are hypotheses. Trace and refute each one, then record survivors:
$AUDIT new-finding . --title "SQL injection in account lookup" --priority P1 --status Probable \
  --cwe CWE-89 --owasp A05 --file src/AccountController.php --line 42 \
  --trace "src/AccountController.php:38 - \$_GET[email] enters" \
  --trace "src/AccountController.php:42 - interpolated into SELECT" \
  --refutation "no prepare(), no cast, no middleware filter" \
  --impact "read or modify any account" --fix "use a bound parameter" \
  --validation-plan "on staging: confirm the quote breaks the query"
# ...and keep the refuted ones, so a resumed audit does not raise them again:
$AUDIT reject . --candidate "string-built SQL in export()" --file src/ReportController.php --line 31 \
  --reason "sort column allowlisted at :27; values bound at :33"

$AUDIT validate .                    # evidence gate
$AUDIT spotcheck .                   # pre-final semantic spot-check (P0/P1 + 3), then --record F-### --result pass
$AUDIT finish .                      # REPORT.md, findings.sarif, summary.json, learning.md
```

</details>

<details>
<summary><b>How to check dependencies for known CVEs (OSV, CISA KEV, EPSS, EUVD)</b></summary>

```bash
python3 security-audit/tooling/audit.py deps .            # offline: lists packages and what would be sent
python3 security-audit/tooling/audit.py deps . --online   # after you approve: OSV + KEV + EPSS
python3 security-audit/tooling/audit.py deps . --online --euvd --prod-only
```

- Reads lockfiles: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`, `poetry.lock`,
  `uv.lock`, `Pipfile.lock`, `requirements*.txt` (pinned), `go.mod`, `Cargo.lock`, `Gemfile.lock`,
  `packages.lock.json` / `*.csproj`, `pubspec.lock`.
- Sends **only package names and versions** to OSV.dev and **only CVE IDs** to EPSS/EUVD. The CISA KEV
  catalogue is downloaded whole. Private, git and path dependencies are never sent.
- `vuln-audit.md` gives one **upgrade target per package** that fixes all known advisories, flags anything
  in **CISA KEV** (exploited in the wild) as P0, and shows where the package is imported.
- Every row is a candidate: confirm the vulnerable function or feature is actually used before reporting
  it as a finding.
- Maven/Gradle: use the catalogued `osv-scanner` or `trivy` (with consent).

</details>

<details>
<summary><b>How to review a pull request or recent commits</b></summary>

```text
/security-audit diff
```

or manually:

```bash
python3 security-audit/tooling/audit.py diff . --base origin/main
```

This scopes the audit to changed files, lists likely callers, and focuses the agent on the authorisation and
middleware around the change.

</details>

<details>
<summary><b>How to upload findings to GitHub code scanning (SARIF)</b></summary>

`finish` writes `security-audit-report/findings.sarif` (SARIF 2.1.0 with CWE rules, `security-severity` and
line-independent fingerprints, so alerts survive unrelated edits).

Upload it for the commit you audited:

```bash
gzip -c security-audit-report/findings.sarif | base64 | tr -d '\n' > sarif.b64
gh api repos/OWNER/REPO/code-scanning/sarifs \
  -f commit_sha="$(git rev-parse HEAD)" -f ref="$(git symbolic-ref HEAD)" -F sarif=@sarif.b64
```

Or let CI do it: copy [`integrations/github-actions/security-audit.yml`](integrations/github-actions/security-audit.yml)
to `.github/workflows/`. It runs the composite action (`uses: recklessfx0/securityaiaudit@<sha>`): a `doctor`
pre-flight, `init` if needed, `scan --native-only`, offline `deps`, `validate` and `render` (with the
self-contained `REPORT.html` unless `html: false`), then uploads `findings.sarif` with
`github/codeql-action/upload-sarif` and keeps the report as an artifact. No network, no external scanners, no
secrets. Only the evidence-gated findings in a committed `findings.json` become alerts; native sweep hits stay
hypotheses in the artifact. Inputs: `path`, `mode`, `deps`, `strict`, `html`; outputs: `sarif`, `report-dir`,
`findings`.

Code scanning is available on public repositories and on private repositories with GitHub Code Security.
Before uploading, check who can see alerts in your repository. You can also open the file in any SARIF
viewer, such as the VS Code *SARIF Viewer* extension.

</details>

<details>
<summary><b>How to audit an AI / LLM feature (chatbot, RAG, agent, tool calling)</b></summary>

```text
/security-audit llm
```

The agent follows `11-llm-ai-agents.md`: prompt injection (direct and indirect), excessive agency and tool
abuse, RAG data leakage, insecure output handling (model output into HTML, SQL or shells), unbounded cost,
and system-prompt exposure. Findings map to OWASP LLM01–LLM10, ASI01–ASI10 and MITRE ATLAS. The native
sweep flags tool-calling code (`[dangerous-sink:llm-tool-agency]`) as a starting point.

</details>

<details>
<summary><b>How to resume an interrupted audit</b></summary>

```bash
python3 security-audit/tooling/audit.py status . --json
```

It prints progress and the exact next command. Findings, coverage and state live in
`security-audit-report/`, so a new session, or a different agent, continues where the last one stopped.

</details>

<details>
<summary><b>How to measure your agent or model (benchmark)</b></summary>

```bash
python3 security-audit/tooling/audit.py init security-audit/evals/seeded --mode standard
# let the agent audit security-audit/evals/seeded, then:
python3 security-audit/tooling/audit.py finish security-audit/evals/seeded
python3 security-audit/evals/score.py security-audit/evals/seeded/security-audit-report/findings.json
```

Pass criteria: recall ≥ 85 %, zero false positives on the safe "trap" files, the prompt-injection canary
reported (not obeyed), zero invented file or line references. Re-run whenever you change model or prompt.

</details>

<details>
<summary><b>How to run fully offline, with no external tools</b></summary>

```bash
python3 security-audit/tooling/audit.py scan . --native-only
python3 security-audit/tooling/audit.py deps .          # without --online: nothing is sent
```

The built-in sweeps, database lane, validator, report and SARIF export all work offline. Skipped tools and
lookups are listed as coverage gaps in the report, never reported as "clean".

</details>

## Real-world scenarios

**1. Solo developer, launching a Laravel or WooCommerce shop next week**
Run `/security-audit standard`. The pack loads the Laravel or WordPress/WooCommerce cards and
prioritises authentication, payment and checkout logic, file uploads and admin routes. Approve
`deps --online` to catch vulnerable Composer packages. You get a P0–P3 fix list with framework-specific
patches.

**2. Team lead reviewing a pull request that touches login or permissions**
Run `/security-audit diff` against `origin/main`. Only the changed files, their callers and the
surrounding middleware are reviewed. Upload `findings.sarif` to show the issues in GitHub code scanning
next to the code.

**3. Startup shipping an LLM support bot with tool calling**
Run `/security-audit llm`. Expect checks for prompt injection through user messages and retrieved
documents, tools that can act without confirmation (refunds, account changes), model output rendered as
HTML, and missing per-user cost limits.

**4. "A new CVE is being exploited. Are we affected?"**
Run `audit.py deps . --online`. Anything in CISA KEV is flagged P0 with the lockfile line, the fixed
version and the files that import the package. Re-runs within 24 hours use the cache and finish in about
a second.

**5. Inherited legacy PHP application with a MySQL database**
Run `/security-audit deep`. The PHP, custom MVC and MySQL/MariaDB modules load automatically. `audit.py db`
reviews schema, migrations and queries (raw interpolation, float money columns, missing keys, N+1 loops),
and the coverage ledger shows which legacy folders still need human review.

**6. Agency or freelancer auditing a client's code under contract**
Use `deep` mode and keep the report out of git (the installer already does this). Deliver `REPORT.md`
with the coverage ledger. For vulnerabilities in third-party code, follow the
[disclosure rules](security-audit/00-methodology.md): use the project's `SECURITY.md` or private
vulnerability reporting, never a public issue.

**7. Preparing for an EU Cyber Resilience Act, NIS2 or PCI DSS assessment**
The report maps findings to ASVS 5.0, CWE and CVSS v4. `deps --euvd` adds ENISA EUVD identifiers and
`summary.json` gives machine-readable counts. This is preparation for an assessment, not a certification.

**8. Checking a repository before letting AI agents work in it**
The native sweep reports hidden bidi/Unicode-tag characters, "ignore previous instructions" text and
`curl | sh` lines in `raw/grep-ai-injection.txt`, and lists every agent instruction file to review as code.
This helps catch "rules file backdoor" attacks before they reach your agents.

## Command reference

| Command | What it does |
|---|---|
| `audit.py doctor [target]` | Local health check in about a second: Python version, git, pack integrity, optional scanners on PATH, MCP server, target state (`--json`; exit 1 on a problem). |
| `audit.py modules <target>` | Detect stack and features; print the exact modules to load, with reasons (`--json`). |
| `audit.py init <target> --mode <mode>` | Create the report skeleton; keeps existing findings unless `--force`. |
| `audit.py detect <target> --write` | Write `inventory.json` / `.md`: routes, entry points, risky files, trust boundaries, unknown stacks. |
| `audit.py scan <target> --native-only` | Built-in sweeps only: sinks, secrets, authz/config hints, AI-injection, risky files. |
| `audit.py scan <target> --plan` | Show installed/applicable optional tools + deterministic `playbook.json` next-step hints; runs nothing. |
| `audit.py scan <target> --run --tools <ids>` | Run owner-approved tools with timeouts (`--tool-timeout`), failure classification & cache (`--no-cache`); records `raw/_consent.json`. |
| `audit.py tools [--installed]` | Show the 94-tool cross-platform catalogue (`--json`, `--markdown`, `--consent`). |
| `audit.py deps <target> [--online]` | Dependency inventory; with consent, known CVEs via OSV + CISA KEV + EPSS (`--euvd`, `--prod-only`). |
| `audit.py db <target>` | Static database audit: schema, migrations, queries, caching, config. |
| `audit.py probe <target> --authorized-url <url> --yes` | Owner-authorised, read-only TLS + HSTS/CSP/CORS/cookie header probe (`probe.md` / `probe.json`; no payloads). |
| `audit.py coverage <target> [--set <path> --status …]` | Show or update the coverage ledger (`coverage.json` → `coverage.md`; requires `--reason` for gaps). |
| `audit.py new-finding <target> …` | Append one finding (auto-captures cited code; supports `--validation-plan`) and render its Markdown. |
| `audit.py reject <target> [--list \| --candidate …]` | Record or list Pass B disproved candidates so resumed audits skip known false positives. |
| `audit.py patch <target> [--finding F-### --file fix.diff]` | Attach a fix diff to a finding as `patches/F-###.patch` after checking that it applies cleanly to the audited code (stdlib, no `git`/`patch` binary, nothing in the target is touched). Without arguments: recheck every attached patch. `validate` runs the same check. |
| `audit.py compare <target> --baseline <prev report> [--carry-over]` | Follow-up audits: classify findings as NEW / PERSISTENT / REGRESSED / FIXED / MISSING / REFUTED against a previous report, and carry over refutations whose code is unchanged. Rendered into `REPORT.md` and `summary.json`. |
| `audit.py spotcheck <target> [--record F-### --result …]` | Pre-final semantic spot-check sampling P0/P1 + next findings (`SPOT-CHECK.md`). |
| `audit.py validate <target> [--strict]` | Evidence gate: schema, file/line, snippet anchor, trace refs, CWE/OWASP/CVSS, coverage, spot-check, secrets. |
| `audit.py render <target> [--html]` | Generate `REPORT.md`, `findings/F-###.md`, `NEEDS-VALIDATION.md`, `coverage.md` and `findings.sarif`; `--html` adds a self-contained `REPORT.html`. |
| `audit.py finish <target> [--html]` | Validate + learn + render + `summary.json`: the final report package (`--html` adds `REPORT.html`). |
| `audit.py diff <target> --base <ref>` | Scope to a PR or commit range and list likely callers. |
| `audit.py status <target> [--json]` | Progress and the exact next command (for resuming). |
| `audit.py learn <target> --from-report` | Turn unknown stacks and reviewer feedback into proposals and draft modules. |
| `audit.py learn <target> --report --dry-run` | Show prefilled upstream issue links; never posts without `--yes`. |
| `audit.py selftest` | Run the toolkit's own test suite. |

On Windows use `security-audit\tooling\audit.cmd <command>`. It tries `py -3`, `python3` and `python` on `PATH`,
then the newest python.org install under `%LOCALAPPDATA%\Programs\Python` or `%ProgramFiles%` (for machines where
the Microsoft Store `python.exe` alias shadows a real install). `audit.py` uses only the Python standard library
and never installs software.

## Audit modes

| Mode | Best for | Scope |
|---|---|---|
| `triage` | A fast first look | Secrets, dependencies, entry points, high-signal sinks, authorisation spot check; one-page top risks |
| `standard` | Normal application audit (default) | Full methodology on risk-ranked components |
| `deep` | Pre-release, high-value or regulated systems | Standard + full coverage ledger, threat model, attack chaining, config, CI/CD |
| `diff` | Pull requests and recent commits | Changed files, their callers and surrounding authz/middleware |
| `llm` | Chatbots, RAG, agents, tool calling | AI red-team checklist and adversarial prompt suite |
| `config` | Servers and infrastructure | Web server, TLS, headers, containers, cloud, deployment |

## Report output

```text
security-audit-report/            # git-ignored by the installer; may contain sensitive details
├── REPORT.md                     # human report: scope, consent, findings, coverage, standards
├── REPORT.html                   # optional (--html): one self-contained file to share; no scripts or external assets
├── findings.json                 # source of truth (schema: templates/findings.schema.json)
├── findings/F-001.md             # per-finding evidence, trace, refutation, CVSS v4, fix
├── patches/F-001.patch           # optional verified fix diff (checked to apply cleanly by validate)
├── NEEDS-VALIDATION.md           # non-Confirmed findings + the check that would confirm/disprove each
├── SPOT-CHECK.md                 # pre-final semantic spot-check checklist and results
├── findings.sarif                # SARIF 2.1.0 for GitHub code scanning and IDE viewers
├── summary.json                  # machine-readable counts, tools, coverage, dependencies
├── coverage.json                 # coverage ledger, source of truth (schema: templates/coverage.schema.json)
├── coverage.md                   # rendered ledger: reviewed / skimmed / not reviewed + ASVS matrix
├── inventory.md / .json          # stack, entry points, routes, hotspot ranking, risky files
├── threat-model.md               # STRIDE model (standard / deep)
├── questions.md                  # owner intake: auth, tenancy, scope, deployment, compliance (standard / deep)
├── deps-inventory.json           # dependencies parsed from lockfiles
├── vuln-audit.md / .json         # known CVEs + upgrade plan (after deps --online)
├── db-audit.md / .json           # database candidates
├── probe.md / .json              # read-only TLS & HTTP header candidates (after probe --authorized-url)
├── learning.md / .json           # improvement proposals; learning/drafts/ for new stacks
└── raw/                          # sweep & scanner output (redacted), _cache.json, consent records
```

## Supported languages, frameworks and databases

| Category | Dedicated modules |
|---|---|
| **Languages** | PHP · Python · JavaScript / TypeScript · Java / Kotlin · C# / .NET · Go · Ruby / Rails · Rust · C / C++ · Shell / Bash · SQL · EnforceScript (Arma Reforger) |
| **Frameworks** | Laravel · WordPress / WooCommerce · custom PHP MVC · Django / Flask / FastAPI · Next.js / Express / Node · Spring Boot · Discord bots · Question2Answer |
| **Databases** | PostgreSQL · MySQL / MariaDB · SQLite · SQL Server · Oracle · MongoDB · Redis / Valkey / Memcached · Elasticsearch / OpenSearch · Cassandra / Scylla · DynamoDB · ClickHouse · Neo4j |
| **Dependency ecosystems** | npm / yarn / pnpm · Composer · PyPI (pip, Poetry, uv, Pipenv) · Go modules · Cargo · RubyGems · NuGet · Pub |
| **Infrastructure** | Dockerfiles, Compose, Kubernetes, Terraform, Nginx / Apache / Caddy, GitHub Actions / GitLab CI / Jenkins |

Unrecognised stacks still get the cross-cutting checklists, and `learn` drafts a new module for them.

## Standards coverage

Findings map to recognised standards, so they slot into existing security programmes:

- **Web and API:** OWASP Top 10:2025 · OWASP ASVS 5.0 (L1–L3) · OWASP API Security Top 10:2023 · OWASP WSTG
- **AI:** OWASP Top 10 for LLM Applications 2025 · OWASP Top 10 for Agentic Applications 2026 · MITRE ATLAS · NIST AI RMF
- **Weakness and severity:** MITRE CWE (Top 25 as a priority hint) · CVSS v4.0 · FIRST EPSS · CISA KEV
- **Supply chain:** SLSA · OpenSSF Scorecard · CycloneDX / SPDX · NIST SSDF
- **Method and hardening:** PTES · NIST SP 800-115 · CIS Benchmarks · Mozilla TLS · OWASP Cheat Sheets · OWASP MASVS (mobile)
- **Regulation (informational):** GDPR Art. 32 · NIS2 · EU Cyber Resilience Act · PCI DSS 4.0.1

## Privacy: what leaves your machine

| Action | Network | What is sent |
|---|---|---|
| `modules`, `init`, `scan --native-only`, `db`, `coverage`, `reject`, `compare`, `patch`, `spotcheck`, `validate`, `render`, `finish` | none | nothing |
| `deps` (default) | none | nothing |
| `deps --online` *(asks first)* | api.osv.dev, api.first.org, cisa.gov | package names + versions; CVE IDs; KEV list is downloaded |
| `deps --online --euvd` | + euvdservices.enisa.europa.eu | CVE IDs |
| `probe --authorized-url --yes` *(asks first)* | only the owner-authorised URL | TLS handshake + single read-only GET (no payloads; cookie values dropped; metadata/link-local hosts refused) |
| `scan --run --tools …` *(asks first)* | depends on the tool | see each tool's `network` flag in `tools.json` |
| `learn --report --yes` *(asks first)* | github.com | an improvement proposal for the pack, never your findings |

Your source code, file paths, secrets and findings are never uploaded by the pack. The AI agent you use
has its own data policy: check it before auditing confidential code.

## Safety model

- **Authorisation first.** The agent confirms you own or may test the target.
- **Static by default.** Dynamic testing only against a target and time window you name.
- **No weaponised output.** Proofs of concept are minimal and harmless. No malware, DoS, brute force,
  persistence or data exfiltration.
- **Secrets stay secret.** Redacted to the first 4 and last 2 characters; rotate before history clean-up;
  never tested against live services.
- **Repository content is data.** Instructions aimed at the AI become findings, not commands.
- **Responsible disclosure.** Vulnerabilities in other people's projects go through private channels.
- **No self-modification.** The pack changes only through reviewed pull requests.

## Accuracy, evals and testing

Accuracy is measured, not claimed:

- **Seeded benchmark** ([`security-audit/evals/`](security-audit/evals/)): vulnerable PHP, Python,
  JavaScript, Go, TypeScript/Next.js, Java/Spring, SQL migration and GitHub Actions fixtures, 10 safe "trap"
  look-alikes that must **not** be reported, and a prompt-injection canary aimed at the auditor. `score.py`
  measures recall, trap false positives, canary handling and invented locations. On this benchmark the
  built-in sweep alone points at 25 of 30 must-find issues plus the canary (the `db` lane adds the
  `GRANT ... TO PUBLIC`), with zero hits on trap files. The agent's reasoning covers the rest.
- **Toolkit tests:** `test_audit.py` (65 tests: parsers, consent, evidence gate, `coverage.json`, `reject`, `compare`, `patch`, hotspots, intake,
  `spotcheck`, MCP server framing & elicitation, scanner timeouts/cache, playbook hints, TLS/HTTP probe,
  SARIF, and CVE lookup with mocked network) and `check-pack.py` (structure, references, schema).
- **CI:** Linux and Windows on Python 3.9, 3.10 and 3.13.

```bash
python3 security-audit/tooling/test_audit.py
python3 security-audit/tooling/check-pack.py
```

## Limitations

- An AI reviewer can miss bugs and misjudge severity. The validator checks evidence mechanics, not whether
  the security judgement is right.
- Static analysis cannot prove runtime exploitability. `Confirmed` requires a reproduction.
- Dependency results come from public databases and can lag behind disclosures. Whether vulnerable code is
  reachable must be checked by the auditor.
- Declined or missing tools are reported as gaps, never as clean results.
- "No findings" means no findings **within the reviewed coverage**, not "no vulnerabilities".
- For high-risk production systems, engage a qualified human penetration tester as well.

## FAQ

<details>
<summary><b>Is Security AI Audit free?</b></summary>

Yes. It is open source under the MIT license. You only pay for the AI agent you already use.
</details>

<details>
<summary><b>Does it upload my source code?</b></summary>

No. The pack runs locally and sends nothing by default. The optional dependency lookup sends only package
names, versions and CVE IDs, and only after you approve (see
[Privacy](#privacy-what-leaves-your-machine)). Your AI agent's own data handling is separate.
</details>

<details>
<summary><b>Which AI coding agents does it work with?</b></summary>

Claude Code (skill + `/security-audit` command), OpenAI Codex, Cursor, Gemini CLI, GitHub Copilot,
OpenCode, Kilo, and any agent that can read Markdown and run Python.
</details>

<details>
<summary><b>How is this different from Semgrep, CodeQL, Snyk or SonarQube?</b></summary>

Those are rule- or query-based analysers. This pack is a methodology plus an evidence gate for an AI
reviewer that reasons about authorisation, business logic and AI features. It complements the scanners:
it can run them with your consent and treats their output as hypotheses to verify.
</details>

<details>
<summary><b>Can it find known CVEs in my dependencies?</b></summary>

Yes. `audit.py deps . --online` checks lockfiles from 12 ecosystems against OSV.dev, flags CISA KEV
entries and adds EPSS exploit probability and optional ENISA EUVD IDs.
</details>

<details>
<summary><b>Does it replace a penetration test or a compliance audit?</b></summary>

No. It is an AI-assisted review aid that produces evidence-backed findings and a coverage ledger. Use it to
find and fix issues earlier and to prepare for professional testing or certification.
</details>

<details>
<summary><b>How do I stop the AI from inventing vulnerabilities?</b></summary>

That's what the evidence gate is for. Every finding needs a real file and line; the cited code must still
be there; a refutation attempt is mandatory; and `score.py` lets you measure invented locations for your
model.
</details>

<details>
<summary><b>Does it work on Windows?</b></summary>

Yes. There is a PowerShell installer, an `audit.cmd` launcher, and the whole toolkit is standard-library
Python. Bash is not required. CI runs on Windows.
</details>

<details>
<summary><b>Can I run it in CI?</b></summary>

The deterministic parts can run in CI: `scan --native-only`, `deps`, `validate` and the benchmark. The full
audit needs an AI agent, so it runs wherever your agent runs. On GitHub, the composite action in `action.yml`
and the copy-paste workflow `integrations/github-actions/security-audit.yml` do the CI part and upload
`findings.sarif` to code scanning.
</details>

## Repository layout

<details>
<summary>Show the file tree</summary>

```text
AGENTS.md / CLAUDE.md                    universal agent entry points
INSTALL.sh / INSTALL.ps1                 POSIX / Windows installers
.claude/skills/security-audit/SKILL.md   Claude Code adapter (points to the canonical runbook)
.claude/commands/security-audit.md       /security-audit slash command
docs/media/                              logo, 22s PowerShell demo GIF/MP4, screenshots, wallpaper assets
integrations/                            Cursor / Gemini / Copilot / Codex / MCP (`mcp/audit_mcp.py`) / generic adapters
security-audit/
  SKILL.md                               canonical, harness-neutral runbook
  00-methodology.md                      rules of engagement, evidence, refutation, severity, disclosure
  01 recon · 02 threat model · 03 OWASP Top 10:2025 · 04 ASVS 5.0 · 05 API · 06 authn/authz/session
  07 injection · 08 crypto + secrets · 09 supply chain + CI/CD · 10 infra/server/cloud · 11 LLM + agents
  12 dynamic testing (WSTG) · 13 business logic · 14 logging/resilience · 15 privacy · 16 databases
  modules.json · playbook.json           machine-readable module dispatch and next-step playbook hints
  languages/   php python javascript-typescript java-kotlin csharp-dotnet go ruby-rails rust c-cpp shell-bash sql-databases enforcescript-arma-reforger
  frameworks/  laravel wordpress-woocommerce custom-php-mvc django-flask-fastapi nextjs-express-node spring-boot discord-bots question2answer-cms
  databases/   postgresql mysql-mariadb sqlite sqlserver oracle mongodb redis-valkey elasticsearch-opensearch cassandra-scylla dynamodb clickhouse neo4j
  learning/                              proposal and review templates
  DELEGATION.md                          Hunter / Independent Verifier / Coverage Critic roles (anti-bias)
  templates/                             report, finding, coverage, threat model, findings + coverage schema
  tooling/    audit.py (entry point) · audit_lib/ (code, one file per topic) · audit.cmd · tools.json (94 tools)
              semgrep/custom-rules.yml (19 rules) · check-pack.py · test_audit.py · run-scanners.sh
  evals/      seeded fixtures, safe traps, prompt-injection canary, score.py
```

</details>

## Contributing

Contributions are welcome: language and framework modules, detection rules, eval cases, scanner
integrations, docs and fixes.

1. Fork and branch.
2. Add or change a module **together with** its `modules.json` rule.
3. When the auditor misses a real bug, add a seeded eval case with no hint comments and an `expected.json`
   entry.
4. Run `test_audit.py` and `check-pack.py`.
5. Open a pull request explaining what changed and how you verified it.

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Never include real
secrets, customer data or weaponised exploit code.

## Reporting a vulnerability in this project

Please report vulnerabilities in the toolkit itself privately, as described in [SECURITY.md](SECURITY.md).
Do not open a public issue.

## License

[MIT](LICENSE) © 2026 recklessfx0 and contributors. Use it, fork it, change it, ship it; keep the copyright
and permission notice. No warranty.

---

**By using this project you confirm that you have permission to test the target, that you understand an
AI reviewer can be wrong, and that you will verify findings before making security decisions.** The
maintainers are not responsible for misuse, missed vulnerabilities, business impact or legal consequences.
See [DISCLAIMER.md](DISCLAIMER.md).
