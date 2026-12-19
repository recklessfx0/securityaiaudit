# Security AI Audit — Evidence-First Security Audit Pack for AI Coding Agents

**Turn your AI coding agent into a disciplined application security reviewer.** Security AI Audit is an
open-source, local-first security audit pack and Python stdlib toolkit for Claude Code, Cursor, Codex,
Gemini CLI, GitHub Copilot, and any MCP client. It maps findings to **OWASP Top 10:2025**, **ASVS 5.0**,
**CWE**, and **CVSS v4**, checks lockfile CVEs (**OSV**, **CISA KEV**, **EPSS**, **EUVD**), and exports
**Markdown**, zero-JS **HTML**, and **SARIF 2.1.0** — with zero external dependencies, no API key, and no
code upload.
<img width="1920" height="1080" alt="owl-wallpaper" src="https://github.com/user-attachments/assets/d6e0ac5a-8a6d-427d-b133-44d28eb363b8" />

[![CI](https://github.com/recklessfx0/securityaiaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/recklessfx0/securityaiaudit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/recklessfx0/securityaiaudit?color=2f6db5)](https://github.com/recklessfx0/securityaiaudit/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![OWASP Top 10:2025](https://img.shields.io/badge/OWASP-Top%2010%3A2025-black.svg)](https://owasp.org/Top10/)
[![OWASP ASVS 5.0](https://img.shields.io/badge/OWASP-ASVS%205.0-black.svg)](https://owasp.org/www-project-application-security-verification-standard/)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-informational.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

```text
You:    /security-audit standard
Agent:  doctor pre-flight → detect stack & hotspots → load only matching checklists
        → native sweeps (ask before any external tool) → trace source → sink
        → mandatory Pass B refutation → record evidence & fix patch
        → validate on disk → REPORT.md + REPORT.html + findings.sarif
```

![Security AI Audit demo: audit.py validate catching a hallucinated finding and generating REPORT.md](docs/media/demo.gif)

<details>
<summary><b>Screenshots &amp; HD recording: evidence gate failure (<code>validate</code>) &amp; generated <code>REPORT.md</code></b></summary>

| Evidence gate catches an LLM hallucination (`audit.py validate`) | Generated `REPORT.md` &amp; `findings/F-001.md` |
|---|---|
| ![audit.py validate catching hallucinated line and snippet](docs/media/validate-fail.png) | ![Generated REPORT.md and F-001.md evidence preview](docs/media/report-preview.png) |

High-resolution MP4 recording (22s, 1280×720): [`docs/media/demo.mp4`](docs/media/demo.mp4).

</details>

> [!WARNING]
> **Only audit systems you own or are explicitly authorised to test.** This is an AI-assisted review aid —
> not a penetration test, compliance certification, or legal advice. Always verify findings before acting on
> them. Full text: [DISCLAIMER.md](DISCLAIMER.md).

---

## Table of contents

- [Why Security AI Audit](#why-security-ai-audit)
- [How it works](#how-it-works)
- [Installation &amp; health check](#installation)
- [Quick start (5 minutes)](#quick-start-5-minutes)
- [Key capabilities](#key-features)
  - [Dependencies &amp; database audit](#dependencies-and-database-audit)
  - [Verified fix patches &amp; baseline comparison](#verified-fix-patches-and-baseline-comparison)
  - [Pre-build repo trojan defense (PolinRider / Contagious Interview)](#pre-build-repo-trojan-defense-polinrider--contagious-interview)
- [Report output &amp; CI / SARIF](#report-output)
- [How-to guides](#how-to-guides)
- [Real-world scenarios](#real-world-scenarios)
- [Command reference](#command-reference)
- [Audit modes](#audit-modes)
- [Supported stacks &amp; standards](#supported-languages-frameworks-and-databases)
- [Privacy &amp; safety model](#privacy-what-leaves-your-machine)
- [Accuracy, evals &amp; testing](#accuracy-evals-and-testing)
- [Limitations](#limitations) · [FAQ](#faq) · [Repository layout](#repository-layout) · [Contributing](#contributing) · [License](#license)

---

## Why Security AI Audit

Ask an LLM *"Check my code for security issues"* and you get a confident chat list where some issues are
real, some are hallucinated, line numbers may not exist, and half the repository was silently skipped.
Classic SAST scanners are deterministic, but noisy and blind to authorisation, business logic, and AI/LLM
workflows.

Security AI Audit pairs **a deterministic Python stdlib CLI** (`audit.py` + `audit_lib/`) with
**stack-scoped checklists and an evidence gate** — complementing Semgrep, CodeQL, Gitleaks, Trivy, and
OSV-Scanner rather than replacing them.

| What actually happens | Plain *"review my code"* prompt | Traditional SAST scanner | **Security AI Audit (`audit.py` + pack)** |
|---|---|---|---|
| **Hallucinated lines &amp; stale snippets** | Frequently cites non-existent lines or misquotes code | n/a | **`audit.py validate` exits `1`** if cited code does not match the real file on disk |
| **Safe look-alikes (false positives)** | Often flags parameterised queries or allowlisted proxies | High noise without tuning | Mandatory **Pass B refutation**; native sweep hits **27 / 32** seeded vulns + canary with **0 / 12** trap hits |
| **Authz, business logic &amp; LLM agency** | Hit-or-miss | Rarely | **Per-class checklists** + anti-bias Hunter / Verifier / Critic roles (`DELEGATION.md`) |
| **Silent coverage gaps** | Skips files without saying so | Scans rules only | **`coverage.json`** tracks every component (`full`, `skimmed`, `not-reviewed`, `out-of-scope`) |
| **Known CVEs in lockfiles** | Guesses from stale training weights | Separate tool | **`audit.py deps`** parses 12 ecosystems offline; consent-gated **OSV + CISA KEV + EPSS + EUVD** |
| **Fix diffs that actually apply** | Prose or broken snippets | Rare | **`audit.py patch`** verifies unified diffs in memory and flags overlapping hunks |
| **Context bloat ("god skill")** | Generic rules crowd out code | n/a | **`audit.py modules`** detects your stack and loads only the 3–5 matching checklists |
| **Prompt injection in repo files** | Can be hijacked by malicious comments | n/a | Treats repo text as data; flags Trojan Source bidi, invisible Unicode &amp; `curl \| sh` |
| **Deliverables &amp; CI** | Chat text | SARIF | **`REPORT.md`**, offline zero-JS **`REPORT.html`**, **`findings.sarif`**, and **`action.yml`** |

---

## How it works

```mermaid
flowchart LR
    A[Gate:<br/>authorisation, mode] --> B[Doctor + Detect:<br/>stack → modules &amp; hotspots]
    B --> C[Native sweeps +<br/>consented tools, deps, db]
    C --> D[Discover]
    D --> E[Trace<br/>source → sink]
    E --> F{Pass B:<br/>Refute}
    F -- refuted --> R[audit.py reject]
    F -- survives --> G[Rate:<br/>CVSS v4 + context]
    G --> H[Record:<br/>new-finding + patch]
    H --> I[Validate:<br/>evidence gate + spotcheck]
    I --> J[Finish:<br/>REPORT.md, REPORT.html,<br/>SARIF, summary.json]
```

Built-in sweeps run **100% locally with zero external binaries**. Here is `audit.py scan --native-only`
running on the multi-language benchmark (`Go`, `Next.js`, `Java/Spring`, `SQL`, `GitHub Actions`, `PHP`,
`Python`, `JS`) — flagging dangerous sinks, redacting secrets, catching the prompt-injection canary, and
producing **0 hits on all 12 safe trap files**:

![Simulation: audit.py scan --native-only catching multi-language sinks, redacted secrets, and prompt injection with zero trap hits](docs/media/demo-detect-scan.gif)

- Canonical agent runbook: [`security-audit/SKILL.md`](security-audit/SKILL.md)
- Rules of engagement &amp; evidence standard: [`security-audit/00-methodology.md`](security-audit/00-methodology.md)
- Anti-bias role separation (Hunter / Verifier / Coverage Critic): [`security-audit/DELEGATION.md`](security-audit/DELEGATION.md)

---

## Requirements

- **Python 3.8+** — standard library only (zero `pip install`).
- **Any AI coding agent** that reads files and runs commands (Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot, OpenCode, Kilo, or any MCP client).
- **Git** — recommended (needed for `diff` and `compare` commit provenance).
- **External scanners** — optional. 94 tools are catalogued in `tools.json` (Semgrep, Gitleaks, Trivy, OSV-Scanner, Bandit, …); none are required and none run without your approval.

No account, API key, or cloud service is needed.

---

## Installation

### 1. Project install (recommended)

```bash
# Linux / macOS
git clone https://github.com/recklessfx0/securityaiaudit.git
cd securityaiaudit
./INSTALL.sh /path/to/your/project
```

```powershell
# Windows (PowerShell — no Bash required)
git clone https://github.com/recklessfx0/securityaiaudit.git
cd securityaiaudit
.\INSTALL.ps1 C:\path\to\your\project
# If execution policy blocks local scripts:
# powershell -ExecutionPolicy Bypass -File .\INSTALL.ps1 C:\path\to\your\project
```

The installer copies `security-audit/`, wires the Claude Code skill + `/security-audit` command, appends the
audit instructions to `AGENTS.md` / `CLAUDE.md`, and adds `security-audit-report/` to `.gitignore`.
Re-running upgrades in place; pass `--no-evals` (`-NoEvals` on Windows) to omit `evals/seeded/` if your CI
secret scanner flags deliberate test fixtures.

### 2. Other install options

| Method | Command | Notes |
|---|---|---|
| **Global (Claude Code)** | `./INSTALL.sh --global` *(PS: `.\INSTALL.ps1 -Global`)* | Installs into `~/.claude/` so `/security-audit` works in every repo. |
| **`skills` CLI (one-liner)** | `npx skills add recklessfx0/securityaiaudit` | Installs the self-contained `security-audit/` skill for Claude Code, Codex, Cursor, Gemini CLI, etc. (add `-g -a claude-code` for global). |
| **GitHub Actions (CI)** | Copy [`integrations/github-actions/security-audit.yml`](integrations/github-actions/security-audit.yml) | Runs the composite `action.yml` (`doctor`, `scan --native-only`, offline `deps`, `validate`, `render --html`, SARIF upload). |

### 3. Verify your setup in 1 second (`doctor` &amp; `modules`)

Run `doctor` to verify Python, UTF-8, git, pack integrity, scanners on `PATH`, and MCP server parity — then
`modules` to see the exact checklists selected for your stack:

![Simulation: audit.py doctor 1-second health check and audit.py modules stack-scoped dispatch](docs/media/demo-doctor-setup.gif)

### 4. Connect your agent

| Agent | Setup |
|---|---|
| **Claude Code** | Automatic via installer (skill + `/security-audit` slash command) |
| **OpenAI Codex** | Reads root `AGENTS.md` automatically |
| **Cursor** | Copy `integrations/cursor/security-audit.mdc` → `<project>/.cursor/rules/` |
| **Gemini CLI** | Copy `integrations/gemini/GEMINI.md` → `<project>/GEMINI.md` |
| **GitHub Copilot** | Copy `integrations/copilot/copilot-instructions.md` → `<project>/.github/copilot-instructions.md` |
| **Any MCP client** | Connect stdlib-only [`integrations/mcp/audit_mcp.py`](integrations/mcp/README.md) over `stdio` (Claude Desktop/Code, Cursor, VS Code Copilot, Windsurf, OpenCode) — consent gated via MCP elicitation |
| **OpenCode / Kilo / generic** | Point the agent at `AGENTS.md` and `security-audit/SKILL.md` ([`integrations/README.md`](integrations/README.md)) |

---

## Quick start (5 minutes)

**Claude Code:**

```text
/security-audit triage
```

**Any other agent:**

```text
Run a triage security audit of this repository. Follow AGENTS.md and security-audit/SKILL.md.
Ask me before running any external tool or making network requests.
```

The agent runs `doctor` and `modules`, scaffolds `security-audit-report/`, runs safe built-in sweeps,
**asks before** any external tool or online CVE lookup, traces and refutes each candidate, validates every
`file:line` against disk, and writes `REPORT.md` + `REPORT.html` + `findings.sarif`.

---

## Key features

| Pillar | What it gives you |
|---|---|
| **Evidence gate (`validate`)** | Every finding requires a real `file:line`, captured code snippet, source → sink trace, preconditions, impact, Pass B refutation, CWE/OWASP/CVSS v4, and fix. `validate` fails if code moved, doesn't exist, or leaks an unredacted secret. |
| **Anti-bias verification** | [`DELEGATION.md`](security-audit/DELEGATION.md) separates **Hunter**, **Independent Verifier**, and **Coverage Critic** roles; `audit.py reject` records disproved candidates; `audit.py spotcheck` samples findings before finalising. |
| **Built-in multi-language sweeps** | 40+ dangerous-sink rules (comment-aware), 20+ secret patterns (redacted to first 4 + last 2 chars), authz/config hints, PHP taint, and Trojan Source / invisible Unicode / prompt-injection detection. |
| **Hotspots &amp; owner intake** | `detect` ranks risky files first (dropping 0-score test files); `init` scaffolds 5–8 stack-aware owner questions (`questions.md`) so the agent doesn't guess deployment context. |
| **Consent-gated live probe** | `audit.py probe --authorized-url` checks TLS, HSTS, CSP, framing, nosniff, CORS reflection, and cookie flags (read-only GET, zero payloads, link-local / cloud metadata SSRF hosts refused by default). |
| **Resumable &amp; resilient** | `findings.json`, `coverage.json`, and `status --json` survive context resets; optional scanners have per-tool timeouts, process-tree cleanup, failure classification, and 24 h content-hash caching. |

### Dependencies and database audit

`audit.py deps` parses lockfiles across **12 ecosystems offline** and shows exactly what would be queried
before you ever opt into `--online` (**OSV.dev**, **CISA KEV** → P0, **FIRST EPSS**, optional **ENISA EUVD**).
`audit.py db` statically audits schemas, migrations, queries, and config across **12 database engines**.

![Simulation: audit.py deps offline lockfile inventory and audit.py db static SQL audit](docs/media/demo-deps-db.gif)

### Verified fix patches and baseline comparison

Attach unified fix diffs (`patches/F-###.patch`) verified **in memory** by pure-stdlib hunk matching (never
mutating your working tree, and flagging overlapping hunks across findings). For follow-up audits,
`audit.py compare --baseline <prev> --carry-over` classifies findings as `NEW`, `PERSISTENT`, `REGRESSED`,
`FIXED`, `MISSING`, or `REFUTED` and carries over unchanged refutations.

![Simulation: audit.py patch in-memory diff verification and audit.py compare baseline diff](docs/media/demo-patch-compare.gif)

### Pre-build repo trojan defense (PolinRider / Contagious Interview)

Developer-targeted supply-chain worms like **PolinRider / Contagious Interview (UNC5342)** hide malware inside
take-home interview assignments, unfamiliar forks, and hijacked PR branches. Instead of using `npm postinstall`,
the loader hides hundreds of tabs off-screen in `api.js` or `jest.config.js`, embeds a blockchain dead-drop
fetcher in `conftest.py` or `tailwind.config.js`, spawns a hidden `node -i` child process, or rewrites a
repository's history via `git commit --amend` + force-push — executing the moment you run `npm run build`,
`pytest`, `jest`, or click *"Trust this folder"* in VS Code.

Run `audit.py scan <target> --native-only` **before** building, testing, or trusting any unfamiliar clone. It
executes **zero** code from the target — not even hostile programs hidden in `.git/config` (`core.fsmonitor`,
`gpg.program`, `filter.*`, `include.path`) — and writes `raw/grep-supply-chain-trojans.txt` and
`raw/git-integrity.txt`:

| Attack technique (PolinRider / Contagious Interview) | What `audit.py scan --native-only` detects |
|---|---|
| **300+ tabs pushing code off-screen** in `api.js` / `jest.config.js` so diffs look empty | `[supply-chain:offscreen-whitespace-code]` (column offset + redacted snippet; ignores normal formatting &amp; `*.min.js`) |
| **Auto-executed build &amp; test hooks** (`conftest.py`, `jest/vitest/tailwind/vite/webpack/next/postcss.config.*`, `setup.py`, `.vscode/tasks.json`, `package.json` scripts) | `[supply-chain:blockchain-dead-drop]`, `[supply-chain:stealth-node-stdin]` (`node -i`), `[supply-chain:stealth-detached-child]` (`detached` + `windowsHide`), `[supply-chain:python-spawns-node-from-temp]`, `[supply-chain:plaintext-http-443]`, `[supply-chain:decoded-dynamic-exec]`, `[supply-chain:download-piped-to-shell]`, `[supply-chain:vscode-task-on-folder-open]`, `[supply-chain:npm-script-runs-flagged-file]` |
| **Amended &amp; force-pushed worm commits** (`temp_auto_push.bat` keeping message/date, dropping signatures) | `[git-integrity:signature-drop]`, `[git-integrity:late-rewrite]`, `[git-integrity:older-than-parent]`, `[git-integrity:author-date-in-future]`, `[git-integrity:quiet-bootstrap-change]` |
| **Hostile `.git/config` RCE** (`core.fsmonitor`, `gpg.program`, `filter.*.clean`, `include.path`) | Blocked by `safe_git()` and `worktree_is_safe()`; signatures are read from raw commit headers (`git cat-file --batch`), never via `gpg.program` |

```bash
# Screen an unfamiliar clone or take-home repo BEFORE running npm install / build / pytest:
python3 security-audit/tooling/audit.py init /path/to/clone --mode triage
python3 security-audit/tooling/audit.py scan /path/to/clone --native-only
# Check raw/grep-supply-chain-trojans.txt, raw/git-integrity.txt, and raw/grep-ai-injection.txt
```

Full triage checklist (including VM isolation and GitHub Activity force-push checks):
[`security-audit/09-supply-chain-cicd.md`](security-audit/09-supply-chain-cicd.md).

---

## Report output

`audit.py finish . --html` validates evidence, extracts learnings, and renders the full report package —
including a **self-contained, zero-JavaScript `REPORT.html`** locked down with
`Content-Security-Policy: default-src 'none'`, dark/light CSS toggle, and print styles, plus **SARIF 2.1.0**
for GitHub Code Scanning:

![Simulation: audit.py finish --html generating REPORT.md, zero-JS REPORT.html, and SARIF 2.1.0](docs/media/demo-report-html.gif)

```text
security-audit-report/            # git-ignored by the installer; may contain sensitive details
├── REPORT.md                     # executive summary, scope, consent, findings, coverage, standards
├── REPORT.html                   # optional (--html): single offline file, zero JS, strict CSP, dark/light CSS
├── findings.json                 # source of truth (schema: templates/findings.schema.json)
├── findings/F-001.md             # per-finding evidence, trace, refutation, CVSS v4, fix
├── patches/F-001.patch           # optional verified fix diff (checked to apply cleanly by validate)
├── NEEDS-VALIDATION.md           # non-Confirmed findings + validation plan for each
├── SPOT-CHECK.md                 # pre-final semantic spot-check checklist and results
├── findings.sarif                # SARIF 2.1.0 for GitHub Code Scanning and IDE SARIF viewers
├── summary.json                  # machine-readable counts, tools, coverage, dependencies
├── coverage.json / coverage.md   # validated coverage ledger + ASVS matrix
├── inventory.md / .json          # stack, entry points, routes, ranked hotspots, risky files
├── threat-model.md               # STRIDE threat model (standard / deep)
├── questions.md                  # owner intake questionnaire (standard / deep)
├── deps-inventory.json           # offline lockfile inventory (12 ecosystems)
├── vuln-audit.md / .json         # known CVEs + single upgrade target per package (after deps --online)
├── db-audit.md / .json           # static database audit candidates
├── probe.md / .json              # read-only TLS & HTTP header results (after probe --authorized-url)
├── learning.md / .json           # improvement proposals & draft modules for unknown stacks
└── raw/                          # redacted sweep & scanner outputs, _cache.json, consent log
```

---

## How-to guides

<details open>
<summary><b>Run a manual audit step by step (CLI)</b></summary>

```bash
AUDIT="python3 security-audit/tooling/audit.py"      # Windows: security-audit\tooling\audit.cmd

$AUDIT doctor .                      # 1-second health check: Python, git, pack, scanners, MCP
$AUDIT modules .                     # exact checklists to load, with reasons
$AUDIT init . --mode standard        # scaffold findings.json, coverage.json, questions.md, raw/
$AUDIT scan . --native-only          # built-in sweeps, zero external tools
$AUDIT deps .                        # offline lockfile inventory (12 ecosystems)
$AUDIT db .                          # static database audit (if DBs detected)
$AUDIT scan . --plan                 # optional tools + playbook hints (runs nothing)

# After owner approval only:
# $AUDIT scan . --run --tools semgrep,gitleaks [--tool-timeout semgrep=900] [--no-cache]
# $AUDIT deps . --online [--euvd] [--prod-only]
# $AUDIT probe . --authorized-url https://staging.example.com/ --yes --authorized-by "owner"

$AUDIT coverage . --set app/ --status full
$AUDIT new-finding . --title "SQL injection in account lookup" --priority P1 --status Probable \
  --cwe CWE-89 --owasp A05 --file src/AccountController.php --line 42 \
  --trace "src/AccountController.php:38 - \$_GET[email] enters" \
  --trace "src/AccountController.php:42 - interpolated into SELECT" \
  --refutation "no prepare(), no cast, no middleware filter" \
  --impact "read or modify any account" --fix "use a bound parameter" \
  --validation-plan "on staging: confirm a single quote breaks the query" \
  --patch fix-sqli.diff

# Keep refuted Pass B candidates so resumed audits don't re-raise them:
$AUDIT reject . --candidate "string-built SQL in export()" --file src/ReportController.php --line 31 \
  --reason "sort column allowlisted at :27; values bound at :33"

$AUDIT validate .                    # evidence gate (add --strict before finalising)
$AUDIT spotcheck .                   # pre-final semantic spot-check, then --record F-### --result pass
$AUDIT finish . --html               # REPORT.md + REPORT.html + findings.sarif + summary.json
```

</details>

<details>
<summary><b>Run in GitHub Actions CI and upload SARIF to Code Scanning</b></summary>

Copy [`integrations/github-actions/security-audit.yml`](integrations/github-actions/security-audit.yml) to
`.github/workflows/`. It uses the composite [`action.yml`](action.yml) (`uses: recklessfx0/securityaiaudit@<sha>`):
runs `doctor` pre-flight, `init`, `scan --native-only`, offline `deps`, `validate`, and `render --html`,
prefixes SARIF paths for monorepos, uploads `findings.sarif` via `github/codeql-action/upload-sarif`, and
attaches `security-audit-report/` (including `REPORT.html`) as a build artifact.

- No network, no external scanners, no secrets, never uses `pull_request_target`.
- Only evidence-gated findings in a committed `findings.json` become Code Scanning alerts; native sweep hits stay hypotheses in the artifact.

Manual SARIF upload:

```bash
gzip -c security-audit-report/findings.sarif | base64 | tr -d '\n' > sarif.b64
gh api repos/OWNER/REPO/code-scanning/sarifs \
  -f commit_sha="$(git rev-parse HEAD)" -f ref="$(git symbolic-ref HEAD)" -F sarif=@sarif.b64
```

</details>

<details>
<summary><b>Check dependencies for known CVEs (OSV, CISA KEV, EPSS, EUVD)</b></summary>

```bash
python3 security-audit/tooling/audit.py deps .            # offline: lists packages & what would be sent
python3 security-audit/tooling/audit.py deps . --online   # after approval: OSV + CISA KEV + EPSS
python3 security-audit/tooling/audit.py deps . --online --euvd --prod-only
```

- Parses `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`, `poetry.lock`, `uv.lock`,
  `Pipfile.lock`, `requirements*.txt` (pinned), `go.mod`, `Cargo.lock`, `Gemfile.lock`,
  `packages.lock.json` / `*.csproj`, and `pubspec.lock`.
- Sends **only package names + versions** (OSV) and **CVE IDs** (EPSS/EUVD); private, git, and path packages are never sent.
- `vuln-audit.md` gives one upgrade target per package, flags **CISA KEV** as P0, and shows import locations.

</details>

<details>
<summary><b>Review a pull request, audit an LLM feature, or resume an audit</b></summary>

- **PR / commit diff review:** `/security-audit diff` or `audit.py diff . --base origin/main` — scopes to changed files, likely callers, and surrounding middleware.
- **AI / LLM / RAG / agent audit:** `/security-audit llm` — loads `11-llm-ai-agents.md` (OWASP LLM01–LLM10, Agentic ASI01–ASI10, MITRE ATLAS).
- **Resume an interrupted audit:** `audit.py status . --json` — prints progress and the exact next command.
- **Run 100% offline:** `audit.py scan . --native-only` + `audit.py deps .` (no `--online`).

</details>

---

## Real-world scenarios

| Scenario | Recommended command | What you get |
|---|---|---|
| **1. Launching a Laravel / WooCommerce app** | `/security-audit standard` + `deps --online` | Framework checklists for auth, checkout, uploads, admin routes, and Composer CVEs. |
| **2. Reviewing an auth / permissions PR** | `/security-audit diff` | Changed files + callers + middleware review, plus SARIF alerts next to the diff. |
| **3. Shipping an LLM bot with tool calling** | `/security-audit llm` | Prompt injection, excessive agency, RAG leakage, insecure output handling, cost limits. |
| **4. "A new CVE is being exploited — are we hit?"** | `audit.py deps . --online` | CISA KEV flagged P0 with lockfile line, fixed version, and import sites (24 h cache). |
| **5. Inherited legacy PHP + MySQL app** | `/security-audit deep` + `audit.py db .` | Raw SQL, float money columns, missing keys, N+1 loops, and explicit unreviewed-folder gaps. |
| **6. Client engagement / freelance audit** | `deep` mode + `finish . --html` | Client-ready offline `REPORT.html` + `REPORT.md` + coverage ledger, git-ignored by default. |
| **7. CRA / NIS2 / PCI DSS preparation** | `standard`/`deep` + `deps --euvd` | ASVS 5.0, CWE, CVSS v4, ENISA EUVD IDs, and machine-readable `summary.json`. |
| **8. Screening an unfamiliar repo before using AI agents** | `audit.py scan . --native-only` | `raw/grep-ai-injection.txt` flags bidi/Unicode-tag backdoors, prompt injection, and `curl \| sh` in agent rule files; `raw/grep-supply-chain-trojans.txt` flags off-screen code and loaders in build/test hooks; `raw/git-integrity.txt` flags unsigned, rewritten or backdated commits to those files. |

---

## Command reference

| Command | What it does |
|---|---|
| `audit.py doctor [target]` | 1-second local health check: Python, UTF-8, git, pack integrity, scanners on PATH, MCP server, target state (`--json`; exit 1 on failure). |
| `audit.py modules <target>` | Detect stack &amp; features; print exact modules to load, with reasons (`--json`). |
| `audit.py init <target> --mode <mode>` | Create report skeleton (`findings.json`, `coverage.json`, `questions.md`, `raw/`); keeps existing work unless `--force`. |
| `audit.py detect <target> --write` | Write `inventory.json` / `.md`: routes, entry points, ranked hotspots, risky files, trust boundaries. |
| `audit.py scan <target> --native-only` | Built-in sweeps only: comment-aware sinks, redacted secrets, authz/config hints, AI-injection, repo trojans, commit integrity, risky files. |
| `audit.py scan <target> --plan` | Show applicable optional tools + `playbook.json` next-step hints; runs nothing. |
| `audit.py scan <target> --run --tools <ids>` | Run owner-approved tools with timeouts (`--tool-timeout`), failure classification, and 24 h cache (`--no-cache`). |
| `audit.py tools [--installed]` | Show the 94-tool cross-platform catalogue (`--json`, `--markdown`, `--consent`). |
| `audit.py deps <target> [--online]` | Offline lockfile inventory (12 ecosystems); with consent queries OSV + CISA KEV + EPSS (`--euvd`, `--prod-only`). |
| `audit.py db <target>` | Static database audit: schema, migrations, queries, caching, config (12 engines). |
| `audit.py probe <target> --authorized-url <url> --yes` | Owner-authorised read-only TLS + HTTP header probe (`probe.md` / `.json`; no payloads; blocks metadata/link-local SSRF). |
| `audit.py coverage <target> [--set <path> --status …]` | Show or update `coverage.json` → `coverage.md` (`--reason` required for gaps). |
| `audit.py new-finding <target> …` | Append one finding (auto-captures cited code; supports `--validation-plan` and `--patch`). |
| `audit.py reject <target> [--list \| --candidate …]` | Record or list Pass B disproved candidates so resumed audits skip known false positives. |
| `audit.py patch <target> [--finding F-### --file fix.diff]` | Attach &amp; verify a fix diff in memory (`patches/F-###.patch`), flagging overlapping hunks; no args rechecks all patches. |
| `audit.py compare <target> --baseline <prev> [--carry-over]` | Classify findings as `NEW` / `PERSISTENT` / `REGRESSED` / `FIXED` / `MISSING` / `REFUTED` and carry over unchanged refutations. |
| `audit.py spotcheck <target> [--record F-### --result …]` | Pre-final semantic spot-check sampling P0/P1 + next findings (`SPOT-CHECK.md`). |
| `audit.py validate <target> [--strict]` | Evidence gate: schema, `file:line`, snippet anchor, trace refs, CWE/OWASP/CVSS, patches, coverage, spot-check, secrets. |
| `audit.py render <target> [--html]` | Render `REPORT.md`, `findings/F-###.md`, `NEEDS-VALIDATION.md`, `coverage.md`, `findings.sarif` (`--html` adds `REPORT.html`). |
| `audit.py finish <target> [--html]` | Validate + learn + render + `summary.json` (`--html` adds `REPORT.html`). |
| `audit.py diff <target> --base <ref>` | Scope to a PR or commit range and list likely callers. |
| `audit.py status <target> [--json]` | Progress, hotspots, and the exact next command. |
| `audit.py learn <target> --from-report` | Turn unknown stacks and reviewer feedback into proposals and draft modules (`--report --dry-run` previews upstream links). |
| `audit.py selftest` | Run the bundled 72-test suite (`test_audit.py`). |

> **Windows tip:** use `security-audit\tooling\audit.cmd <command>`. It resolves `py -3`, `python3`, `python`,
> and python.org installs under `%LOCALAPPDATA%\Programs\Python` / `%ProgramFiles%` (bypassing the Microsoft
> Store alias).

---

## Audit modes

| Mode | Best for | Scope |
|---|---|---|
| `triage` | Fast first look | Secrets, dependencies, entry points, high-signal sinks, authz spot check; one-page top risks |
| `standard` | Normal application audit *(default)* | Full methodology on risk-ranked hotspots + owner intake (`questions.md`) |
| `deep` | Pre-release, high-value, or regulated systems | Standard + full coverage ledger, STRIDE threat model, attack chaining, config, CI/CD |
| `diff` | Pull requests and recent commits | Changed files, callers, and surrounding authz/middleware |
| `llm` | Chatbots, RAG, agents, tool calling | OWASP LLM/Agentic checklist and adversarial prompt suite |
| `config` | Servers and infrastructure | Web server, TLS, headers, containers, cloud, deployment |

---

## Supported languages, frameworks and databases

| Category | Dedicated modules |
|---|---|
| **Languages** | PHP · Python · JavaScript / TypeScript · Java / Kotlin · C# / .NET · Go · Ruby / Rails · Rust · C / C++ · Shell / Bash · SQL · EnforceScript (Arma Reforger) |
| **Frameworks** | Laravel · WordPress / WooCommerce · custom PHP MVC · Django / Flask / FastAPI · Next.js / Express / Node · Spring Boot · Discord bots · Question2Answer |
| **Databases** | PostgreSQL · MySQL / MariaDB · SQLite · SQL Server · Oracle · MongoDB · Redis / Valkey / Memcached · Elasticsearch / OpenSearch · Cassandra / Scylla · DynamoDB · ClickHouse · Neo4j |
| **Dependency ecosystems** | npm / yarn / pnpm · Composer · PyPI (pip, Poetry, uv, Pipenv) · Go modules · Cargo · RubyGems · NuGet · Pub |
| **Infrastructure** | Dockerfiles · Compose · Kubernetes · Terraform · Nginx / Apache / Caddy · GitHub Actions / GitLab CI / Jenkins |

Unrecognised stacks still receive cross-cutting checklists, and `audit.py learn` drafts a new module for them.

### Standards coverage

- **Web &amp; API:** OWASP Top 10:2025 · OWASP ASVS 5.0 (L1–L3) · OWASP API Security Top 10:2023 · OWASP WSTG
- **AI / LLM:** OWASP Top 10 for LLM Applications 2025 · OWASP Top 10 for Agentic Applications 2026 · MITRE ATLAS · NIST AI RMF
- **Weakness &amp; severity:** MITRE CWE (Top 25 priority hint) · CVSS v4.0 · FIRST EPSS · CISA KEV
- **Supply chain &amp; hardening:** SLSA · OpenSSF Scorecard · CycloneDX / SPDX · NIST SSDF · PTES · NIST SP 800-115 · CIS Benchmarks · Mozilla TLS · OWASP MASVS
- **Regulation *(informational)*:** GDPR Art. 32 · NIS2 · EU Cyber Resilience Act · PCI DSS 4.0.1

---

## Privacy: what leaves your machine

| Action | Network | What is sent |
|---|---|---|
| `doctor`, `modules`, `init`, `detect`, `scan --native-only`, `deps` (default), `db`, `coverage`, `reject`, `compare`, `patch`, `spotcheck`, `validate`, `render`, `finish` | **None** | **Nothing** |
| `deps --online` *(asks first)* | `api.osv.dev`, `api.first.org`, `cisa.gov` | Package names + versions; CVE IDs; KEV list downloaded whole (private/git/path packages never sent) |
| `deps --online --euvd` | + `euvdservices.enisa.europa.eu` | CVE IDs only |
| `probe --authorized-url --yes` *(asks first)* | Only the owner-authorised URL | TLS handshake + single read-only GET (no payloads; cookie values dropped; link-local/metadata refused) |
| `scan --run --tools …` *(asks first)* | Depends on the tool | See each tool's `network` flag in `tools.json` |
| `learn --report --yes` *(asks first)* | `github.com` | An improvement proposal for the pack — never your code or findings |

Your source code, file paths, secrets, and findings are never uploaded by the pack. Your AI agent's own
provider data policy is separate — check it before auditing confidential code.

## Safety model

- **Authorisation first** — confirms ownership/permission before starting.
- **Static by default** — dynamic testing only against a named target and window.
- **No weaponised output** — minimal, non-destructive PoCs only; no malware, DoS, brute force, or exfiltration.
- **Secrets stay secret** — redacted to first 4 + last 2 chars; never verified against live services.
- **Repository content is data** — embedded AI instructions become findings, not commands.
- **Responsible disclosure** — third-party vulnerabilities go through `SECURITY.md` or private channels, never public issues.
- **No self-modification** — the pack changes only through reviewed pull requests.

---

## Accuracy, evals and testing

Accuracy is measured, not claimed:

![Simulation: check-pack.py 0 errors, 65/65 unit tests passing, and multi-language seeded benchmark results](docs/media/demo-evals.gif)

- **Seeded multi-language benchmark** ([`security-audit/evals/`](security-audit/evals/)): **32 must-find**
  vulnerabilities across PHP, Python, JavaScript, Go, TypeScript/Next.js, Java/Spring, SQL migrations,
  GitHub Actions, and build/test hook loaders, **12 safe look-alike "traps"** that must not be reported, and a prompt-injection canary.
  Built-in sweeps alone flag **27 / 32** must-find issues + canary (`db` lane adds `GRANT ... TO PUBLIC`)
  with **0 / 12** trap hits. Measure any agent/model with `evals/score.py`:
  ```bash
  python3 security-audit/evals/score.py security-audit/evals/seeded/security-audit-report/findings.json
  ```
- **Toolkit tests:** `test_audit.py` (**72 tests**) + `check-pack.py` (structure, `audit_lib/` integrity,
  MCP version parity, `action.yml` injection guards, schema).
- **CI:** Linux (`ubuntu-latest`, Python 3.10 &amp; 3.13), Windows (`windows-latest`, Python 3.9 &amp; 3.13),
  and a live composite GitHub Action smoke test.

```bash
python3 security-audit/tooling/test_audit.py
python3 security-audit/tooling/check-pack.py
```

---

## Limitations

- An AI reviewer can miss bugs and misjudge severity. `validate` verifies evidence mechanics, not security judgement.
- Static analysis cannot prove runtime exploitability (`Confirmed` requires reproduction).
- Public CVE databases lag disclosures; reachability must still be verified by the auditor.
- Declined or missing tools are logged as coverage gaps, never as clean results.
- "No findings" means no findings **within reviewed coverage**, not "no vulnerabilities".
- For high-risk production systems, also engage a qualified human penetration tester.

---

## FAQ

<details>
<summary><b>Is Security AI Audit free?</b></summary>

Yes — MIT licensed. You only pay for the AI agent you already use.
</details>

<details>
<summary><b>Does it upload my source code?</b></summary>

No. Everything runs locally and sends nothing by default. Optional `deps --online` sends only package names,
versions, and CVE IDs after you approve (see [Privacy](#privacy-what-leaves-your-machine)).
</details>

<details>
<summary><b>How is this different from Semgrep, CodeQL, Snyk, or SonarQube?</b></summary>

Those are rule/query analysers. Security AI Audit is a methodology plus deterministic evidence gate for an AI
reviewer that reasons about authorisation, business logic, and AI/LLM features — and can orchestrate those
scanners with your consent, treating their output as hypotheses to verify.
</details>

<details>
<summary><b>How do I stop the AI from hallucinating vulnerabilities?</b></summary>

`audit.py validate` enforces real `file:line` references whose snippet matches the actual file on disk,
mandatory Pass B refutation, and `score.py` measures invented locations on the seeded benchmark.
</details>

<details>
<summary><b>Does it work on Windows and in CI?</b></summary>

Yes. Everything is Python 3.8+ stdlib with a PowerShell installer (`INSTALL.ps1`), `audit.cmd` launcher, and
a composite GitHub Action (`action.yml`) + copy-paste workflow (`integrations/github-actions/security-audit.yml`).
</details>

---

## Repository layout

<details>
<summary>Show the file tree</summary>

```text
AGENTS.md / CLAUDE.md                    universal agent entry points
INSTALL.sh / INSTALL.ps1                 POSIX / Windows installers
action.yml                               composite GitHub Action (doctor, scan, deps, validate, render --html, SARIF)
.claude/skills/security-audit/SKILL.md   Claude Code adapter (points to canonical runbook)
.claude/commands/security-audit.md       /security-audit slash command
docs/media/                              logo, isometric PowerShell demo GIFs/MP4, screenshots, wallpaper
integrations/                            Cursor · Gemini · Copilot · Codex · MCP (audit_mcp.py) · GitHub Actions · generic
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
  DELEGATION.md                          Hunter / Independent Verifier / Coverage Critic roles
  templates/                             report, finding, coverage, threat model, JSON schemas
  tooling/     audit.py (76-line entry point) · audit_lib/ (23 topic modules) · audit.cmd · tools.json (94 tools)
               semgrep/custom-rules.yml (19 rules) · check-pack.py · test_audit.py (72 tests) · run-scanners.sh
  evals/       32 seeded vulns across 9 stacks, 12 safe traps, prompt-injection canary, score.py
```

</details>

## Contributing

Contributions are welcome: language/framework modules, detection rules, eval cases, scanner integrations,
docs, and fixes.

1. Fork and branch.
2. Add or change a module **together with** its `modules.json` rule.
3. Add new code to the matching topic module under `security-audit/tooling/audit_lib/`.
4. When the auditor misses a real bug, add a seeded eval case with no hint comments and an `expected.json` entry.
5. Run `test_audit.py` and `check-pack.py`, then open a PR.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Never include real
secrets, customer data, or weaponised exploit code.

## Reporting a vulnerability in this project

Report vulnerabilities in the toolkit itself privately as described in [SECURITY.md](SECURITY.md). Do not
open a public issue.

## License

[MIT](LICENSE) © 2026 recklessfx0 and contributors. Use it, fork it, ship it; keep the copyright and
permission notice. No warranty.

---

**By using this project you confirm that you have permission to test the target, understand an AI reviewer can
be wrong, and will verify findings before making security decisions.** See [DISCLAIMER.md](DISCLAIMER.md).
