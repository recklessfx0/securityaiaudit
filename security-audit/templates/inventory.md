# Inventory — <project>

> Recon data, not findings. `audit.py init`/`detect --write` generates this from the filesystem;
> verify route hints and framework guesses before trusting them.

| Field | Value |
|---|---|
| Target | `<path>` |
| Files scanned | n (size) |
| Git | branch / commit (dirty?) |
| Mode | triage · standard · deep · diff · llm · config |

## Stack

| Kind | Detected | Confidence | Evidence |
|---|---|---|---|
| language | | | |
| framework | | | |

## Modules to load (in order)

| Module | Why | Confidence |
|---|---|---|

## Entry points (hints — verify in code)

| Verb | Route | File:line | Kind |
|---|---|---|---|

## Data stores / trust boundaries

- Data stores:
- Trust boundaries / integrations:

## Risky files and CI/CD

- Risky files:
- CI/CD / build:

## Unknown / unsupported stack

- Languages/frameworks/ecosystems with no dedicated module:
- Run `audit.py learn --from-report` to draft a module/issue proposal; ask the owner before reporting.

## Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| credentials / sessions | account takeover, lateral movement | |
| PII / customer data | regulatory + user harm | |
| payment / credits | direct financial loss | |
| admin surface | full control | |
| source / signing keys | supply-chain compromise | |

## Risk-ranked components (feeds `coverage.md`)

1. Authn/session →
2. Authz/object access →
3. Payment/credits/money →
4. Upload/download →
5. Deserialisation/templating/eval/exec →
6. Admin/internal tools →
7. Webhooks/crons/queues →
8. API handlers →
9. Installers/migrations →
10. CI/CD and containers →
11. Everything else.

## Open questions for the owner

- Who is authorised to test this target, and what is out of scope?
- Is dynamic testing allowed, against which environment, and in what window?
- Which data is regulated (PII, payment, health) and in which jurisdictions?
