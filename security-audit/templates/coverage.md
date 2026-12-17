# Coverage ledger

Target: `<path>` · Mode: `<triage|standard|deep|diff|llm|config>` · Date: `<YYYY-MM-DD>`

**Status legend**: `full` (read every line of the component and its callers) · `skimmed` (targeted probes only) ·
`not reviewed` · `out of scope`. Never write “no vulnerabilities”: write “none within the reviewed coverage”.

The component table is generated from `coverage.json` (source of truth, schema `templates/coverage.schema.json`).
Update it with `audit.py coverage <target> --set <path> --status <full|skimmed|not-reviewed|out-of-scope> --reason "…"
[--reviewer hunter|verifier|critic] [--pass A|B|spot-check]`. Hand edits to the table are imported on the next
`coverage` / `render` / `finish`.

<!-- components:start -->
| Path / component | Entry points | Risk rank | Status | Reason | Reviewer | Pass | Notes |
|---|---|---|---|---|---|---|---|
<!-- components:end -->

## Tool coverage

<!-- tools:start -->
| Tool | Result | Version | Raw output | Notes |
|---|---|---|---|---|
| (not run yet) | - | - | - | run `audit.py scan --plan`, ask the owner, then `--run --tools ...` or `--native-only` |
<!-- tools:end -->

## Tool consent

- Approved by owner (`raw/_consent.json`):
- Declined:
- Not installed:
- Network allowed for scanners: no by default.
- Built-in sweeps always run; external tools are optional.

## Database coverage

| Engine | Schema/design | Migrations | Queries/loading | Caching | Security/config | Result |
|---|---|---|---|---|---|---|
| PostgreSQL / MySQL / SQLite / … | | | | | | not reviewed |

## ASVS 5.0 L2 chapter matrix

| Chapter | Result (pass/fail/n.a./not verified) | Findings |
|---|---|---|
| V1 Encoding & Sanitization | | |
| V2 Validation & Business Logic | | |
| V3 Web Frontend Security | | |
| V4 API & Web Service | | |
| V5 File Handling | | |
| V6 Authentication | | |
| V7 Session Management | | |
| V8 Authorization | | |
| V9 Self-contained Tokens | | |
| V10 OAuth & OIDC | | |
| V11 Cryptography | | |
| V12 Secure Communication | | |
| V13 Configuration | | |
| V14 Data Protection | | |
| V15 Secure Coding & Architecture | | |
| V16 Security Logging & Error Handling | | |
| V17 WebRTC | | |

## Reviewed-coverage statement

> No further issues were identified **within the reviewed coverage**; residual risk: <fill in after the audit>.

An unverified chapter is never reported as pass. Every `not reviewed` row needs a reason before the report is final.
