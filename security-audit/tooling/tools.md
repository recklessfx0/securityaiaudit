# Tooling reference

The canonical catalog is [`tools.json`](tools.json): **94 optional tools** across secrets, SAST, SCA/SBOM,
IaC/containers, DAST/API, LLM, mobile, host/network, debug, cloud and supply-chain. Every entry has a
description, supported platforms (Windows/Linux/macOS), risk class, network use, install hint and upstream
link. **Nothing is installed automatically.**

```bash
python3 security-audit/tooling/audit.py tools --installed     # what this machine has
python3 security-audit/tooling/audit.py tools --json          # full catalog
python3 security-audit/tooling/audit.py tools --markdown      # table for docs
python3 security-audit/tooling/audit.py scan <target> --plan  # what would run, no execution
python3 security-audit/tooling/audit.py scan <target> --native-only
```

## Consent is mandatory

External tools are optional. The built-in regex sweeps (dangerous sinks, secret patterns, authz/config
hints, risky files) always run and need no external tool.

1. Show the owner `tools --installed` and `scan --plan`.
2. Explain each proposed tool: read-only vs network vs active, and what it reads.
3. Ask before running. Use `--run --tools <ids>` for a subset or `--run --yes` for all approved tools.
4. If the owner declines, use `--native-only`.
5. `--offline` is the default; `--online` is a separate consent for registry/advisory lookups. Dynamic
   testing is a third, separate authorisation.

The decision is saved in `security-audit-report/raw/_consent.json` and included in the final report.
`run-scanners.sh` is the Bash fallback and is **plan-only** unless `RUN=1` is set after approval.

## Categories

| Category | Typical tools | Use |
|---|---|---|
| `secrets` | gitleaks, trufflehog, detect-secrets, secretlint | committed keys, tokens, history |
| `sast` | semgrep, CodeQL, bandit, Psalm, PHPStan, gosec, Brakeman, ShellCheck, zizmor | source-level taint and dangerous patterns |
| `sca` | OSV-Scanner, Trivy, Grype, npm/pnpm/yarn audit, pip-audit, Composer, govulncheck, cargo-audit | known-vulnerable dependencies |
| `sbom` | Syft, cdxgen | inventory for later re-checks |
| `iac` | Checkov, KICS, tfsec | Terraform, K8s, cloud templates |
| `container` | Hadolint, kube-linter | Dockerfiles and manifests |
| `dast` | ZAP, Nuclei, Nikto, ffuf | authorised live targets only |
| `api` | Schemathesis | schema-driven API testing |
| `llm` | Promptfoo, garak, PyRIT | prompt injection, agency, leakage |
| `database` | SQLFluff, Squawk, Atlas, Prisma, Drizzle Kit, Alembic, Flyway, Liquibase, Sqitch, dbmate, psql, mysql, sqlite3, sqlcmd, sqlpackage, mongosh, cqlsh, clickhouse-client, pg_dump, tbls, SchemaSpy, sqlmap | schema/migration/query/config review |
| `cache` | redis-cli, valkey-cli, memcached-tool | cache auth, exposure, TTL, invalidation |
| `mobile` | MobSF, jadx, Frida | APK/IPA static and dynamic analysis |
| `host` | Lynis, osquery, ClamAV, Sysinternals | local host hardening and visibility |
| `network` | Nmap, tshark, testssl.sh, SSLyze, OpenSSL | scoped network/TLS review |
| `debug` | GDB, LLDB, WinDbg, Procmon, Ghidra, radare2 | native crash/binary analysis |
| `cloud` | Prowler, ScoutSuite | AWS/Azure/GCP configuration |
| `supply-chain` | cosign, OpenSSF Scorecard | signatures, provenance, project posture |

## Automated subset

`audit.py scan` can orchestrate 25 tools when installed and applicable: gitleaks, trufflehog, semgrep,
bandit, Psalm, PHPStan, gosec, Brakeman, ShellCheck, OSV-Scanner, Trivy, Syft, SQLFluff, npm/pnpm/yarn audit,
pip-audit, Composer audit, govulncheck, cargo-audit, bundler-audit, Checkov, Hadolint, zizmor and
actionlint. Everything else in the catalog is a **manual** tool: read the entry, ask the owner, run it
yourself, and record the evidence.

## Rules for tool output

- Scanners generate **hypotheses**, not findings. Every hit goes through REFUTE.
- Dedupe by root cause; record tool name, rule id and version in the finding's `tool_evidence`.
- Prefer SARIF/JSON output; keep raw output in `security-audit-report/raw/`.
- A skipped, declined or missing tool is named as such; never claim it ran.
- Never install software automatically, never verify secrets against a live service, never upload code or
  secrets to a SaaS scanner without explicit consent.
- The pack, generated reports, eval fixtures and agent-tooling directories are never target code.
- Secrets are redacted to first 4 + last 2 characters in output controlled by this project.

## Choosing tools

- Start with built-in sweeps and the language/framework grep patterns. Add a tool only when it answers a
  question the manual review cannot.
- Prefer tools already installed in the project (vendor/bin, node_modules, project-local binaries) before
  asking the owner to install anything.
- On Windows, use native Windows builds where available; otherwise WSL is acceptable only if the owner
  agrees. `audit.cmd` and `INSTALL.ps1` make the toolkit itself native.
- For active tools (ZAP, Nuclei, Nikto, ffuf, Nmap, Frida), the owner must name the target and testing
  window in writing. Stop at proof; never exfiltrate, persist or run DoS.
