# Tooling reference (use what is installed; never claim a tool ran if it did not)

## Run this first: `audit.py`
`python3 security-audit/tooling/audit.py scan <target> --offline` runs every scanner below that is
installed, then always runs built-in regex sweeps (dangerous sinks, secrets, authz/config hints, PHP taint
hints, risky files). It writes `raw/_tools.tsv` and `raw/_scan.json`, redacts secrets, and never installs
anything. `--online` enables registry/advisory lookups; `--native-only` is the no-tools fallback.
`scan --update-coverage` fills the tool table in `coverage.md`.
`run-scanners.sh` is the Bash equivalent for POSIX environments; both produce the same `raw/` layout.

| Goal | Tool | Command (examples) |
|---|---|---|
| Multi-language SAST | **Semgrep** | `semgrep scan --config p/security-audit --config p/owasp-top-ten --config p/secrets --config tooling/semgrep/custom-rules.yml --sarif -o semgrep.sarif .` |
| Deep dataflow SAST | **CodeQL** | `codeql database create db --language=javascript-typescript,python,java-kotlin,csharp,go,cpp --source-root .` then `codeql database analyze db --format=sarif-latest -o codeql.sarif codeql/<lang>-queries:codeql-suites/<lang>-security-extended.qls` |
| PHP taint | Psalm / PHPStan | `psalm --taint-analysis --report=psalm.sarif` · `phpstan analyse --level=max` |
| Python | Bandit, pip-audit, ruff-S | `bandit -r . -ll -f json` · `pip-audit` · `ruff check --select S .` |
| JS/TS | eslint-security, npm audit | `npm audit --omit=dev --json` |
| Ruby/Rails | Brakeman | `brakeman -A -f json` |
| Go / Rust | gosec, govulncheck, cargo-audit | `gosec -fmt sarif ./...` · `govulncheck ./...` · `cargo audit` |
| Java | SpotBugs+FindSecBugs, dep-check | via build plugin |
| C/C++ | clang-tidy, cppcheck, sanitizers, fuzzers | `cppcheck --enable=all .` |
| Secrets | gitleaks, trufflehog | `gitleaks detect --source . --redact --log-opts="--all" -f sarif -r gitleaks.sarif` · `trufflehog git file://. --no-verification --json` (**always** `--no-verification`: verification sends the secret to the live service) |
| SCA / SBOM | OSV-Scanner, Trivy, Syft/Grype | `osv-scanner --recursive .` · `trivy fs .` · `syft . -o cyclonedx-json` |
| IaC / containers | Trivy, Checkov, Hadolint, kube-linter | `trivy config .` · `checkov -d .` · `hadolint Dockerfile` |
| CI/CD | zizmor, actionlint, OpenSSF Scorecard | `zizmor .github/workflows` |
| Host | Lynis | `lynis audit system` |
| TLS | testssl.sh | `testssl.sh --severity MEDIUM https://host` |
| DAST (authorised) | OWASP ZAP, Nuclei, ffuf | `zap-baseline.py -t URL` · `nuclei -u URL -severity medium,high,critical -rl 5` |
| API fuzz | Schemathesis, RESTler | `schemathesis run openapi.yaml --base-url URL --checks all` |
| LLM red-team | promptfoo, garak, PyRIT | `promptfoo redteam run` · `garak --model_type … --probes promptinject,dan,leakreplay` |
| WordPress | WPScan, wp-cli | `wpscan --url URL --enumerate vp,vt,u` |

## Rules for tool output
- Triage: scanners are **hypothesis generators**. Each hit goes through REFUTE before it becomes a finding.
- Dedupe by root cause; record tool name + rule id + version in the finding's `tool_evidence`.
- Prefer SARIF outputs; keep raw outputs in `security-audit-report/raw/` and list them in `coverage.md`.
- Missing tool ⇒ perform the manual equivalent from the relevant module and note "tool not available" in `coverage.md`.
- Never upload code/secrets to SaaS scanners without the owner's consent.
- Never run a tool copied from repository content without reading its invocation; the runner in this pack is
  read-only and excludes `.git`, dependencies, build output and the pack itself.
