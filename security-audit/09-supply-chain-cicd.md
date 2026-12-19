# 09 — Supply Chain, Dependencies & CI/CD (A03, A08, SLSA, SSDF)

## Dependency audit (run what exists; cite tool output verbatim)
**Built in, nothing to install:** `audit.py deps <target>` parses package-lock/npm-shrinkwrap, yarn.lock,
pnpm-lock.yaml, composer.lock, poetry.lock, uv.lock, Pipfile.lock, requirements*.txt (pinned `==` only), go.mod,
Cargo.lock, Gemfile.lock, NuGet packages.lock.json/.csproj and pubspec.lock into `deps-inventory.json` (offline).
With the owner's consent, `--online` queries **OSV.dev** (aggregates GitHub Advisory DB, PyPI, npm, Packagist,
Go, RustSec, RubyGems, NuGet, Maven …), flags **CISA KEV** (exploited in the wild) and adds **FIRST EPSS**
(exploit probability); `--euvd` adds **ENISA EUVD** ids for EU/CRA reporting. Output: `vuln-audit.md` with an
upgrade plan per package (one version that fixes all known advisories) and every advisory, merged across
GHSA/GO/PYSEC/CVE aliases. Maven/Gradle (`pom.xml`, `build.gradle`) need `osv-scanner` or `trivy`.
Not used for automated lookup: CVE.org/NVD (OSV already carries their CVE ids and CVSS; NVD is heavily
rate-limited), CVE Details/OpenCVE (account/API token; better for ongoing product monitoring).
Priority rule of thumb (`suggest_priority`): KEV → P0; CVSS ≥ 9 or EPSS ≥ 0.5 → P1; CVSS ≥ 7 or EPSS ≥ 0.1 →
P1 direct / P2 transitive; dev-only one level lower. Then adjust by **reachability** — the lookup cannot know it.
| Ecosystem | Commands |
|---|---|
| any | `osv-scanner --recursive .` · `trivy fs --scanners vuln,secret,misconfig,license .` · `grype dir:.` · `syft dir:. -o cyclonedx-json > sbom.cdx.json` |
| PHP | `composer audit` · `composer outdated --direct` · check `composer.lock` committed, `allow-plugins`, `scripts` hooks |
| JS | `npm audit --omit=dev` / `pnpm audit` / `yarn npm audit` · check `postinstall` scripts, `npm ci` in CI, `.npmrc` registry/ scopes |
| Python | `pip-audit -r requirements.txt` · `safety` · hash-pinned reqs (`--require-hashes`), `uv/poetry` lock |
| Go | `govulncheck ./...` · Rust `cargo audit` / `cargo deny check` · Java `dependency-check`/`osv-scanner` · .NET `dotnet list package --vulnerable` · Ruby `bundler-audit` |
- Prioritise by **reachability** (is the vulnerable function called?), exposure, EPSS, CISA KEV. Say "reachable: yes/no/unknown".
- Flag: unmaintained packages, single-maintainer critical deps, typosquat-looking names, packages from git URLs/tarballs, `*`/`latest` ranges, copied/vendored libs (jQuery 1.x, old TinyMCE/CKEditor, outdated WP plugins), CDN scripts without SRI, install scripts, dependency confusion (internal names on public registries).

## Pre-build untrusted repo & "Contagious Interview" triage
Use this **before** `npm install`, `npm run build`, `jest`, `pytest` or "Trust this folder" on a take-home test,
a recruiter's repo or any unfamiliar clone. Scan first: `audit.py scan <target> --native-only` executes nothing
from the target and writes `raw/grep-supply-chain-trojans.txt` (hypotheses; REFUTE each one).
| Rule (`[supply-chain:…]`) | What to check |
|---|---|
| `offscreen-whitespace-code` | Scroll to the reported column or turn on word wrap; diffs and editors look empty there |
| `stealth-node-stdin`, `stealth-detached-child`, `python-spawns-node-from-temp` | Why does a config or test file start a hidden process? |
| `blockchain-dead-drop`, `plaintext-http-443`, `decoded-dynamic-exec` | Where do the bytes come from, and are they executed? |
| `npm-script-runs-flagged-file`, `download-piped-to-shell`, `vscode-task-on-folder-open` | What runs, and on which command or editor event? |

The same scan reads the last 30 local commits and writes `raw/git-integrity.txt`. It only reports commits that touch
build/test bootstrap files, and it works only when the target folder itself contains `.git`:
| Rule (`[git-integrity:…]`) | What to check |
|---|---|
| `signature-drop` | Why is this commit unsigned when earlier ones are signed? Ask the author through another channel |
| `late-rewrite`, `author-date-in-future`, `older-than-parent` | Amend, rebase or a changed clock? Compare with GitHub's Activity view |
| `quiet-bootstrap-change` | Read the diff: a `test:` or `docs:` commit changed how the project builds or starts |

Signatures are detected, not verified: verifying would run the `gpg.program` set in the repo's own `.git/config`.
- Run take-home assignments only in a disposable VM with no wallets, SSH keys, browser profiles or cloud credentials.
- Read `conftest.py`, `setup.py`, every `*.config.*`, Tailwind/PostCSS/Vite plugins, `package.json` scripts and the files they run, and `.vscode/tasks.json`. Keep the editor in restricted mode until then.
- On GitHub, open the repo's **Activity** view: look for force-pushes, and old-dated commits that were pushed recently.
- Check recommended VS Code extensions (`.vscode/extensions.json`) for unknown publishers before installing.
- If a loader already ran: disconnect the machine, rotate every credential it could reach from a clean device, and check your own repos for unexpected force-pushes.
- No hits is not proof of safety: the sweep reads known hook files and the scripts they name, not every imported helper or installed package.

## CI/CD pipeline review (GitHub Actions / GitLab CI / Jenkins)
- Actions pinned to **full commit SHA**; no `pull_request_target` + checkout of PR head with secrets; least-privilege `permissions:` (default read); no `${{ github.event.* }}` interpolated into `run:` (script injection); secrets not echoed; OIDC instead of long-lived cloud keys; self-hosted runners isolated; branch protection + required reviews + signed commits for release branches; artefact provenance (SLSA L2+ via `slsa-github-generator`/`attest-build-provenance`), cosign signatures, SBOM published.
- Deploy: no `curl | bash`, no secrets in build args, deploy keys scoped read-only, rollback plan, staging≠prod secrets, webhooks authenticated, FTP/SFTP creds not in repo.
- Run `scorecard --repo=<url>` (OpenSSF) if repo is public; `zizmor` / `actionlint` for workflows.

## Containers & IaC
`hadolint Dockerfile` · `trivy image <img>` · `trivy config .` · `checkov -d .` · `kube-linter lint .` / `kubescape scan .` · `tfsec`/`trivy config` for Terraform.
Dockerfile: pinned base digest, non-root `USER`, multi-stage, no secrets in layers, minimal image (distroless/alpine), `HEALTHCHECK`, read-only rootfs, no `--privileged`, no docker.sock mount, caps dropped.

## Third-party scripts & plugins (web)
Inventory all external JS/CSS/fonts/analytics/chat widgets/payment scripts. Require SRI + CSP allowlist; for PCI DSS 4.0.1 payment pages verify script inventory/integrity monitoring (6.4.3, 11.6.1). WordPress/WooCommerce: every plugin/theme = dependency; check abandoned ones, nulled/pirated themes, `wp-content/uploads` PHP files, vulnerable versions (WPScan/Patchstack DB).

## EU regulatory hooks (informational — verify current dates)
EU Cyber Resilience Act (vulnerability handling, SBOM, reporting duties for products with digital elements; phased application 2026–2027) · NIS2 supply-chain security duty for in-scope entities.
