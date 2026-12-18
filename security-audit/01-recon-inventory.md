# 01 — Recon & Inventory

Goal: know the attack surface before judging code. Produce `security-audit-report/inventory.md`.

Fast path (recommended): `python3 security-audit/tooling/audit.py detect <target> --write` writes
`inventory.json` + `inventory.md` with the stack, modules to load, entry-point/route hints, data stores,
trust boundaries, risky files and CI/CD. Verify its guesses before relying on them; the manual probes
below cover what the detector cannot see (business context, deployed config, undocumented routes).

**Hotspots.** `detect` also scores every code file (up to 8,000 files of up to 1 MB each; minified bundles
are skipped) and writes the top 50 to `inventory.json` → `hotspots`, with a 25-row table in `inventory.md`.
Each score is the sum of a visible `breakdown`:

| Signal | Points | Cap |
|---|---|---|
| Dangerous sinks (`raw/grep-dangerous-sinks.txt` rules) | 6 execution/injection/deserialisation, 3 other, 1 hygiene (weak hash/random…); max 3 lines per rule | 45 |
| Routes defined in the file / framework entry point | 3 per route (max 10) + 4 | 34 |
| Auth / session / CSRF | 2 per line | 12 |
| Crypto / password hashing | 2 per line | 10 |
| Database access | 2 per line | 10 |
| File upload handling | 4 per line | 16 |
| Request input (`$_GET`, `req.body`, `request.args`…) | 1 per line | 6 |
| Path keyword (`risk_rank`: auth, admin, payment, upload… / controller, handler…) | +5 / +2 | — |

Files under test/fixture/example paths keep a third of their score. Bands: ≥25 critical, ≥12 high,
≥5 medium, otherwise low. The same tree always gives the same ranking. A score says "read this early",
never "this is vulnerable"; every candidate still goes through TRACE and REFUTE. `audit.py modules` skips
the scoring pass to stay fast.

## 1. Stack fingerprint
```bash
git -C . rev-parse --is-inside-work-tree && git log --oneline | head -20   # history depth, authors
cloc . --exclude-dir=node_modules,vendor,.git 2>/dev/null || find . -type f -not -path './.git/*' | sed 's/.*\.//' | sort | uniq -c | sort -rn | head -20
ls -la; find . -maxdepth 3 \( -name 'composer.json' -o -name 'package.json' -o -name 'requirements*.txt' -o -name 'pyproject.toml' -o -name 'Pipfile' \
  -o -name 'go.mod' -o -name 'Cargo.toml' -o -name 'pom.xml' -o -name 'build.gradle*' -o -name '*.csproj' -o -name 'Gemfile' -o -name 'Dockerfile*' \
  -o -name 'docker-compose*' -o -name '*.tf' -o -name '.github' -o -name '.gitlab-ci.yml' -o -name 'Jenkinsfile' -o -name '*.c' -o -name '*.cpp' -o -name '*.c' \) -not -path '*/node_modules/*' -not -path '*/vendor/*' 2>/dev/null
```
Map to modules: PHP→`languages/php.md`, etc. Detect framework by marker files (artisan, wp-config.php, manage.py, app.py+flask, next.config.*, pom.xml+spring, custom MVC: look for `index.php` front controller, `Router`, `Controller`, `Model`, `Core/`).

## 2. Entry-point enumeration (every way untrusted data enters)
- HTTP routes (all verbs) → record: path, verb, auth required?, role, input sources (query/body/headers/cookies/files), outputs.
- Webhooks (Stripe, PayPal, Discord interactions, GitHub), callbacks (OAuth), RSS/feeds, sitemap generators, image proxies, URL fetchers (SSRF surface).
- CLI / cron / queue consumers / scheduled tasks / admin scripts / installers / migration runners.
- File ingestion (upload, import CSV/XML/JSON/ZIP, avatar, attachments) and file serving/download.
- Bot/command surfaces (Discord slash commands, message listeners, interaction components, modals) — user text reaches code AND LLMs.
- Inter-service: DB, Redis, message brokers, internal HTTP, gRPC, WebSocket, SSE.
- Database layer: schema files, migrations, ORM models, seeders/fixtures, dumps, local DB files, cache
  configuration, connection-pool/TLS settings, read replicas and read/write split.
- LLM prompts: every place user or third-party text is concatenated into a prompt; every tool/function the model may call.

Route listing helpers: `php artisan route:list` · `flask routes` · `python manage.py show_urls` · `grep -RIn "Route::\|\$router->\|->get(\|->post(\|@app.route\|@router\.\|app\.\(get\|post\|put\|delete\|use\)\|@RequestMapping\|@GetMapping"`.

## 3. Trust boundaries & assets
List: internet↔app, app↔DB, app↔third-party APIs, user↔admin, tenant↔tenant, bot↔Discord, app↔LLM provider, CI↔prod.
Assets: credentials, session tokens, PII, payment data, API keys, uploaded files, source code, signing keys, LLM system prompts, model/tool permissions, backups.

## 4. Quick "dangerous leftovers" sweep (high yield, low effort)
```bash
git ls-files | grep -Ei '\.(env|pem|key|p12|pfx|sql|sqlite|db|bak|old|orig|swp|zip|tar|gz|7z|log)$|id_rsa|\.htpasswd|wp-config|config\.(php|ini)\.(bak|old)|phpinfo|adminer|\.DS_Store'
find . -name '.git' -maxdepth 4 -type d -not -path './.git' ; find . -name '.env*' -not -path './node_modules/*'
git log --all --diff-filter=D --name-only --format= | grep -Ei '\.(env|pem|key|sql)$' | sort -u   # deleted-but-in-history secrets
```
Web-root exposure: anything under public/ that is not meant to be public (backups, dumps, `.git`, `composer.lock`, `storage/logs`, `vendor/`, test/debug scripts, `install/`, `setup/`, `phpmyadmin`).

## 5. Output
`inventory.md` with: stack table, entry-point table, hotspot table, trust-boundary list, asset list,
risk-ranked component list (feeds the coverage ledger; the top hotspots become their own ledger rows). `audit.py detect --write` generates the skeleton; add the business context,
deployed architecture and open questions it cannot infer, then update `coverage.md` before deep-diving.
