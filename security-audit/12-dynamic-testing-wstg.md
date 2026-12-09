# 12 — Dynamic Testing Playbook (OWASP WSTG · PTES · NIST 800-115) — AUTHORISED TARGETS ONLY

Precondition: user confirmed target is owned/authorised and **non-production or low-impact window**. Record scope, timestamps, tools, rate limits in `security-audit-report/dynamic-log.md`.
Rate-limit everything (≤ 5 req/s default), use test accounts you created, stop on instability.

## Phases
1. **INFO** — fingerprint server/framework/versions (headers, error pages, `robots.txt`, `sitemap.xml`, `/.well-known/`, JS bundles & source maps, API docs), map content/endpoints (spider + manual), identify entry points, identify tech via `whatweb`/`wappalyzer`.
2. **CONF** — headers/TLS (`testssl.sh`), HTTP methods, backup/old files, admin interfaces, default creds on panels, cloud storage, subdomain takeover, HTTP smuggling hints (CL.TE/TE.CL via safe probes only), CORS, cache poisoning/deception.
3. **IDNT/ATHN** — registration & provisioning rules, account enumeration, weak lockout, default creds, reset/MFA bypass logic, OAuth flows (state, redirect_uri), credential-stuffing resistance (observe controls; do not brute-force).
4. **ATHZ/SESS** — two-account IDOR matrix, forced browsing, privilege escalation, cookie attributes, fixation, CSRF (token missing/not bound, SameSite behaviour), logout invalidation, JWT tampering.
5. **INPV** — reflected/stored/DOM XSS (benign canary like `"><svg onload=alert(document.domain)>` or unique marker), SQLi (error/boolean/time-based with `SLEEP(2)` minimal; use `sqlmap --level 1 --risk 1 --safe-url` only on staging), command/template/path/XXE/SSRF/deserialisation indicators, file-upload bypass matrix, HTTP parameter pollution, header injection.
6. **ERRH/CRYP** — error handling, stack traces, padding oracle indicators, weak TLS/ciphers, sensitive data over HTTP.
7. **BUSL** — workflow bypass, race conditions (parallel requests on credits/coupons/withdraw — use `turbo-intruder`/`curl --parallel` with tiny quantities), limits, price/qty tampering, abuse of free tiers (see file 13).
8. **CLNT** — DOM sinks, `postMessage`, WebSocket auth, CSP bypass paths, clickjacking, client-side storage of secrets, prototype pollution gadgets, service worker scope.
9. **APIT** — API1–API10 matrix from file 05; GraphQL introspection/aliases/depth.
10. **Report** — reproduce each issue twice, minimal PoC (curl/HTTP request), cleanup test data.

## Tool kit (use what is installed; prefer passive/safe scan profiles)
OWASP ZAP baseline (`zap-baseline.py -t URL`) · Burp Suite (manual) · `nuclei` (templates, `-severity`, `-rl`) · `ffuf`/`feroxbuster` (content discovery, low rate) · `nikto` (legacy sanity) · `testssl.sh` · `nmap -sV --script=safe` (own hosts) · `sqlmap` (staging, low risk) · `dalfox` (XSS) · `arjun` (hidden params) · `jwt_tool` · `graphql-cop` · `schemathesis`/`restler` (API fuzzing from OpenAPI) · `wfuzz` · `trufflehog` (JS bundles) · browser DevTools.

## Safe-PoC rules
Use unique marker strings, read only canary data you created, one request proving the bug, no persistence, no mass enumeration, delete test artefacts, never leave stored XSS payloads in shared content.
