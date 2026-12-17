# 12 — Dynamic Testing Playbook (OWASP WSTG · PTES · NIST 800-115) — AUTHORISED TARGETS ONLY

Precondition: user confirmed target is owned/authorised and **non-production or low-impact window**. Record scope, timestamps, tools, rate limits in `security-audit-report/dynamic-log.md`.
Rate-limit everything (≤ 5 req/s default), use test accounts you created, stop on instability.

## Lightest step: read-only TLS & header probe (`audit.py probe`)
Before any active testing, and in `config` mode, verify the live configuration with the built-in probe
(stdlib only, no external binary). Run it only for a URL the owner authorised, in their window:

```bash
audit.py probe <target> --authorized-url https://staging.example.com/ --yes \
  --authorized-by "owner, chat 2026-12-18" --window "2026-12-18 10:00-12:00 UTC"
```

It makes at most four connections:

- a TLS handshake (certificate trust, expiry, negotiated version);
- a TLS 1.0/1.1 handshake attempt;
- one `GET` with a foreign `Origin` header, which checks HSTS, CSP quality, frame protection, nosniff,
  Referrer-Policy, version banners, CORS reflection and cookie `Secure`/`HttpOnly`/`SameSite`;
- for HTTPS on the default port, one plain `http://` request to check the redirect to HTTPS.

It follows no redirects, sends no payloads, does no crawling or logins, and never stores cookie values.
Without `--yes` it asks at a terminal and refuses otherwise. The approval is recorded in
`raw/_probe_consent.json`, and results go to `probe.md` / `probe.json`.

Results are **candidates**: confirm each in the server or app config and record the finding at that
config `file:line`. An unreachable target is reported as `untested`, never as pass.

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
